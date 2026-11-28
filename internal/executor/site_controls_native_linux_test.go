//go:build linux

package executor

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"local/panel/internal/core"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestWebsiteControlsActualNginxRequests(t *testing.T) {
	if os.Getenv("PANEL_M748_NATIVE") != "1" {
		t.Skip("explicit private native acceptance only")
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || strings.TrimSpace(string(boot)) != os.Getenv("PANEL_M748_BOOT") {
		t.Fatal("native host boot not bound")
	}
	if os.Geteuid() != 0 {
		t.Fatal("private acceptance requires its authorized root unit")
	}
	parent := "/var/lib/panel-m748-qa"
	if err = ordinary(parent, true); err != nil {
		t.Fatal(err)
	}
	q, err := os.MkdirTemp(parent, "nginx-controls-")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if !t.Failed() {
			os.RemoveAll(q)
		}
	}()
	root := filepath.Join(q, "public")
	os.Mkdir(root, 0755)
	os.Mkdir(filepath.Join(root, "private"), 0755)
	asset := bytes.Repeat([]byte("panel website static compression and cache\n"), 100)
	for _, name := range []string{"style.css", "image.png", "plain.txt", "private/x.txt", "private-other"} {
		if err = os.WriteFile(filepath.Join(root, name), asset, 0644); err != nil {
			t.Fatal(err)
		}
	}
	large := bytes.Repeat([]byte("native-rate-test"), 16384)
	os.WriteFile(filepath.Join(root, "large.bin"), large, 0644)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	disabled := false
	site := core.Site{ID: core.ID(), Domain: "native-controls.example.org", Status: "running", Settings: core.DefaultSiteSettings(core.SiteSettings{WAFEnabled: &disabled, TrafficLimits: &core.SiteTrafficLimits{Enabled: true, Concurrent: 2, PerIP: 1, RateKB: 64}, Hotlink: &core.SiteHotlink{Enabled: true, Extensions: []string{"png", "css"}, Domains: []string{"*.trusted.example.org"}, AllowEmpty: true, Status: 403}, DeniedPaths: []string{"/private"}, Compression: &core.SiteCompression{Enabled: true, Level: 6, MinBytes: 256}, StaticCache: &core.SiteStaticCache{Enabled: true, Seconds: 3600}})}
	configPath := filepath.Join(q, "nginx.conf")
	writeConfig := func(t *testing.T) {
		t.Helper()
		conf, err := renderSiteConfig(site, root)
		if err != nil {
			t.Fatal(err)
		}
		conf = strings.ReplaceAll(conf, "127.0.0.1:19101", fmt.Sprintf("127.0.0.1:%d", port))
		conf = strings.ReplaceAll(conf, "/var/log/nginx/", q+"/")
		config := "daemon off;\nmaster_process on;\nuser root root;\nworker_processes 1;\npid " + q + "/nginx.pid;\nerror_log " + q + "/error.log notice;\nevents { worker_connections 256; }\nhttp { include /etc/nginx/mime.types; default_type application/octet-stream; log_format panel_site '$status'; client_body_temp_path " + q + "/client; proxy_temp_path " + q + "/proxy; fastcgi_temp_path " + q + "/fastcgi; uwsgi_temp_path " + q + "/uwsgi; scgi_temp_path " + q + "/scgi;\n" + conf + "}\n"
		if err = os.WriteFile(configPath, []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("/usr/sbin/nginx", "-t", "-p", q, "-c", configPath).CombinedOutput(); err != nil {
			t.Fatal(string(out), err)
		}
	}
	writeConfig(t)
	log, err := os.Create(filepath.Join(q, "process.log"))
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	cmd := exec.Command("/usr/sbin/nginx", "-p", q, "-c", configPath)
	cmd.Stdout = log
	cmd.Stderr = log
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cmd.Process.Signal(syscall.SIGQUIT)
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case <-done:
		case <-time.After(4 * time.Second):
			cmd.Process.Kill()
			<-done
		}
	}()
	client := func(source string) *http.Client {
		return &http.Client{Timeout: 12 * time.Second, Transport: &http.Transport{Proxy: nil, DisableCompression: true, DisableKeepAlives: true, DialContext: (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}).DialContext}}
	}
	c := client("127.0.0.1")
	defer c.CloseIdleConnections()
	request := func(t *testing.T, cl *http.Client, path, referer, encoding, auth string) *http.Response {
		t.Helper()
		r, _ := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d%s", port, path), nil)
		r.Host = site.Domain
		if referer != "<absent>" {
			r.Header.Set("Referer", referer)
		}
		r.Header.Set("Accept-Encoding", encoding)
		r.Header.Set("Authorization", auth)
		until := time.Now().Add(4 * time.Second)
		for {
			res, err := cl.Do(r.Clone(r.Context()))
			if err != nil {
				t.Fatal(err)
			}
			marker := res.Header.Get("X-Panel-Config")
			expected := core.Hash(siteHealthBody(site))
			if marker == expected {
				return res
			}
			status := res.StatusCode
			res.Body.Close()
			t.Logf("old generation response rejected: HTTP%d marker=%q expected=%q", status, marker, expected)
			if time.Now().After(until) {
				t.Fatal("current generation response unavailable")
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	ready := func(t *testing.T) {
		t.Helper()
		until := time.Now().Add(4 * time.Second)
		last := "no response"
		for time.Now().Before(until) {
			r, _ := http.NewRequest("GET", fmt.Sprintf("http://127.0.0.1:%d%s", port, siteHealthPath(site)), nil)
			r.Host = site.Domain
			res, e := c.Do(r)
			if e != nil {
				last = e.Error()
			}
			if e == nil {
				body, _ := io.ReadAll(res.Body)
				res.Body.Close()
				last = fmt.Sprintf("HTTP%d body=%q", res.StatusCode, string(body))
				if string(body) == siteHealthBody(site) {
					t.Logf("actual generation ready: %s", last)
					return
				}
			}
			time.Sleep(30 * time.Millisecond)
		}
		t.Fatalf("native configuration not ready: %s expected=%q", last, siteHealthBody(site))
	}
	ready(t)
	check := func(t *testing.T, path, ref string, status int) {
		t.Helper()
		res := request(t, c, path, ref, "", "")
		defer res.Body.Close()
		io.Copy(io.Discard, res.Body)
		t.Logf("GET %s referer=%q status=%d", path, ref, res.StatusCode)
		if res.StatusCode != status {
			t.Fatalf("%s referer=%s HTTP%d expected%d", path, ref, res.StatusCode, status)
		}
	}
	t.Run("access-and-hotlink", func(t *testing.T) {
		check(t, "/private", "", 403)
		check(t, "/private/x.txt", "", 403)
		check(t, "/%70rivate/x.txt", "", 403)
		check(t, "/private-other", "", 200)
		check(t, "/image.png", "https://evil.example.net/page", 403)
		check(t, "/image.png", "https://"+site.Domain+"/page", 200)
		check(t, "/image.png", "https://sub.trusted.example.org/page", 200)
		check(t, "/image.png", "https://trusted.example.org.evil.net/page", 403)
		check(t, "/image.png", "", 200)
		check(t, "/image.png", "<absent>", 200)
		check(t, "/plain.txt", "https://evil.example.net/page", 200)
	})
	t.Run("gzip-and-static-cache", func(t *testing.T) {
		res := request(t, c, "/style.css", "", "gzip", "")
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != 200 || res.Header.Get("Content-Encoding") != "gzip" || !strings.Contains(res.Header.Get("Cache-Control"), "max-age=3600") || !strings.Contains(res.Header.Get("Vary"), "Accept-Encoding") {
			t.Fatal(res.StatusCode, res.Header)
		}
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(zr)
		zr.Close()
		if !bytes.Equal(body, asset) {
			t.Fatal("gzip changed content")
		}
		for _, path := range []string{"/plain.txt", "/missing.css", siteHealthPath(site)} {
			res = request(t, c, path, "", "", "")
			io.Copy(io.Discard, res.Body)
			res.Body.Close()
			if res.Header.Get("Cache-Control") != "" {
				t.Fatal("non-static cached", path)
			}
		}
		res = request(t, c, "/style.css", "", "", "Basic dGVzdDp0ZXN0")
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if res.Header.Get("Cache-Control") != "" {
			t.Fatal("authenticated request cached")
		}
	})
	t.Run("per-ip-total-and-rate", func(t *testing.T) {
		c2, c3, c4 := client("127.0.0.2"), client("127.0.0.3"), client("127.0.0.4")
		defer c2.CloseIdleConnections()
		defer c3.CloseIdleConnections()
		defer c4.CloseIdleConnections()
		start := time.Now()
		first := request(t, c2, "/large.bin", "", "", "")
		defer first.Body.Close()
		if first.StatusCode != 200 {
			t.Fatal(first.StatusCode)
		}
		same := request(t, c2, "/large.bin", "", "", "")
		io.Copy(io.Discard, same.Body)
		same.Body.Close()
		if same.StatusCode != 429 {
			t.Fatal("single IP limit not enforced", same.StatusCode)
		}
		second := request(t, c3, "/large.bin", "", "", "")
		defer second.Body.Close()
		if second.StatusCode != 200 {
			t.Fatal(second.StatusCode)
		}
		total := request(t, c4, "/large.bin", "", "", "")
		io.Copy(io.Discard, total.Body)
		total.Body.Close()
		if total.StatusCode != 429 {
			t.Fatal("site limit not enforced", total.StatusCode)
		}
		done := make(chan bool, 1)
		go func() { body, e := io.ReadAll(second.Body); done <- e == nil && bytes.Equal(body, large) }()
		body, e := io.ReadAll(first.Body)
		if e != nil || !bytes.Equal(body, large) || !<-done {
			t.Fatal("rate-limited response incomplete")
		}
		if time.Since(start) < 2*time.Second {
			t.Fatal("rate limit had no actual effect")
		}
	})
	t.Run("changed-policy-and-disabled-recovery", func(t *testing.T) {
		site.Settings.TrafficLimits = nil
		site.Settings.DeniedPaths = nil
		site.Settings.StaticCache = nil
		site.Settings.Compression = &core.SiteCompression{Enabled: false, Level: 6, MinBytes: 256}
		site.Settings.Hotlink.AllowEmpty = false
		site.Settings.Hotlink.Status = 404
		writeConfig(t)
		if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
		ready(t)
		check(t, "/private/x.txt", "", 200)
		check(t, "/image.png", "", 404)
		check(t, "/image.png", "<absent>", 404)
		check(t, "/image.png", "https://"+site.Domain, 200)
		res := request(t, c, "/style.css", "https://"+site.Domain, "gzip", "")
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if !bytes.Equal(body, asset) || res.Header.Get("Content-Encoding") != "" || res.Header.Get("Cache-Control") != "" {
			t.Fatal("disabled gzip/cache remained", res.Header)
		}
		start := time.Now()
		res = request(t, c, "/large.bin", "", "", "")
		body, _ = io.ReadAll(res.Body)
		res.Body.Close()
		if !bytes.Equal(body, large) || time.Since(start) > 2*time.Second {
			t.Fatal("disabled rate remained")
		}
	})
}
