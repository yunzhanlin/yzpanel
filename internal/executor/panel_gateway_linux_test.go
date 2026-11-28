//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"local/panel/internal/core"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func gatewayFixturePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return port
}

func gatewayFixtureProcess(t *testing.T, config string) (*exec.Cmd, func()) {
	t.Helper()
	if out, err := exec.Command("/usr/sbin/nginx", "-t", "-c", config).CombinedOutput(); err != nil {
		t.Fatalf("standalone configuration rejected: %s %v", out, err)
	}
	cmd := exec.Command("/usr/sbin/nginx", "-c", config, "-g", "daemon off;")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		_ = cmd.Process.Signal(syscall.SIGQUIT)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	}
	t.Cleanup(stop)
	return cmd, stop
}

func gatewayFixtureResponse(t *testing.T, client *http.Client, address, host string, headers map[string]string) (int, string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		req, _ := http.NewRequest(http.MethodGet, address, nil)
		req.Host = host
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		res, err := client.Do(req)
		if err == nil {
			b, err := io.ReadAll(io.LimitReader(res.Body, 4096))
			res.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			return res.StatusCode, string(b)
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// Exercise separate real Nginx masters, the actual standalone release template,
// and a real proxy hop. This is protocol/isolation proof, not installed-panel
// migration proof; the independent Debian acceptance uses the real Core API.
func TestPanelGatewayRealNginxProcessAndEntryIsolation(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("real gateway isolation requires the isolated root Linux QA environment")
	}
	if _, err := os.Stat("/usr/sbin/nginx"); err != nil {
		t.Skip("distribution Nginx is required")
	}
	defaultsBefore := gatewayDefaultDirectoryMetadata()
	root := t.TempDir()
	if err := os.Chmod(root, 0755); err != nil {
		t.Fatal(err)
	}
	gate := filepath.Join(root, "gateway")
	web := filepath.Join(root, "website")
	for _, p := range []string{gate, web, filepath.Join(gate, "client"), filepath.Join(gate, "proxy")} {
		if err := os.MkdirAll(p, 0755); err != nil {
			t.Fatal(err)
		}
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"path": r.URL.Path, "host": r.Host, "real_ip": r.Header.Get("X-Real-IP"), "proto": r.Header.Get("X-Forwarded-Proto"), "connection": r.Header.Get("X-Panel-Connection")})
	}))
	defer upstream.Close()
	port := gatewayFixturePort(t)
	webPort := gatewayFixturePort(t)
	entry := core.ID()[:10]
	access, err := renderPanelAccess(core.PanelAccess{Domain: "panel.localhost", Port: 19443, HTTPEnabled: true, HTTPIP: "127.0.0.1", HTTPPort: port, HTTPEntry: entry})
	if err != nil {
		t.Fatal(err)
	}
	access = strings.ReplaceAll(access, "listen 0.0.0.0:", "listen 127.0.0.1:")
	access = strings.ReplaceAll(access, "http://127.0.0.1:19100", upstream.URL)
	if err := os.WriteFile(filepath.Join(gate, "access.conf"), []byte(access), 0600); err != nil {
		t.Fatal(err)
	}
	configuration := strings.NewReplacer("/run/panel-gateway/nginx.pid", filepath.Join(gate, "nginx.pid"), "/var/log/panel-gateway/error.log", filepath.Join(gate, "error.log"), "/var/cache/panel-gateway/client", filepath.Join(gate, "client"), "/var/cache/panel-gateway/proxy", filepath.Join(gate, "proxy"), "/var/cache/panel-gateway/fastcgi", filepath.Join(gate, "fastcgi"), "/var/cache/panel-gateway/uwsgi", filepath.Join(gate, "uwsgi"), "/var/cache/panel-gateway/scgi", filepath.Join(gate, "scgi"), "/run/panel-gateway/health.sock", filepath.Join(gate, "health.sock"), "/etc/panel/panel-access.conf", filepath.Join(gate, "access.conf")).Replace(PanelGatewayMainConfiguration())
	gateConfig := filepath.Join(gate, "nginx.conf")
	if err := os.WriteFile(gateConfig, []byte(configuration), 0600); err != nil {
		t.Fatal(err)
	}
	webConfig := filepath.Join(web, "nginx.conf")
	webConf := fmt.Sprintf("pid %s; error_log %s; events {worker_connections 32;} http {access_log off; client_body_temp_path %s; proxy_temp_path %s; fastcgi_temp_path %s; uwsgi_temp_path %s; scgi_temp_path %s; server {listen 127.0.0.1:%d; return 200 'website';}}", filepath.Join(web, "nginx.pid"), filepath.Join(web, "error.log"), filepath.Join(web, "client"), filepath.Join(web, "proxy"), filepath.Join(web, "fastcgi"), filepath.Join(web, "uwsgi"), filepath.Join(web, "scgi"), webPort)
	if err := os.WriteFile(webConfig, []byte(webConf), 0600); err != nil {
		t.Fatal(err)
	}
	gateway, _ := gatewayFixtureProcess(t, gateConfig)
	website, stopWebsite := gatewayFixtureProcess(t, webConfig)
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
	t.Cleanup(client.CloseIdleConnections)
	base := "http://127.0.0.1:" + strconv.Itoa(port)
	if code, body := gatewayFixtureResponse(t, client, "http://127.0.0.1:"+strconv.Itoa(webPort), "127.0.0.1", nil); code != 200 || body != "website" {
		t.Fatal(code, body)
	}
	for _, p := range []string{"/", "/api/private", "/wrongEntry/", "/" + entry + "suffix/"} {
		if code, _ := gatewayFixtureResponse(t, client, base+p, "127.0.0.1", nil); code != 404 {
			t.Fatalf("missing/wrong entry %s returned %d", p, code)
		}
	}
	if code, _ := gatewayFixtureResponse(t, client, base+"/"+entry+"/api/private", "192.0.2.20", nil); code != 404 {
		t.Fatal("wrong Host accepted", code)
	}
	if code, _ := gatewayFixtureResponse(t, client, base+"/"+entry, "127.0.0.1", nil); code != 302 {
		t.Fatal("entry canonical redirect missing", code)
	}
	// A real second HTTP hop models a reverse proxy or differently numbered
	// SSH forward. Canonicalization must retain that caller-visible origin.
	target, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	var hops atomic.Int32
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hops.Add(1)
		proxy.ServeHTTP(w, r)
	}))
	defer front.Close()
	redirect, err := client.Get(front.URL + "/" + entry)
	if err != nil {
		t.Fatal(err)
	}
	redirect.Body.Close()
	if redirect.StatusCode != http.StatusFound || redirect.Header.Get("Location") != "/"+entry+"/" {
		t.Fatal("canonical redirect leaked the internal listener/origin", redirect.StatusCode, redirect.Header.Get("Location"))
	}
	following := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 3 * time.Second}
	t.Cleanup(following.CloseIdleConnections)
	priorHops := hops.Load()
	landed, err := following.Get(front.URL + "/" + entry)
	if err != nil {
		t.Fatal(err)
	}
	landedBody, err := io.ReadAll(io.LimitReader(landed.Body, 4096))
	landed.Body.Close()
	frontURL, _ := url.Parse(front.URL)
	var forwarded map[string]string
	decodeErr := json.Unmarshal(landedBody, &forwarded)
	if err != nil || decodeErr != nil || landed.StatusCode != 200 || landed.Request.URL.Host != frontURL.Host || landed.Request.URL.Path != "/"+entry+"/" || hops.Load()-priorHops != 2 || forwarded["host"] != frontURL.Host || forwarded["path"] != "/" {
		t.Fatal("forwarded redirect failed to retain origin/path/prefix", err, decodeErr, landed.Request.URL, hops.Load()-priorHops, forwarded)
	}
	code, body := gatewayFixtureResponse(t, client, base+"/"+entry+"/api/private", "127.0.0.1", map[string]string{"X-Real-IP": "192.0.2.1", "X-Forwarded-Proto": "https", "X-Panel-Connection": "forged"})
	var seen map[string]string
	_ = json.Unmarshal([]byte(body), &seen)
	if code != 200 || seen["path"] != "/api/private" || seen["real_ip"] != "127.0.0.1" || seen["proto"] != "http" || seen["connection"] != "public-http" {
		t.Fatal("proxy security or prefix changed", code, seen)
	}
	pid, err := os.ReadFile(filepath.Join(gate, "nginx.pid"))
	if err != nil || strings.TrimSpace(string(pid)) != strconv.Itoa(gateway.Process.Pid) || gateway.Process.Pid == website.Process.Pid {
		t.Fatal("gateway does not own its separate PID", err)
	}
	if !reflect.DeepEqual(defaultsBefore, gatewayDefaultDirectoryMetadata()) {
		t.Fatal("isolated gateway fixture modified distribution temporary directories")
	}
	stopWebsite()
	res, err := client.Get("http://127.0.0.1:" + strconv.Itoa(webPort))
	if err == nil {
		res.Body.Close()
		t.Fatal("website still listening after its process stopped")
	}
	if code, _ := gatewayFixtureResponse(t, client, base+"/"+entry+"/api/private", "127.0.0.1", nil); code != 200 {
		t.Fatal("website stop removed control gateway", code)
	}
	if err := syscall.Kill(gateway.Process.Pid, 0); err != nil {
		t.Fatal("gateway PID changed or exited", err)
	}
	unixClient := &http.Client{Transport: &http.Transport{Proxy: nil, DialContext: func(ctx context.Context, _ string, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(gate, "health.sock"))
	}}, Timeout: time.Second}
	t.Cleanup(unixClient.CloseIdleConnections)
	if code, body := gatewayFixtureResponse(t, unixClient, "http://gateway/health", "gateway", nil); code != 200 || !strings.Contains(body, `"component":"panel-gateway"`) {
		t.Fatal("private gateway health socket unavailable", code, body)
	}
	if code, _ := gatewayFixtureResponse(t, unixClient, "http://gateway/api/private", "gateway", nil); code != 404 {
		t.Fatal("health socket exposed proxy API", code)
	}
}

func gatewayDefaultDirectoryMetadata() map[string]string {
	out := map[string]string{}
	for _, name := range []string{"body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		path := filepath.Join("/var/lib/nginx", name)
		st, e := os.Lstat(path)
		if os.IsNotExist(e) {
			out[path] = "missing"
			continue
		}
		if e != nil {
			out[path] = e.Error()
			continue
		}
		stat, ok := st.Sys().(*syscall.Stat_t)
		if !ok {
			out[path] = "unknown"
			continue
		}
		out[path] = fmt.Sprintf("%d:%d:%o", stat.Uid, stat.Gid, st.Mode().Perm())
	}
	return out
}
