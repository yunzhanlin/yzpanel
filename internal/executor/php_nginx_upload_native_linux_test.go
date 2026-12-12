//go:build linux

package executor

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

func TestPHPNginxUploadLimitThroughNativeIngress(t *testing.T) {
	if os.Getenv("PANEL_QA_NATIVE_NGINX_UPLOAD") != "1" {
		t.Skip("requires isolated Linux test host with native Nginx")
	}
	nginx, err := exec.LookPath("nginx")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	listener.Close()

	waf := false
	settings := core.DefaultPHPSettings()
	settings.PostMB = 2
	settings.SyncNginxUploadLimit = true
	configured := core.Site{ID: core.ID(), Domain: "upload-max.example.test", PHPVersionID: "php-8.5.10",
		Settings: core.DefaultSiteSettings(core.SiteSettings{PHP: &settings, WAFEnabled: &waf})}
	legacySettings := settings
	legacySettings.SyncNginxUploadLimit = false
	legacy := core.Site{ID: core.ID(), Domain: "upload-legacy.example.test", PHPVersionID: configured.PHPVersionID,
		Settings: core.DefaultSiteSettings(core.SiteSettings{PHP: &legacySettings, WAFEnabled: &waf})}

	var hosts strings.Builder
	for _, site := range []core.Site{configured, legacy} {
		config, err := renderSiteConfig(site, dir)
		if err != nil {
			t.Fatal(err)
		}
		config = strings.ReplaceAll(config, "127.0.0.1:19101;", address+";")
		config = strings.ReplaceAll(config, "/var/log/nginx/", dir+"/")
		hosts.WriteString(config)
	}
	conf := fmt.Sprintf("pid %q; error_log stderr; events {} http { log_format panel_site '$status'; %s }",
		filepath.Join(dir, "nginx.pid"), hosts.String())
	path := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(path, []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	args := []string{"-p", dir + "/", "-c", path}
	if out, err := exec.CommandContext(ctx, nginx, append(args, "-t")...).CombinedOutput(); err != nil {
		t.Fatalf("native Nginx rejected rendered config: %v %s", err, out)
	}
	cmd := exec.CommandContext(ctx, nginx, append(args, "-g", "daemon off; master_process off;")...)
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Signal(os.Interrupt)
		_ = cmd.Wait()
	}()
	base := "http://" + address
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		Proxy: nil, DisableKeepAlives: true, ExpectContinueTimeout: 2 * time.Second,
	}}
	var ready bool
	for attempt := 0; attempt < 25; attempt++ {
		probe, err := client.Get(base + siteHealthPath(configured))
		if err == nil {
			probe.Body.Close()
			ready = probe.StatusCode == http.StatusOK
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if !ready {
		t.Fatal("native Nginx test ingress is unavailable")
	}
	for _, tc := range []struct {
		site core.Site
		size int
		want int
	}{
		{configured, 1536 << 10, http.StatusOK},
		{configured, 2049 << 10, http.StatusRequestEntityTooLarge},
		{legacy, 1536 << 10, http.StatusRequestEntityTooLarge},
	} {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+siteHealthPath(tc.site), bytes.NewReader(make([]byte, tc.size)))
		if err != nil {
			t.Fatal(err)
		}
		req.Host = tc.site.Domain
		req.Header.Set("Expect", "100-continue")
		reply, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s rejected the request before reporting HTTP status: %v", tc.site.Domain, err)
		}
		_, _ = io.Copy(io.Discard, reply.Body)
		reply.Body.Close()
		if reply.StatusCode != tc.want {
			t.Errorf("%s with %d bytes returned HTTP %d, expected %d", tc.site.Domain, tc.size, reply.StatusCode, tc.want)
		}
	}
}
