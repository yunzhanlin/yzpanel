//go:build linux

package executor

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"local/panel/internal/core"
)

func TestSiteRestoreNativePreservesWebPermissions(t *testing.T) {
	if os.Getenv("PANEL_NATIVE_SITE_RESTORE_TEST") != "1" {
		t.Skip("requires root and Nginx in a private Linux network namespace")
	}
	if os.Geteuid() != 0 {
		t.Fatal("native site restore fixture must run as root")
	}
	self, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal(err)
	}
	host, err := os.Readlink("/proc/1/ns/net")
	if err != nil || self == host {
		t.Fatalf("refusing fixed-port test in the host network namespace: %v", err)
	}
	account, err := user.Lookup("www-data")
	if err != nil {
		t.Fatal(err)
	}
	webGID, err := strconv.Atoi(account.Gid)
	if err != nil || webGID == 0 {
		t.Fatalf("invalid Nginx worker gid: %v", err)
	}
	siteUser, err := user.Lookup("nobody")
	if err != nil {
		t.Fatal(err)
	}
	siteUID, err := strconv.Atoi(siteUser.Uid)
	if err != nil || siteUID == 0 {
		t.Fatalf("invalid private site uid: %v", err)
	}
	originalBackups := siteBackups

	for _, test := range []struct {
		name      string
		uid, gid  int
		dir, file os.FileMode
	}{
		{"static_public", 0, 0, 0755, 0644},
		{"group_readable_site", siteUID, webGID, 0750, 0640},
	} {
		t.Run(test.name, func(t *testing.T) {
			base := t.TempDir()
			// Go's own test directory starts at 0700. Make only this fixture
			// traversable by the real www-data Nginx worker.
			for _, dir := range []string{filepath.Dir(base), base} {
				if err := os.Chmod(dir, 0755); err != nil {
					t.Fatal(err)
				}
			}
			siteBackups = filepath.Join(base, "backups")
			t.Cleanup(func() { siteBackups = originalBackups })
			waf := false
			site := core.Site{ID: core.ID(), Domain: "restore-mode.example.test", Status: "running",
				SettingsRevision: 1, Settings: core.SiteSettings{WAFEnabled: &waf}}
			sites := filepath.Join(base, "sites")
			siteDir := filepath.Join(sites, site.ID)
			public := filepath.Join(siteDir, "public")
			nested := filepath.Join(public, "assets")
			if err := os.MkdirAll(nested, 0755); err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{public, nested} {
				if err := os.Chown(path, test.uid, test.gid); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, test.dir); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(siteDir, ".panel-site.json"), []byte(`{"id":"`+site.ID+`"}`), 0600); err != nil {
				t.Fatal(err)
			}
			contents := map[string]string{"index.html": "original home", "assets/value.txt": "original asset"}
			for path, body := range contents {
				target := filepath.Join(public, path)
				if err := os.WriteFile(target, []byte(body), test.file); err != nil {
					t.Fatal(err)
				}
				if err := os.Chown(target, test.uid, test.gid); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(target, test.file); err != nil {
					t.Fatal(err)
				}
			}
			httpClient := startSiteRestoreNativeNginx(t, base, site, public)
			for path, body := range contents {
				checkSiteRestoreNativeHTTP(t, httpClient, site, "/"+path, body)
			}
			service := New(Config{SitesDir: sites, StateDir: filepath.Join(base, "state")})
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			backup, err := service.createSiteBackup(ctx, core.SiteBackup{ID: core.ID(), SiteID: site.ID})
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(public, "index.html"), []byte("changed before restore"), test.file); err != nil {
				t.Fatal(err)
			}
			checkSiteRestoreNativeHTTP(t, httpClient, site, "/", "changed before restore")
			job := core.ID()
			if test.name == "group_readable_site" {
				work := filepath.Join(siteDir, filePrivate, "site-restores", job, "new")
				if err = os.MkdirAll(work, 0700); err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(filepath.Join(work, "partial"), []byte("unfinished extraction"), 0600); err != nil {
					t.Fatal(err)
				}
				root, err := os.OpenRoot(siteDir)
				if err != nil {
					t.Fatal(err)
				}
				original, err := siteRestoreDirectory(root, "public")
				root.Close()
				if err != nil {
					t.Fatal(err)
				}
				state := filepath.Join(base, "state", "site-restores")
				if err = os.MkdirAll(state, 0700); err != nil {
					t.Fatal(err)
				}
				request := core.SiteRestoreRequest{JobID: job, Site: site, Backup: backup}
				receipt := siteRestoreReceipt{JobID: job, SiteID: site.ID, BackupID: backup.ID, State: "staging",
					Exchange: &siteRestoreExchange{Original: original, RequestSHA: core.SiteRestoreRequestSHA(request)}}
				if err = saveSiteRestoreReceipt(filepath.Join(state, job+".json"), receipt); err != nil {
					t.Fatal(err)
				}
			}
			previousMask := syscall.Umask(0027)
			defer syscall.Umask(previousMask)
			result, err := service.restoreSiteBackup(ctx, core.SiteRestoreRequest{JobID: job, Site: site, Backup: backup})
			if err != nil {
				checkSiteRestoreNativeHTTP(t, httpClient, site, "/", "changed before restore")
				t.Fatalf("native site restore: %v; steps: %v", err, result.Steps)
			}
			for path, body := range contents {
				checkSiteRestoreNativeHTTP(t, httpClient, site, "/"+path, body)
			}
			for path, mode := range map[string]os.FileMode{
				public: test.dir, nested: test.dir,
				filepath.Join(public, "index.html"): test.file, filepath.Join(nested, "value.txt"): test.file,
			} {
				info, err := os.Stat(path)
				if err != nil {
					t.Fatal(err)
				}
				st := info.Sys().(*syscall.Stat_t)
				if info.Mode().Perm() != mode || int(st.Uid) != test.uid || int(st.Gid) != test.gid {
					t.Fatalf("wrong restored ownership or mode for %s: %v %d:%d", path, info.Mode().Perm(), st.Uid, st.Gid)
				}
			}
			previousDir := filepath.Join(siteDir, filePrivate, "site-restores", job, "previous")
			previous, err := os.ReadFile(filepath.Join(previousDir, "index.html"))
			if err != nil || string(previous) != "changed before restore" {
				t.Fatalf("pre-restore tree not retained: %v", err)
			}
		})
	}
}

func startSiteRestoreNativeNginx(t *testing.T, base string, site core.Site, public string) *http.Client {
	t.Helper()
	config, err := renderSiteConfig(site, public)
	if err != nil {
		t.Fatal(err)
	}
	config = strings.ReplaceAll(config, "/var/log/nginx/", base+"/")
	var temporary strings.Builder
	for _, kind := range []string{"client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		fmt.Fprintf(&temporary, "%s_temp_path %s;\n", kind, strconv.Quote(filepath.Join(base, kind+"-temp")))
	}
	pid := strconv.Quote(filepath.Join(base, "nginx.pid"))
	errorLog := strconv.Quote(filepath.Join(base, "error.log"))
	conf := fmt.Sprintf("user www-data; daemon off; worker_processes 1; pid %s; error_log %s; events {worker_connections 64;} http { log_format panel_site '$status'; %s %s }", pid, errorLog, temporary.String(), config)
	file := filepath.Join(base, "nginx.conf")
	if err := os.WriteFile(file, []byte(conf), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/usr/sbin/nginx", "-p", base, "-c", file)
	output, err := os.Create(filepath.Join(base, "startup.log"))
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = output, output
	err = cmd.Start()
	output.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Signal(syscall.SIGTERM); _ = cmd.Wait() })
	client := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	t.Cleanup(client.CloseIdleConnections)
	end := time.Now().Add(6 * time.Second)
	for time.Now().Before(end) {
		req, _ := http.NewRequest("GET", siteURL(site, siteHealthPath(site)), nil)
		req.Host = site.Domain
		if response, err := client.Do(req); err == nil {
			response.Body.Close()
			if response.StatusCode == 200 {
				return client
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	data, _ := os.ReadFile(filepath.Join(base, "startup.log"))
	t.Fatalf("private Nginx did not become ready: %s", data)
	return nil
}

func checkSiteRestoreNativeHTTP(t *testing.T, client *http.Client, site core.Site, path, want string) {
	t.Helper()
	req, _ := http.NewRequest("GET", siteURL(site, path), nil)
	req.Host = site.Domain
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 4096))
	if err != nil || response.StatusCode != 200 || string(body) != want {
		t.Fatalf("native Nginx at %s: HTTP %d %q; %v", path, response.StatusCode, body, err)
	}
}
