//go:build linux

package executor

import (
	"bytes"
	"context"
	"local/panel/internal/core"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func blockedWebService(t *testing.T, source string) *Service {
	t.Helper()
	s := testService(t, func(context.Context, string, ...string) (string, error) {
		t.Fatal("protected Web mutation executed a command")
		return "", nil
	})
	s.Config.SystemRoot = t.TempDir()
	s.Config.SecurityDir = filepath.Join(t.TempDir(), "security-apps")
	s.Config.NginxConf = filepath.Join(t.TempDir(), "nginx.conf")
	if err := os.WriteFile(s.Config.NginxConf, []byte("events {}\nhttp {\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	s.siteApplyQueueStarted = true
	s.siteApplyQueueWake = make(chan struct{}, 1)
	switch source {
	case "queued", "running", "needs_attention":
		in := siteApplyInput()
		if _, err := s.enqueueSiteApply(in); err != nil {
			t.Fatal(err)
		}
		items, err := readSiteApplyRecords(s.siteApplyDir())
		if err != nil {
			t.Fatal(err)
		}
		items[0].State = source
		if err := s.saveSiteApply(items[0]); err != nil {
			t.Fatal(err)
		}
	case "orphan-snapshot":
		if err := s.saveSiteWorkerTransaction(snapshotFixture(t)); err != nil {
			t.Fatal(err)
		}
	case "corrupt-receipt":
		if err := os.MkdirAll(s.siteApplyDir(), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(s.siteApplyDir(), core.ID()+".json"), []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
	case "corrupt-snapshot":
		v := snapshotFixture(t)
		if err := s.saveSiteWorkerTransaction(v); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(s.siteWorkerTransactionDir(), v.ID+".json"), []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func TestSharedWebGuardBlocksEveryWriterBeforeCommandsOrFiles(t *testing.T) {
	for _, source := range []string{"queued", "running", "needs_attention", "orphan-snapshot", "corrupt-receipt", "corrupt-snapshot"} {
		t.Run(source, func(t *testing.T) {
			s := blockedWebService(t, source)
			ctx := context.Background()
			add := func(string) { t.Fatal("protected writer reported execution") }
			checks := []struct {
				name string
				call func() error
			}{
				{"waf-install", func() error { return s.applyWAF(ctx, nil, true, add) }},
				{"waf-configure", func() error { return s.applyWAF(ctx, nil, false, add) }},
				{"waf-remove", func() error { return s.uninstallWAF(ctx, add) }},
				{"waf-includes", func() error { _, err := s.ensureWAFIncludes(); return err }},
				{"apache-waf", func() error { return s.apacheModuleWAF(ctx, true) }},
				{"analytics", func() error { return s.enableAnalyticsLogs(ctx) }},
				{"load-balancer-save", func() error { _, err := s.moduleLoadBalance(ctx, "save", core.AppModuleInput{}); return err }},
				{"load-balancer-remove", func() error { _, err := s.moduleLoadBalance(ctx, "remove", core.AppModuleInput{}); return err }},
				{"panel-entry", func() error { _, err := s.applyPanelAccess(ctx, core.PanelAccess{}); return err }},
				{"nginx-switch", func() error { _, err := s.switchNginx(ctx, core.ID(), "", nil); return err }},
			}
			for _, check := range checks {
				if err := check.call(); err == nil || !strings.Contains(err.Error(), "共享 Web") {
					t.Fatalf("%s bypassed guard: %v", check.name, err)
				}
			}
			for _, id := range []string{"apache-waf", "website-analytics", "website-statistics-v2"} {
				for _, action := range []string{"install", "configure", "uninstall"} {
					if err := s.appModuleLifecycle(ctx, id, action, nil, add); err == nil || !strings.Contains(err.Error(), "共享 Web") {
						t.Fatal(id, action, err)
					}
				}
			}
			b, err := os.ReadFile(s.Config.NginxConf)
			if err != nil || string(b) != "events {}\nhttp {\n}\n" {
				t.Fatal("Nginx configuration overwritten", err)
			}
			entries, err := os.ReadDir(s.Config.SystemRoot)
			if err != nil || len(entries) != 0 {
				t.Fatal("protected software created files", entries, err)
			}
		})
	}
}

func TestSharedWebRoutesRejectBeforeWaitingForRunningSiteLock(t *testing.T) {
	s := blockedWebService(t, "running")
	m := http.NewServeMux()
	s.softwareRoutes(m)
	s.panelAccessRoutes(m)
	s.appModuleRoutes(m)
	if err := moduleWrite(filepath.Join(s.moduleDir("load-balance"), "installed.json"), map[string]string{"id": "load-balance"}); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, path := range []string{"/v1/software/nginx-waf/configure", "/v1/software/apache-waf/install", "/v1/software/website-analytics/install", "/v1/software/website-statistics-v2/install", "/v1/panel-access/apply", "/v1/app-modules/load-balance/save", "/v1/app-modules/load-balance/remove"} {
		w := httptest.NewRecorder()
		done := make(chan struct{})
		go func() { m.ServeHTTP(w, httptest.NewRequest("POST", path, bytes.NewBufferString("{}"))); close(done) }()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("request waited for running site lock", path)
		}
		if w.Code != 409 || !strings.Contains(w.Body.String(), "任务详情") {
			t.Fatal(path, w.Code, w.Body.String())
		}
	}
}

func TestSharedWebRoutesCancelLockWaitWithoutExecutingOrLeakingLocks(t *testing.T) {
	paths := []string{"/v1/software/nginx-waf/configure", "/v1/software/apache-waf/install", "/v1/software/website-analytics/install", "/v1/software/website-statistics-v2/install", "/v1/panel-access/apply", "/v1/app-modules/load-balance/save", "/v1/app-modules/load-balance/remove"}
	for _, held := range []string{"admission", "file", "service"} {
		for _, path := range paths {
			t.Run(held+path, func(t *testing.T) {
				s := blockedWebService(t, "")
				m := http.NewServeMux()
				s.softwareRoutes(m)
				s.panelAccessRoutes(m)
				s.appModuleRoutes(m)
				if err := moduleWrite(filepath.Join(s.moduleDir("load-balance"), "installed.json"), map[string]string{"id": "load-balance"}); err != nil {
					t.Fatal(err)
				}
				var release func()
				switch held {
				case "admission":
					s.siteMutationAdmissionMu.Lock()
					release = s.siteMutationAdmissionMu.Unlock
				case "file":
					f, err := nginxLockContext(context.Background(), s.Config.StateDir)
					if err != nil {
						t.Fatal(err)
					}
					release = func() { f.Close() }
				case "service":
					s.mu.Lock()
					release = s.mu.Unlock
				}
				defer func() {
					if release != nil {
						release()
					}
				}()
				ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
				defer cancel()
				w := httptest.NewRecorder()
				done := make(chan struct{})
				go func() {
					defer close(done)
					m.ServeHTTP(w, httptest.NewRequest("POST", path, bytes.NewBufferString("{}")).WithContext(ctx))
				}()
				select {
				case <-done:
				case <-time.After(time.Second):
					// Let a broken handler finish, without leaving a goroutine behind.
					release()
					release = nil
					select {
					case <-done:
					case <-time.After(time.Second):
					}
					t.Fatal("canceled request continued waiting for", held)
				}
				if w.Code != 409 || !strings.Contains(w.Body.String(), "context deadline exceeded") {
					t.Fatal(w.Code, w.Body.String())
				}
				release()
				release = nil
				probeCtx, probeCancel := context.WithTimeout(context.Background(), time.Second)
				defer probeCancel()
				unlock, err := s.lockWebMutationContext(probeCtx, true)
				if err != nil {
					t.Fatal("cancellation leaked a lock", err)
				}
				unlock()
				b, err := os.ReadFile(s.Config.NginxConf)
				if err != nil || string(b) != "events {}\nhttp {\n}\n" {
					t.Fatal("canceled request modified Nginx config", err)
				}
				entries, err := os.ReadDir(s.Config.SystemRoot)
				if err != nil || len(entries) != 0 {
					t.Fatal("canceled request created protected files", entries, err)
				}
				if _, err := os.Stat(filepath.Join(s.moduleDir("load-balance"), "last-report.json")); !os.IsNotExist(err) {
					t.Fatal("canceled request published a module report", err)
				}
			})
		}
	}
}

func TestSharedWebAdmissionKeepsNewSitePublicationAfterWrite(t *testing.T) {
	root := t.TempDir()
	s := New(Config{SystemRoot: root, SecurityDir: filepath.Join(root, "security"), StateDir: root, SitesDir: filepath.Join(root, "sites")})
	s.siteApplyQueueStarted = true
	s.siteApplyQueueWake = make(chan struct{}, 1)
	unlock, err := s.lockWebMutation(true)
	if err != nil {
		t.Fatal(err)
	}
	in := siteApplyInput()
	done := make(chan error, 1)
	go func() { _, err := s.enqueueSiteApply(in); done <- err }()
	select {
	case err := <-done:
		unlock()
		t.Fatal("site was admitted during shared write", err)
	case <-time.After(50 * time.Millisecond):
	}
	items, err := readSiteApplyRecords(s.siteApplyDir())
	if err != nil || len(items) != 0 {
		unlock()
		t.Fatal(items, err)
	}
	unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("site admission did not resume after shared write")
	}
	if err := s.sharedWebMutationGuard(); err == nil {
		t.Fatal("new durable receipt not protected")
	}
}

func TestSharedWebGuardReleasesAfterRecoveryAndKeepsUnrelatedOperationsAvailable(t *testing.T) {
	s := blockedWebService(t, "needs_attention")
	unlock, err := s.lockWebMutation(false)
	if err != nil {
		t.Fatal("unrelated operation blocked", err)
	}
	unlock()
	items, err := readSiteApplyRecords(s.siteApplyDir())
	if err != nil {
		t.Fatal(err)
	}
	items[0].State = "failed"
	items[0].Result.Restored = true
	if err := s.saveSiteApply(items[0]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ensureWAFIncludes(); err != nil {
		t.Fatal("recovered receipt blocks shared writes", err)
	}
	for _, id := range []string{"system-hardening", "intrusion-prevention", "file-monitor", "files-sync"} {
		if softwareWritesSharedWeb(id) {
			t.Fatal("unrelated software classified as Web writer", id)
		}
	}
	if moduleWritesSharedWeb("load-balance", "probe") || moduleWritesSharedWeb("load-balance", "history") {
		t.Fatal("read-only module operation blocked")
	}
}

func TestSharedModuleRouteReachesValidationWithOneExecutorLock(t *testing.T) {
	s := blockedWebService(t, "")
	mux := http.NewServeMux()
	s.appModuleRoutes(mux)
	if err := moduleWrite(filepath.Join(s.moduleDir("load-balance"), "installed.json"), map[string]string{"id": "load-balance"}); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"save", "remove"} {
		w := httptest.NewRecorder()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		done := make(chan struct{})
		go func() {
			defer close(done)
			req := httptest.NewRequest("POST", "/v1/app-modules/load-balance/"+action, bytes.NewBufferString("{}")).WithContext(ctx)
			mux.ServeHTTP(w, req)
		}()
		select {
		case <-done:
			cancel()
		case <-ctx.Done():
			cancel()
			t.Fatal("shared application handler did not reach validation", action)
		}
		if w.Code != 409 || !strings.Contains(w.Body.String(), "规范小写域名") {
			t.Fatalf("%s returned %d %q", action, w.Code, w.Body.String())
		}
	}
}
