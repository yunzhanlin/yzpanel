//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func wafPolicyFixture(t *testing.T) *Service {
	t.Helper()
	s := testService(t, func(_ context.Context, name string, args ...string) (string, error) {
		if name == "/usr/bin/systemctl" && strings.Join(args, " ") == "show nginx --property=ActiveState,MainPID" {
			return "ActiveState=active\nMainPID=1234\n", nil
		}
		return "", nil
	})
	s.Config.SystemRoot = t.TempDir()
	// TempDir inherits the process umask; these fixtures model private owned
	// roots even when the developer's login shell permits group writes.
	for _, path := range []string{s.Config.SystemRoot, filepath.Dir(s.Config.ConfDir)} {
		if err := os.Chmod(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	s.Config.SecurityDir = filepath.Join(s.Config.SystemRoot, "security")
	s.Config.NginxConf = filepath.Join(s.Config.SystemRoot, "nginx.conf")
	if err := os.MkdirAll(s.systemPath("/proc/1234"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(s.Config.NginxBin, s.systemPath("/proc/1234/exe")); err != nil {
		t.Fatal(err)
	}
	if e := os.WriteFile(s.Config.NginxConf, []byte("events {}\nhttp {\n}\n"), 0644); e != nil {
		t.Fatal(e)
	}
	return s
}
func TestWAFRevisionReplayLegacyAndRollback(t *testing.T) {
	s := wafPolicyFixture(t)
	site := core.Site{ID: core.ID(), Domain: "waf-policy.localhost"}
	content, e := renderSiteConfig(site, t.TempDir())
	if e != nil {
		t.Fatal(e)
	}
	sitePath := filepath.Join(s.Config.ConfDir, site.ID+".conf")
	if e = os.WriteFile(sitePath, []byte(content), 0644); e != nil {
		t.Fatal(e)
	}
	if e = s.applyWAF(context.Background(), nil, true, func(string) {}); e != nil {
		t.Fatal(e)
	}
	manifest, e := s.readSoftwareManifest("nginx-waf")
	if e != nil {
		t.Fatal(e)
	}
	cfg, e := core.DecodeWAFConfig(manifest.Settings)
	if e != nil {
		t.Fatal(e)
	}
	if cfg.Policy.Revision != 1 || manifest.Version != core.WAFVersion {
		t.Fatal("missing real migration", manifest)
	}
	cfg.Policy.Lists["ua_deny"] = []core.WAFEntry{{ID: core.ID(), Value: "test scanner", SiteID: site.ID}}
	raw := core.WAFSettings(cfg)
	if e = s.applyWAF(context.Background(), raw, false, func(string) {}); e != nil {
		t.Fatal(e)
	}
	if e = s.applyWAF(context.Background(), raw, false, func(string) {}); e != nil {
		t.Fatal("successful lost-ack retry rejected", e)
	}
	manifest, _ = s.readSoftwareManifest("nginx-waf")
	cfg, _ = core.DecodeWAFConfig(manifest.Settings)
	if cfg.Policy.Revision != 2 {
		t.Fatal("replay created another revision")
	}
	stale := core.WAFSettings(cfg)
	staleCfg := cfg
	staleCfg.Policy.Revision = 0
	staleCfg.Profile = "strict"
	if e = s.applyWAF(context.Background(), core.WAFSettings(staleCfg), false, func(string) {}); e == nil {
		t.Fatal("different stale draft accepted")
	}
	if e = s.applyWAF(context.Background(), map[string]any{"profile": "strict", "rate_per_second": 30}, false, func(string) {}); e != nil {
		t.Fatal(e)
	}
	manifest, _ = s.readSoftwareManifest("nginx-waf")
	cfg, _ = core.DecodeWAFConfig(manifest.Settings)
	if len(cfg.Policy.Lists["ua_deny"]) != 1 || cfg.Rate != 30 {
		t.Fatal("legacy client erased advanced policy", cfg)
	}
	h, v := wafFiles(s)
	oldH, _ := os.ReadFile(h)
	oldV, _ := os.ReadFile(v)
	oldSite, _ := os.ReadFile(sitePath)
	oldMain, _ := os.ReadFile(s.Config.NginxConf)
	oldManifest, _ := os.ReadFile(s.softwareManifestPath("nginx-waf"))
	s.Config.Run = func(_ context.Context, name string, args ...string) (string, error) {
		if name == s.Config.NginxBin {
			return "", errors.New("synthetic nginx -t failure")
		}
		return "", nil
	}
	cfg.Profile = "balanced"
	if e = s.applyWAF(context.Background(), core.WAFSettings(cfg), false, func(string) {}); e == nil {
		t.Fatal("invalid configuration reported applied")
	}
	for path, want := range map[string][]byte{h: oldH, v: oldV, sitePath: oldSite, s.Config.NginxConf: oldMain, s.softwareManifestPath("nginx-waf"): oldManifest} {
		got, _ := os.ReadFile(path)
		if string(got) != string(want) {
			t.Fatal("rollback changed previous configuration", path)
		}
	}
	_ = stale
	backups, e := os.ReadDir(filepath.Join(s.Config.SecurityDir, "waf-backups"))
	if e != nil || len(backups) != 4 {
		t.Fatal("persistent evidence missing or replay duplicated backup", len(backups), e)
	}
}
func TestWAFIncludesMigrateWithoutChangingOptOut(t *testing.T) {
	s := wafPolicyFixture(t)
	id := core.ID()
	path := filepath.Join(s.Config.ConfDir, id+".conf")
	old := "# managed by panel; site=" + id + "\nserver {\n  include /etc/panel/waf/server.d/*.conf;\n}\nserver {\n  include /etc/panel/waf/server.d/*.conf;\n}\n"
	os.WriteFile(path, []byte(old), 0644)
	if _, e := s.ensureWAFIncludes(); e != nil {
		t.Fatal(e)
	}
	got, _ := os.ReadFile(path)
	if strings.Count(string(got), "set $panel_waf_site "+id) != 2 {
		t.Fatal("TLS and HTTP server scopes not migrated")
	}
}

func TestWAFBodyPolicySurvivesOlderClientWithoutSilentErase(t *testing.T) {
	s := wafPolicyFixture(t)
	id := core.ID()
	path := filepath.Join(s.Config.ConfDir, id+".conf")
	if err := os.WriteFile(path, []byte("# managed by panel; site="+id+"\nserver {\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	old := core.DefaultWAFConfig()
	old.Policy.Revision = 7
	body := core.DefaultWAFBodyPolicy()
	body.Mode = "off"
	old.Body = &core.WAFBodyConfig{Sites: []core.WAFBodySitePolicy{{SiteID: id, Policy: body}}}
	if err := s.writeSoftwareManifest(softwareManifest{ID: "nginx-waf", Version: core.WAFVersion, Settings: core.WAFSettings(old), InstalledAt: core.Now()}); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []map[string]any{{"profile": "strict", "rate_per_second": 30}, core.WAFSettings(core.WAFConfig{Profile: old.Profile, Rate: old.Rate, Policy: old.Policy})} {
		got, err := s.prepareWAFSettings(raw, false)
		if err != nil || got.Body == nil || len(got.Body.Sites) != 1 || got.Body.Sites[0].SiteID != id {
			t.Fatal("older client erased independent body policy", err)
		}
	}
	if _, err := s.prepareWAFSettings(map[string]any{"body": map[string]any{"sites": []any{}, "engine_job_id": ""}}, false); err == nil {
		t.Fatal("body-only legacy request silently dropped")
	}
}

// Use benign loopback requests to two separate native Nginx website scopes.
func TestWAFReportKeywordReadsNativeNginxEvents(t *testing.T) {
	cfg := core.DefaultWAFConfig()
	cfg.Policy.Lists["ua_deny"] = []core.WAFEntry{{Value: "local-waf-qa", ID: core.ID()}}
	fixture := wafTestNginxFixture(t, cfg)
	requests := []struct{ site, path string }{
		{"a.localhost", "/qa/Documentation"}, {"a.localhost", "/qa/Contact"}, {"b.localhost", "/qa/Documentation"},
	}
	for _, check := range requests {
		status, _ := fixture.request(t, check.site, check.path, "", map[string]string{"User-Agent": "local-waf-qa"})
		if status != 403 {
			t.Fatal("local policy did not produce an actual event", status)
		}
	}
	s := testService(t, RunCommand)
	s.Config.SystemRoot = t.TempDir()
	p := s.systemPath("/var/log/nginx/panel-waf.log")
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	// The response may arrive before the Nginx access-log phase has written
	// the final record. Wait for the complete batch before taking a snapshot.
	deadline := time.Now().Add(5 * time.Second)
	var data []byte
	for {
		current, err := os.ReadFile(fixture.logPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(current), "\n") == len(requests) {
			data = current
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Nginx did not finish writing %d WAF events", len(requests))
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := os.WriteFile(p, data, 0600); err != nil {
		t.Fatal(err)
	}
	events, err := s.readWAFEvents(4*1024*1024, 5000)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, site string
		total      int
	}{
		{"documentation", strings.Repeat("a", 32), 1},
		{"CONTACT", strings.Repeat("b", 32), 0},
		{"A.LOCALHOST", "", 2},
		{"127.0.0.1", "", 3},
		{"local-waf-qa", "", 0},
	} {
		out, err := core.BuildWAFReport(events, url.Values{"keyword": {tt.name}, "site_id": {tt.site}}, time.Now())
		if err != nil || out.Total != tt.total || out.Filters.Keyword != tt.name {
			t.Fatalf("query %q failed: got %d, wanted %d: %v", tt.name, out.Total, tt.total, err)
		}
	}
	t.Log("native WAF event query reused recorded site, client IP and request path without matching discarded request headers")
}
