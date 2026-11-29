//go:build linux

package executor

import (
 "context"
	"bytes"
	"encoding/json"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func workerWAFCandidateFixture(t *testing.T, mode string) (*Service, siteWorkerTransactionRecord, string) {
	t.Helper()
	s, _ := wafLegacyVersionFixture(t, core.WAFVersion, func(cfg *core.WAFConfig) {
		cfg.Policy.Mode = mode
	})
	s.Config.SitesDir = t.TempDir()
	v := snapshotFixture(t)
	public := filepath.Join(s.Config.SitesDir, v.OldSite.ID, "public")
	if err := os.MkdirAll(public, 0750); err != nil {
		t.Fatal(err)
	}
	old, err := s.renderManagedSiteConfig(context.Background(), v.OldSite, public, true)
	if err != nil {
		t.Fatal(err)
	}
	v.Nginx = []byte(old)
	base, err := renderSiteConfig(v.Request.Site, public)
	if err != nil {
		t.Fatal(err)
	}
	v.CandidateNginx = []byte(base)
	v.SHA = siteWorkerSnapshotHash(v)
	return s, v, public
}

func TestSiteWorkerCandidateContainsScopedWAFAndHonorsDisabledSite(t *testing.T) {
	for _, mode := range []string{"block", "observe", "off"} {
		t.Run(mode, func(t *testing.T) {
			s, v, public := workerWAFCandidateFixture(t, mode)
			content, err := s.renderManagedSiteConfig(context.Background(), v.Request.Site, public, true)
			if err != nil {
				t.Fatal(err)
			}
			want := wafCCSiteBegin + wafCCSiteLines(mode) + wafCCSiteEnd
			if strings.Count(content, want) != strings.Count(content, "server {\n") || bytes.Equal([]byte(content), v.CandidateNginx) {
				t.Fatal("transaction candidate lost the scoped managed CC directive")
			}
			v.CandidateNginx = []byte(content)
			got, err := s.siteWorkerCandidateNginx(context.Background(), v)
			if err != nil || !bytes.Equal(got, []byte(content)) {
				t.Fatal("complete saved candidate changed", err)
			}
			disabled, err := s.renderManagedSiteConfig(context.Background(), v.Request.Site, public, false)
			if err != nil || disabled != "# managed by panel; site="+v.Request.Site.ID+"; disabled\n" {
				t.Fatal("disabled website emitted a server or WAF block", err)
			}
			optOut := v.Request.Site
			value := false
			optOut.Settings.WAFEnabled = &value
			disabledWAF, err := s.renderManagedSiteConfig(context.Background(), optOut, public, true)
			if err != nil || strings.Contains(disabledWAF, wafCCSiteBegin) || !strings.Contains(disabledWAF, "panel-waf-disabled") {
				t.Fatal("explicit WAF opt-out was not preserved", err)
			}
		})
	}
}

func TestSiteWorkerLegacyWAFCandidateRecoversExactBytesWithoutChangingSnapshot(t *testing.T) {
	for _, mode := range []string{"block", "observe", "off"} {
		t.Run(mode, func(t *testing.T) {
			s, v, public := workerWAFCandidateFixture(t, mode)
			original, _ := json.Marshal(v)
			candidate, err := s.siteWorkerCandidateNginx(context.Background(), v)
			if err != nil {
				t.Fatal(err)
			}
			want, err := s.renderManagedSiteConfig(context.Background(), v.Request.Site, public, true)
			if err != nil || !bytes.Equal(candidate, []byte(want)) || bytes.Equal(candidate, v.CandidateNginx) {
				t.Fatal("legacy candidate did not resolve to the exact published config", err)
			}
			after, _ := json.Marshal(v)
			if !bytes.Equal(original, after) || v.SHA != siteWorkerSnapshotHash(v) {
				t.Fatal("legacy recovery rewrote the authenticated snapshot")
			}
			path := filepath.Join(s.Config.ConfDir, v.Request.Site.ID+".conf")
			if err := os.WriteFile(path, candidate, 0644); err != nil {
				t.Fatal(err)
			}
			if err := allowedSnapshotFile(path, workerFileSnapshot{true, v.Nginx}, workerFileSnapshot{true, candidate}); err != nil {
				t.Fatal("normal WAF-preserving publication rejected", err)
			}
			foreign := append(append([]byte{}, candidate...), []byte("# external administrator change\n")...)
			if err := os.WriteFile(path, foreign, 0644); err != nil {
				t.Fatal(err)
			}
			if err := allowedSnapshotFile(path, workerFileSnapshot{true, v.Nginx}, workerFileSnapshot{true, candidate}); err == nil {
				t.Fatal("legacy compatibility accepted unrelated external changes")
			}
			actual, _ := os.ReadFile(path)
			if !bytes.Equal(actual, foreign) {
				t.Fatal("verification overwrote an external config")
			}
		})
	}
}

func TestSiteWorkerLegacyWAFCandidateRejectsChangedOldConfigOrPolicy(t *testing.T) {
	for _, fault := range []string{"old-config", "old-CC-block", "saved-policy"} {
		t.Run(fault, func(t *testing.T) {
			s, v, _ := workerWAFCandidateFixture(t, "block")
			switch fault {
			case "old-config":
				v.Nginx = append(v.Nginx, []byte("# unaccounted old config\n")...)
			case "old-CC-block":
				v.Nginx = []byte(strings.Replace(string(v.Nginx), wafCCSiteLines("block"), "  limit_req_dry_run $foreign;\n", 1))
			case "saved-policy":
				manifest, err := s.readSoftwareManifest("nginx-waf")
				if err != nil {
					t.Fatal(err)
				}
				cfg, err := core.DecodeWAFConfig(manifest.Settings)
				if err != nil {
					t.Fatal(err)
				}
				cfg.Policy.Mode = "observe"
				manifest.Settings = core.WAFSettings(cfg)
				data, _ := json.Marshal(manifest)
				if err := os.WriteFile(s.softwareManifestPath("nginx-waf"), data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.siteWorkerCandidateNginx(context.Background(), v); err == nil {
				t.Fatal("unproven legacy policy/config drift accepted", fault)
			}
		})
	}
}
