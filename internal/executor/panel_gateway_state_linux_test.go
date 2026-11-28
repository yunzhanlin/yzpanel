//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"local/panel/internal/core"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestGatewayStagedProbeRequiresAdmissionAndExecutorReadiness(t *testing.T) {
	for _, fault := range []string{"", "bare-ready", "open-entry", "wrong-body", "executor-unready", "redirect"} {
		t.Run(fault, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasPrefix(r.URL.Path, "/Test123456/") {
					if fault == "bare-ready" {
						w.WriteHeader(200)
					} else {
						w.WriteHeader(404)
					}
					return
				}
				if r.URL.Path == "/Test123456/api/ready" {
					if fault == "executor-unready" {
						_, _ = w.Write([]byte(`{"status":"ok","executor":"unready"}`))
					} else {
						_, _ = w.Write([]byte(`{"status":"ok","executor":"ready"}`))
					}
					return
				}
				if fault == "open-entry" {
					w.WriteHeader(200)
					return
				}
				if fault == "redirect" {
					http.Redirect(w, r, "/Test123456/api/ready", 302)
					return
				}
				w.Header().Set("Retry-After", "5")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(503)
				if fault == "wrong-body" {
					_, _ = w.Write([]byte(`{"error":"unavailable"}`))
				} else {
					_, _ = w.Write([]byte(`{"error":"面板正在验证更新，请稍后重试"}`))
				}
			}))
			defer server.Close()
			err := verifyStagedGateway(context.Background(), server.Client(), server.URL, "/Test123456", true)
			if (fault == "") != (err == nil) {
				t.Fatal("incorrect staged gateway admission", fault, err)
			}
		})
	}
}

func TestGatewayStagingRequiresCommittedRootReceiptAndMatchingCurrent(t *testing.T) {
	s, _ := gatewayStateFixture(t)
	t.Setenv("PANEL_INSTALLER_STAGING", "1")
	for _, d := range []string{"/var/lib/panel-installer", "/opt/panel"} {
		if err := os.MkdirAll(s.systemPath(d), 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(s.systemPath("/var/lib/panel-installer/core-staging.env"), []byte("PANEL_INSTALLER_STAGING=1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	current := s.systemPath("/opt/panel/current")
	if err := os.Symlink(s.systemPath("/opt/panel/releases/0.1.0-dev.319"), current); err != nil {
		t.Fatal(err)
	}
	for _, phase := range []string{"validating", "published"} {
		b, _ := json.Marshal(map[string]any{"format": 2, "nonce": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "phase": phase, "candidate": "0.1.0-dev.319", "update": map[string]any{"shared": map[string]any{}, "candidate": s.systemPath("/opt/panel/releases/0.1.0-dev.319")}})
		if err := os.WriteFile(s.systemPath("/var/lib/panel-installer/website.json"), b, 0600); err != nil {
			t.Fatal(err)
		}
		staged, err := s.gatewayInstallerStaging()
		if (phase == "published") != (err == nil && staged) {
			t.Fatal(phase, staged, err)
		}
	}
	if err := os.Remove(current); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(s.systemPath("/opt/panel/releases/0.1.0-dev.318"), current); err != nil {
		t.Fatal(err)
	}
	if staged, err := s.gatewayInstallerStaging(); err == nil || staged {
		t.Fatal("incorrect candidate admitted")
	}
}

func gatewayStateFixture(t *testing.T) (*Service, gatewayMigration) {
	t.Helper()
	root := t.TempDir()
	state := filepath.Join(root, "state")
	for _, d := range []string{state, filepath.Join(root, "etc/panel/gateway"), filepath.Join(root, "etc/nginx")} {
		if e := os.MkdirAll(d, 0755); e != nil {
			t.Fatal(e)
		}
	}
	s := New(Config{SystemRoot: root, SecurityDir: filepath.Join(root, "security"), StateDir: state, SitesDir: filepath.Join(root, "sites"), ConfDir: filepath.Join(root, "sites-enabled"), NginxConf: filepath.Join(root, "etc/nginx/nginx.conf"), NginxBin: "/selected/website-nginx"})
	// Tests replace Run after constructing the fixture. Timed validation must
	// follow that same private adapter instead of executing a placeholder path.
	s.Config.RunWait = func(ctx context.Context, wait time.Duration, name string, args ...string) (string, error) {
		bounded, cancel := context.WithTimeout(ctx, wait)
		defer cancel()
		return s.Config.Run(bounded, name, args...)
	}
	previous := []byte("events {}\nhttp {\n" + gatewayLegacyInclude + "}\n")
	if e := os.WriteFile(s.Config.NginxConf, previous, 0644); e != nil {
		t.Fatal(e)
	}
	v := core.PanelAccess{Domain: "panel.localhost", Port: 19443}
	rendered, e := renderPanelAccess(v)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(s.systemPath(panelAccessConfig), []byte(rendered), 0640); e != nil {
		t.Fatal(e)
	}
	j := gatewayMigration{Format: 1, ID: core.ID(), State: "prepared", PreviousMain: previous, CandidateMainSHA: core.Hash(strings.Replace(string(previous), gatewayLegacyInclude, "", 1)), AccessSHA: core.Hash(rendered), Access: v, NginxActive: true}
	return s, j
}
func TestGatewayMigrationRecordsBlockSharedWriters(t *testing.T) {
	for _, state := range []string{"prepared", "transferred", "restoring"} {
		t.Run(state, func(t *testing.T) {
			s, j := gatewayStateFixture(t)
			j.State = state
			if e := s.saveGatewayMigration(j); e != nil {
				t.Fatal(e)
			}
			if e := s.nginxPendingGuard(); e == nil {
				t.Fatal("unresolved migration admitted a writer")
			}
			if _, e := s.lockSiteWebMutation(context.Background()); e == nil {
				t.Fatal("unresolved migration admitted site write")
			}
		})
	}
}
func TestGatewayRecordsRejectUnsafeOrInconsistentState(t *testing.T) {
	for _, fault := range []string{"unknown-state", "bad-snapshot", "bad-id", "unknown-field", "linked", "hardlinked", "writable", "oversized", "committed-without-mode"} {
		t.Run(fault, func(t *testing.T) {
			s, j := gatewayStateFixture(t)
			switch fault {
			case "unknown-state":
				j.State = "anything"
			case "bad-snapshot":
				j.CandidateMainSHA = strings.Repeat("0", 64)
			case "bad-id":
				j.ID = "../escape"
			case "committed-without-mode":
				j.State = "committed"
			}
			b, _ := json.Marshal(j)
			if fault == "unknown-field" {
				b = append(b[:len(b)-1], []byte(`,"unexpected":true}`)...)
			}
			if fault == "oversized" {
				b = []byte(strings.Repeat(" ", 512*1024+1))
			}
			p := s.gatewayJournalPath()
			if e := os.WriteFile(p, b, 0600); e != nil {
				t.Fatal(e)
			}
			switch fault {
			case "linked":
				if e := os.Rename(p, p+".original"); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(p+".original", p); e != nil {
					t.Fatal(e)
				}
			case "hardlinked":
				if e := os.Link(p, p+".link"); e != nil {
					t.Fatal(e)
				}
			case "writable":
				if e := os.Chmod(p, 0666); e != nil {
					t.Fatal(e)
				}
			}
			if e := s.gatewayPendingGuard(); e == nil {
				t.Fatal("unsafe gateway state admitted writer")
			}
		})
	}
}
func TestGatewayIndependentRejectsLegacyWebsiteRestore(t *testing.T) {
	s, _ := gatewayStateFixture(t)
	b, _ := json.Marshal(gatewayMode{Format: 1, Mode: "independent"})
	if e := os.WriteFile(s.systemPath(gatewayModePath), b, 0600); e != nil {
		t.Fatal(e)
	}
	called := false
	s.Config.Run = func(context.Context, string, ...string) (string, error) { called = true; return "", nil }
	if _, e := s.checkNginxConfig(context.Background()); e == nil || called {
		t.Fatal("legacy backup was tested or reloaded instead of rejected")
	}
}
func TestGatewayAccessUsesFixedServiceWithoutWebsiteReload(t *testing.T) {
	s, _ := gatewayStateFixture(t)
	b, _ := json.Marshal(gatewayMode{Format: 1, Mode: "independent"})
	if e := os.WriteFile(s.systemPath(gatewayModePath), b, 0600); e != nil {
		t.Fatal(e)
	}
	website := []byte("events {}\nhttp {}\n")
	if e := os.WriteFile(s.Config.NginxConf, website, 0644); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(s.systemPath(gatewayMainConfig), []byte(PanelGatewayMainConfiguration()), 0640); e != nil {
		t.Fatal(e)
	}
	var calls []string
	s.Config.Run = func(_ context.Context, name string, args ...string) (string, error) {
		calls = append(calls, strings.Join(append([]string{name}, args...), " "))
		return "", nil
	}
	result, e := s.applyPanelAccess(context.Background(), core.PanelAccess{Domain: "panel.localhost", Port: 19443, Revision: 2})
	if e != nil || result.Status != "disabled" {
		t.Fatal(result, e)
	}
	if len(calls) != 2 || calls[0] != s.systemPath("/usr/sbin/nginx")+" -t -c "+s.systemPath(gatewayMainConfig) || calls[1] != "/usr/bin/systemctl reload panel-gateway" {
		t.Fatal("wrong gateway operation", calls)
	}
	after, e := os.ReadFile(s.Config.NginxConf)
	if e != nil || string(after) != string(website) {
		t.Fatal("website configuration changed", e)
	}
}

func TestGatewayFreshStagingRequiresCommittedReceipt(t *testing.T) {
	s, _ := gatewayStateFixture(t)
	t.Setenv("PANEL_INSTALLER_STAGING", "1")
	for _, d := range []string{"/var/lib/panel-installer", "/opt/panel"} {
		if err := os.MkdirAll(s.systemPath(d), 0755); err != nil {
			t.Fatal(err)
		}
	}
	env := s.systemPath("/var/lib/panel-installer/core-staging.env")
	if err := os.WriteFile(env, []byte("PANEL_INSTALLER_STAGING=1\nPANEL_INSTALLER_FIRST_BOOTSTRAP=1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(s.systemPath("/opt/panel/releases/0.1.0-dev.327"), s.systemPath("/opt/panel/current")); err != nil {
		t.Fatal(err)
	}
	for _, phase := range []string{"packages", "writing", "validating", "published", "complete"} {
		b := []byte(`{"format":1,"kind":"first-install","nonce":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","phase":"` + phase + `","candidate":"0.1.0-dev.327"}`)
		if err := os.WriteFile(s.systemPath("/var/lib/panel-installer/first.json"), b, 0600); err != nil {
			t.Fatal(err)
		}
		staged, err := s.gatewayInstallerStaging()
		if (phase == "published") != (err == nil && staged) {
			t.Fatal(phase, staged, err)
		}
	}
}

func TestGatewayIndependentUpgradeStagingRequiresExactPublishedCandidate(t *testing.T) {
	s, _ := gatewayStateFixture(t)
	t.Setenv("PANEL_INSTALLER_STAGING", "1")
	for _, d := range []string{"/var/lib/panel-installer", "/opt/panel"} {
		os.MkdirAll(s.systemPath(d), 0755)
	}
	os.WriteFile(s.systemPath("/var/lib/panel-installer/core-staging.env"), []byte("PANEL_INSTALLER_STAGING=1\n"), 0600)
	candidate := s.systemPath("/opt/panel/releases/0.1.0-dev.335")
	os.Symlink(candidate, s.systemPath("/opt/panel/current"))
	for _, fault := range []string{"", "nonce", "candidate", "phase"} {
		t.Run(fault, func(t *testing.T) {
			receipt := map[string]any{"format": 2, "nonce": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "phase": "published", "candidate": "0.1.0-dev.335", "update": map[string]any{"candidate": candidate}}
			switch fault {
			case "nonce":
				receipt["nonce"] = "unknown"
			case "candidate":
				receipt["update"] = map[string]any{"candidate": candidate + "-other"}
			case "phase":
				receipt["phase"] = "validating"
			}
			b, _ := json.Marshal(receipt)
			os.WriteFile(s.systemPath("/var/lib/panel-installer/website.json"), b, 0600)
			staged, err := s.gatewayInstallerStaging()
			if (fault == "") != (err == nil && staged) {
				t.Fatal("independent staging admission incorrect", fault, staged, err)
			}
		})
	}
}
