//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func TestWAFRealNginxBoundHealthExemptions(t *testing.T) {
	cfg := core.DefaultWAFConfig()
	cfg.Policy.CCEnabled = false
	f := wafTestNginxFixture(t, cfg)
	a, b := "/__panel_health_"+strings.Repeat("a", 32), "/__panel_health_"+strings.Repeat("b", 32)
	for _, tc := range []struct {
		name, method, host, path, agent string
		want                            int
	}{
		{"own-get", "GET", "a.localhost", a, "sqlmap", 200},
		{"own-head", "HEAD", "a.localhost", a, "sqlmap", 200},
		{"other-site", "GET", "a.localhost", b, "sqlmap", 403},
		{"arbitrary-id", "GET", "a.localhost", "/__panel_health_" + strings.Repeat("c", 32), "sqlmap", 403},
		{"own-query", "GET", "a.localhost", a + "?q=union%20select", "Browser", 403},
		{"own-benign-query", "GET", "a.localhost", a + "?probe=1", "sqlmap", 403},
		{"encoded-id", "GET", "a.localhost", "/__panel_health_%61" + strings.Repeat("a", 31), "sqlmap", 403},
		{"encoded-prefix", "GET", "a.localhost", "/%5f_panel_health_" + strings.Repeat("a", 32), "sqlmap", 403},
		{"upper-id", "GET", "a.localhost", "/__panel_health_" + strings.Repeat("A", 32), "sqlmap", 403},
		{"suffix", "GET", "a.localhost", a + "/", "sqlmap", 403},
		{"post", "POST", "a.localhost", a, "sqlmap", 403},
		{"trace", "TRACE", "a.localhost", a, "Browser", 405},
		{"other-direction", "GET", "b.localhost", a, "sqlmap", 403},
		{"other-own", "GET", "b.localhost", b, "sqlmap", 200},
		{"unmanaged", "GET", "unmanaged.localhost", a, "sqlmap", 403},
		{"normal-site", "GET", "a.localhost", "/", "Browser", 200},
		{"normal-attack", "GET", "a.localhost", "/?q=union%20select", "Browser", 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status, _ := f.requestMethod(t, tc.method, tc.host, tc.path, "", map[string]string{"User-Agent": tc.agent, "X-Panel-WAF-Site": strings.Repeat("b", 32)})
			if status != tc.want {
				t.Fatalf("actual HTTP %d, want %d", status, tc.want)
			}
		})
	}
}

// Demonstrate the original request path with the historical renderer. It is
// retained solely for old-install verification, not used for new protection.
func TestWAFRealNginxHistorical251CrossSiteHealthReproduction(t *testing.T) {
	cfg := core.DefaultWAFConfig()
	cfg.Policy.CCEnabled = false
	f := wafTestNginxFixtureVersion(t, cfg, "2.5.1")
	if status, _ := f.request(t, "a.localhost", "/", "", map[string]string{"User-Agent": "sqlmap"}); status != 403 {
		t.Fatal("original scanner protection missing", status)
	}
	if status, _ := f.request(t, "a.localhost", "/__panel_health_"+strings.Repeat("b", 32), "", map[string]string{"User-Agent": "sqlmap"}); status != 200 {
		t.Fatal("historical cross-site shape behavior not reproduced", status)
	}
}

func TestWAFVerified251UpgradePreservesAllPolicyAndInstallationIdentity(t *testing.T) {
	s, cfg := wafLegacyVersionFixture(t, "2.5.1", func(cfg *core.WAFConfig) {
		rotation := core.DefaultWAFBodyLogRotation()
		rotation.RotateMiB, rotation.MaxAgeMinutes = 7, 23
		cfg.BodyLogRotation = &rotation
	})
	before, err := s.readSoftwareManifest("nginx-waf")
	if err != nil {
		t.Fatal(err)
	}
	if !s.softwareStatus(context.Background(), "nginx-waf").Healthy {
		t.Fatal("old installed bytes no longer verifiable")
	}
	if err := applyWAFMetadataUpgradeFixture(t, s); err != nil {
		t.Fatal(err)
	}
	after, err := s.readSoftwareManifest("nginx-waf")
	if err != nil || after.Version != core.WAFVersion || after.InstalledAt != before.InstalledAt {
		t.Fatal("upgrade changed installation identity", err)
	}
	actual, err := core.DecodeWAFConfig(after.Settings)
	cfg.Policy.Revision++
	want, _ := json.Marshal(cfg)
	got, _ := json.Marshal(actual)
	if err != nil || !bytes.Equal(want, got) {
		t.Fatal("upgrade changed policy beyond its revision", err)
	}
	if !s.softwareStatus(context.Background(), "nginx-waf").Healthy {
		t.Fatal("upgraded policy not healthy")
	}
}

func TestWAFBoundHealthRejectsVersionAliasBeforeAnyInstalledByteChanges(t *testing.T) {
	s, _ := wafLegacyVersionFixture(t, "2.5.1")
	h, v := wafFiles(s)
	paths := []string{h, v, s.softwareManifestPath("nginx-waf")}
	before := map[string][]byte{}
	identities := map[string]os.FileInfo{}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		before[path], identities[path] = data, info
	}
	for _, version := range []string{"2.5.1", "2.5.2-dev", "2.5.2.0", "2.5.3"} {
		if err := s.updateSoftware(context.Background(), "nginx-waf", version, func(string) {}); err == nil {
			t.Fatal("invalid version alias accepted", version)
		}
		for _, path := range paths {
			data, err := os.ReadFile(path)
			info, statErr := os.Stat(path)
			if err != nil || statErr != nil || !bytes.Equal(data, before[path]) || !os.SameFile(identities[path], info) || info.Mode() != identities[path].Mode() {
				t.Fatal("rejected alias changed live installation", version, path)
			}
		}
	}
}

func TestWAFBoundHealthRecoveryKeepsExactAuthenticatedVersions(t *testing.T) {
	for _, version := range []string{"2.5.1", "2.5.2", "2.5.3", "2.6.0", "2.6.1", "2.6.2", "2.6.3"} {
		for _, mode := range []string{"block", "off"} {
			t.Run(version+"/"+mode, func(t *testing.T) {
				v, engine, sites := nativePolicySourceFixtureVersion(t, mode, version)
				before, _ := json.Marshal(v.files)
				plan, err := buildRecoveryNativeWAFPlan(v, engine, sites)
				cfg, historyErr := nativeLogSourcePolicy(v)
				if version != "2.5.1" && version != "2.5.2" && version != "2.6.0" && version != "2.6.1" && version != "2.6.2" {
					if err == nil || historyErr == nil {
						t.Fatal("unimplemented backup version accepted")
					}
					return
				}
				if err != nil || historyErr != nil || plan.Version != version || cfg.Policy.Revision != 17 || plan.Config.Policy.Revision != 17 {
					t.Fatal("saved policy was implicitly upgraded or rejected", err, historyErr)
				}
				after, _ := json.Marshal(v.files)
				if !bytes.Equal(before, after) {
					t.Fatal("authenticated source bytes changed")
				}
				for _, change := range plan.Changes {
					if change.Path == "/etc/panel/waf/http.d/10-panel-waf.conf" && !bytes.Equal(change.NextData, v.files["etc/panel/waf/http.d/10-panel-waf.conf"]) {
						t.Fatal("recovery rewrote saved health rules")
					}
				}
			})
		}
	}
}
