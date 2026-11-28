//go:build linux

package executor

import (
	"encoding/json"
	"local/panel/internal/core"
	"testing"
)

func TestRecoveryWAFPlanUsesAuthenticatedVersionAndRefusesMissingNativeMaterial(t *testing.T) {
	fixture := func(version string, cfg core.WAFConfig) verifiedSystemBundle {
		h, s := renderWAFPolicyVersion(cfg, version)
		manifest, err := json.Marshal(softwareManifest{ID: "nginx-waf", Version: version, Settings: core.WAFSettings(cfg)})
		if err != nil {
			t.Fatal(err)
		}
		v := verifiedSystemBundle{files: map[string][]byte{
			"etc/panel/waf/http.d/10-panel-waf.conf":   []byte(h),
			"etc/panel/waf/server.d/10-panel-waf.conf": []byte(s),
			"etc/panel/security-apps/nginx-waf.json":   manifest,
		}}
		for name := range v.files {
			v.manifest.Entries = append(v.manifest.Entries, systemBackupEntry{Path: name, Mode: 0640})
		}
		return v
	}
	for _, version := range []string{"2.0.1", "2.1.0", "2.1.1", "2.2.0", "2.3.0", "2.4.0", "2.5.0", core.WAFVersion} {
		t.Run(version, func(t *testing.T) {
			cfg := core.DefaultWAFConfig()
			cfg.Policy.Revision = 12
			v := fixture(version, cfg)
			p, err := buildRecoveryWAFPlan(v)
			if err != nil || p.Version != version || p.Config.Policy.Revision != 12 || len(p.Images) != 3 {
				t.Fatal(p.Version, err)
			}
			v.files["etc/panel/waf/http.d/10-panel-waf.conf"] = []byte("externally changed")
			if _, err := buildRecoveryWAFPlan(v); err == nil {
				t.Fatal("different policy accepted")
			}
		})
	}
	cfg := core.DefaultWAFConfig()
	policy := core.DefaultWAFBodyPolicy()
	policy.Mode = "off"
	cfg.Body = &core.WAFBodyConfig{EngineJobID: core.ID(), Sites: []core.WAFBodySitePolicy{{SiteID: core.ID(), Policy: policy}}}
	if _, err := buildRecoveryWAFPlan(fixture(core.WAFVersion, cfg)); err == nil {
		t.Fatal("native policy accepted without authenticated engine material")
	}
	if _, err := buildRecoveryWAFPlan(fixture("2.0.1", cfg)); err == nil {
		t.Fatal("legacy version accepted unsupported body policy")
	}
	if _, err := buildRecoveryWAFPlan(fixture("unknown", core.DefaultWAFConfig())); err == nil {
		t.Fatal("unknown renderer accepted")
	}
}
