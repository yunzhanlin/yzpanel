//go:build linux

package executor

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"local/panel/internal/core"
)

func TestRecoveryNativeWAFActualAuthenticatedSourcePlan(t *testing.T) {
	if os.Getenv("PANEL_NATIVE_POLICY_SOURCE_QA") != "1" {
		t.Skip("explicit actual source acceptance inputs required")
	}
	if os.Geteuid() != 0 {
		t.Fatal("actual source acceptance requires root")
	}
	const q = "/var/lib/panel-m262-qa"
	pass := filepath.Join(q, "native-recovery-passphrase")
	control := os.Getenv("PANEL_NATIVE_POLICY_SOURCE_CONTROL")
	if !filepath.IsAbs(control) || filepath.Dir(control) != "/var/backups/panel/system" || !core.ValidID(controlBaseID(control)) {
		t.Fatal("unexpected actual control source")
	}
	component := os.Getenv("PANEL_NATIVE_POLICY_SOURCE_COMPONENT")
	if component == "" {
		component = filepath.Join(q, "native-policy-engine.pwaf")
	}
	if !filepath.IsAbs(component) || filepath.Dir(component) != q || filepath.Ext(component) != ".pwaf" {
		t.Fatal("unexpected actual native component source")
	}
	m, r, _, err := loadWAFNativeBackup(context.Background(), component, control, pass)
	if err != nil {
		t.Fatal(err)
	}
	v, _, _, err := loadRecoverySetSource(control, pass)
	if err != nil {
		t.Fatal(err)
	}
	db, err := openRecoverySnapshot(context.Background(), v.files["var/lib/panel/panel.db"])
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s := &core.Store{DB: db}
	sites, err := s.Sites()
	if err != nil {
		t.Fatal(err)
	}
	p, err := buildRecoveryNativeWAFPlan(v, m.Record, sites)
	if err != nil {
		t.Fatal(err)
	}
	if p.Sites != 1 || len(sites) != 1 || sites[0].Name != "M262 native recovery source" || p.Config.BodyLogRotation == nil || !p.Config.BodyLogRotation.Enabled || p.Config.BodyLogRetention == nil || p.Config.BodyLogRetention.Enabled {
		t.Fatal("actual authenticated source scope differs")
	}
	t.Log("actual control and component authenticated; source websites", len(sites), "native protected sites", p.Sites, "configuration files", len(p.Changes), "component SHA", r.CipherSHA256)
}

func controlBaseID(name string) string {
	base := filepath.Base(name)
	if filepath.Ext(base) != ".pbackup" {
		return ""
	}
	return base[:len(base)-len(".pbackup")]
}
