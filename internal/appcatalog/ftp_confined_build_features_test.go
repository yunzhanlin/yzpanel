package appcatalog

import "testing"

func TestFTPConfinedBuildRequiresExactNewPackageAndBothCompiledHandlers(t *testing.T) {
	valid := Manifest{ID: "pure-ftpd", Version: FTPConfinedBuildVersion,
		Delivery:              Delivery{Provider: "panel-module", Target: "pure-ftpd", ManageRoute: "app-modules"},
		Health:                Health{Probe: "panel-api", Target: "/api/app-modules/pure-ftpd"},
		RequiredPanelFeatures: []string{FTPTransferHistoryFeature, FTPConfinedBuildFeature}}
	all := func(f string) bool { return f == FTPTransferHistoryFeature || f == FTPConfinedBuildFeature }
	if ok, err := validateFTPTransferHistoryRequirement(valid, all); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if err := validatePanelRequirements(valid, all); err != nil {
		t.Fatal("complete publication requirement chain rejected compat9", err)
	}
	for _, available := range []func(string) bool{nil, func(string) bool { return false }, func(f string) bool { return f == FTPTransferHistoryFeature }, func(f string) bool { return f == FTPConfinedBuildFeature }} {
		if ok, err := validateFTPTransferHistoryRequirement(valid, available); !ok || err == nil {
			t.Fatal("old or incomplete programme admitted compat9", ok, err)
		}
	}
	for _, edit := range []func(*Manifest){
		func(m *Manifest) { m.Version = "1.0.54-compat8" }, func(m *Manifest) { m.Version = "1.0.54-compat10" },
		func(m *Manifest) { m.ID = "nfs-manager" }, func(m *Manifest) { m.Delivery.Target = "other" },
		func(m *Manifest) { m.Delivery.Provider = "runtime" }, func(m *Manifest) { m.Delivery.ManageRoute = "files" },
		func(m *Manifest) { m.Health.Target = "/api/other" }, func(m *Manifest) { m.Health.Probe = "binary" },
		func(m *Manifest) { m.RequiredPanelFeatures = nil }, func(m *Manifest) { m.RequiredPanelFeatures = []string{FTPTransferHistoryFeature} },
		func(m *Manifest) { m.RequiredPanelFeatures = []string{FTPConfinedBuildFeature} },
		func(m *Manifest) {
			m.RequiredPanelFeatures = []string{FTPConfinedBuildFeature, FTPTransferHistoryFeature}
		},
	} {
		m := valid
		edit(&m)
		if ok, err := validateFTPTransferHistoryRequirement(m, all); !ok || err == nil {
			t.Fatal("unbound compat9 admitted", m, ok, err)
		}
	}
}
