package appcatalog

import "testing"

func TestFTPAccountWorkspaceRequiresCompleteCompiledVersion(t *testing.T) {
	valid := Manifest{ID: "pure-ftpd", Version: FTPAccountWorkspaceVersion,
		Delivery:              Delivery{Provider: "panel-module", Target: "pure-ftpd", ManageRoute: "app-modules"},
		Health:                Health{Probe: "panel-api", Target: "/api/app-modules/pure-ftpd"},
		RequiredPanelFeatures: []string{FTPTransferHistoryFeature, FTPConfinedBuildFeature, FTPAccountWorkspaceFeature}}
	all := func(f string) bool {
		return f == FTPTransferHistoryFeature || f == FTPConfinedBuildFeature || f == FTPAccountWorkspaceFeature
	}
	if handled, err := validateFTPTransferHistoryRequirement(valid, all); !handled || err != nil {
		t.Fatal("current FTP requirement chain rejected complete workspace", handled, err)
	}
	if err := validatePanelRequirements(valid, all); err != nil {
		t.Fatal(err)
	}
	for _, absent := range valid.RequiredPanelFeatures {
		available := func(f string) bool { return all(f) && f != absent }
		if err := validatePanelRequirements(valid, available); err == nil {
			t.Fatal("incomplete programme admitted workspace", absent)
		}
	}
	for _, edit := range []func(*Manifest){
		func(m *Manifest) { m.Version = FTPConfinedBuildVersion },
		func(m *Manifest) { m.Version = "1.0.54-compat11" },
		func(m *Manifest) { m.Version += ".0" },
		func(m *Manifest) { m.ID = "other" },
		func(m *Manifest) { m.Delivery.Provider = "runtime" },
		func(m *Manifest) { m.Delivery.Target = "other" },
		func(m *Manifest) { m.Delivery.ManageRoute = "files" },
		func(m *Manifest) { m.Health.Probe = "binary" },
		func(m *Manifest) { m.Health.Target = "/api/other" },
		func(m *Manifest) { m.RequiredPanelFeatures = m.RequiredPanelFeatures[:2] },
		func(m *Manifest) {
			m.RequiredPanelFeatures[0], m.RequiredPanelFeatures[2] = m.RequiredPanelFeatures[2], m.RequiredPanelFeatures[0]
		},
	} {
		m := valid
		m.RequiredPanelFeatures = append([]string(nil), valid.RequiredPanelFeatures...)
		edit(&m)
		if handled, err := validateFTPTransferHistoryRequirement(m, all); !handled || err == nil {
			t.Fatal("unbound workspace admitted", m, handled, err)
		}
	}
	old := valid
	old.Version = FTPConfinedBuildVersion
	old.RequiredPanelFeatures = []string{FTPTransferHistoryFeature, FTPConfinedBuildFeature}
	if err := validatePanelRequirements(old, all); err != nil {
		t.Fatal("original compat9 contract changed", err)
	}
	if cmp, ok := CompareVersions(FTPConfinedBuildVersion, FTPAccountWorkspaceVersion); !ok || cmp != -1 {
		t.Fatal("store cannot order compat9 to compat10", cmp, ok)
	}
}

func TestFTPTransferWorkspaceRequiresServerCapability(t *testing.T) {
	m := Manifest{ID: "pure-ftpd", Version: FTPTransferWorkspaceVersion,
		Delivery:              Delivery{Provider: "panel-module", Target: "pure-ftpd", ManageRoute: "app-modules"},
		Health:                Health{Probe: "panel-api", Target: "/api/app-modules/pure-ftpd"},
		RequiredPanelFeatures: []string{FTPTransferHistoryFeature, FTPConfinedBuildFeature, FTPAccountWorkspaceFeature, FTPTransferWorkspaceFeature}}
	all := func(string) bool { return true }
	if err := validatePanelRequirements(m, all); err != nil {
		t.Fatal("complete transfer workspace was rejected", err)
	}
	if err := validatePanelRequirements(m, func(feature string) bool { return feature != FTPTransferWorkspaceFeature }); err == nil {
		t.Fatal("older panel admitted a package that needs the corrected workspace")
	}
	m.Version = FTPAccountWorkspaceVersion
	if err := validatePanelRequirements(m, all); err == nil {
		t.Fatal("older app admitted with a mismatched requirement list")
	}
	m.RequiredPanelFeatures = m.RequiredPanelFeatures[:3]
	if err := validatePanelRequirements(m, all); err != nil {
		t.Fatal("original candidate package was rejected", err)
	}
}
