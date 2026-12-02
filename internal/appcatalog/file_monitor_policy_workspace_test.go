package appcatalog

import "testing"

func TestFileMonitorPolicyWorkspaceRequiresExactVersionAndFeature(t *testing.T) {
	m := Manifest{
		ID: "file-monitor", Version: FileMonitorPolicyWorkspaceVersion,
		Delivery:              Delivery{Provider: "panel-module", Target: "file-monitor", ManageRoute: "app-modules"},
		Health:                Health{Probe: "panel-api", Target: "/api/app-modules/file-monitor"},
		RequiredPanelFeatures: []string{FileMonitorPolicyWorkspaceFeature},
	}
	available := func(feature string) bool { return feature == FileMonitorPolicyWorkspaceFeature }
	if err := validatePanelRequirements(m, available); err != nil {
		t.Fatal(err)
	}
	if err := validatePanelRequirements(m, nil); err == nil {
		t.Fatal("older panel admitted the new policy workspace")
	}
	m.Version = "1.4.2-preview"
	if err := validatePanelRequirements(m, available); err == nil {
		t.Fatal("unsupported version admitted")
	}
	m.Version = "1.4.1"
	if err := validatePanelRequirements(m, available); err == nil {
		t.Fatal("historical version admitted with a new capability label")
	}
	m.RequiredPanelFeatures = nil
	if err := validatePanelRequirements(m, available); err != nil {
		t.Fatal("historical file monitor package rejected", err)
	}
	m.Version = FileMonitorPolicyWorkspaceVersion
	if err := validatePanelRequirements(m, available); err == nil {
		t.Fatal("new version admitted without an explicit workspace requirement")
	}
}

func TestFileMonitorSnapshotRequiresBothExactCapabilities(t *testing.T) {
	m := Manifest{
		ID: "file-monitor", Version: FileMonitorSnapshotVersion,
		Delivery:              Delivery{Provider: "panel-module", Target: "file-monitor", ManageRoute: "app-modules"},
		Health:                Health{Probe: "panel-api", Target: "/api/app-modules/file-monitor"},
		RequiredPanelFeatures: []string{FileMonitorPolicyWorkspaceFeature, FileMonitorSnapshotFeature},
	}
	if err := validatePanelRequirements(m, func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	for _, missing := range m.RequiredPanelFeatures {
		if err := validatePanelRequirements(m, func(feature string) bool { return feature != missing }); err == nil {
			t.Fatal("older panel admitted the new package without", missing)
		}
	}
	m.Version = FileMonitorPolicyWorkspaceVersion
	if err := validatePanelRequirements(m, func(string) bool { return true }); err == nil {
		t.Fatal("historical package could claim the new handler")
	}
}

func TestFileMonitorPolicyPaginationRequiresCompatiblePanel(t *testing.T) {
	m := Manifest{
		ID: "file-monitor", Version: FileMonitorPolicyPageVersion,
		Delivery:              Delivery{Provider: "panel-module", Target: "file-monitor", ManageRoute: "app-modules"},
		Health:                Health{Probe: "panel-api", Target: "/api/app-modules/file-monitor"},
		RequiredPanelFeatures: []string{FileMonitorPolicyWorkspaceFeature, FileMonitorSnapshotFeature, FileMonitorPolicyPageFeature},
	}
	all := func(string) bool { return true }
	if err := validatePanelRequirements(m, all); err != nil {
		t.Fatal(err)
	}
	if err := validatePanelRequirements(m, func(feature string) bool { return feature != FileMonitorPolicyPageFeature }); err == nil {
		t.Fatal("previous panel admitted the pagination release")
	}
	m.RequiredPanelFeatures = m.RequiredPanelFeatures[:2]
	if err := validatePanelRequirements(m, all); err == nil {
		t.Fatal("manifest with only previous capabilities was accepted as pagination release")
	}
}

func TestFileMonitorRestoreVersionRequiresAllHistoricalAndNewFeatures(t *testing.T) {
	m := Manifest{
		ID: "file-monitor", Version: FileMonitorRestoreVersion,
		Delivery: Delivery{Provider: "panel-module", Target: "file-monitor", ManageRoute: "app-modules"},
		Health:   Health{Probe: "panel-api", Target: "/api/app-modules/file-monitor"},
		RequiredPanelFeatures: []string{FileMonitorPolicyWorkspaceFeature, FileMonitorSnapshotFeature,
			FileMonitorPolicyPageFeature, FileMonitorRestoreFeature},
	}
	all := func(string) bool { return true }
	if handled, err := validateFileMonitorPolicyWorkspaceRequirement(m, all); !handled || err != nil {
		t.Fatal("new application contract not admitted", err)
	}
	if _, err := validateFileMonitorPolicyWorkspaceRequirement(m, func(feature string) bool { return feature != FileMonitorRestoreFeature }); err == nil {
		t.Fatal("programme without the exact restore feature accepted the app")
	}
	old := m
	old.Version = FileMonitorPolicyPageVersion
	if _, err := validateFileMonitorPolicyWorkspaceRequirement(old, all); err == nil {
		t.Fatal("the previous application could claim the new feature")
	}
	old.RequiredPanelFeatures = old.RequiredPanelFeatures[:3]
	if handled, err := validateFileMonitorPolicyWorkspaceRequirement(old, all); !handled || err != nil {
		t.Fatal("the prior signed application was refused", err)
	}
}

func TestFileMonitorUndoCannotBorrowAnotherVersionOrSkipItsCapability(t *testing.T) {
	manifest := Manifest{
		ID: "file-monitor", Version: FileMonitorUndoVersion,
		Delivery: Delivery{Provider: "panel-module", Target: "file-monitor", ManageRoute: "app-modules"},
		Health:   Health{Probe: "panel-api", Target: "/api/app-modules/file-monitor"},
		RequiredPanelFeatures: []string{FileMonitorPolicyWorkspaceFeature, FileMonitorSnapshotFeature,
			FileMonitorPolicyPageFeature, FileMonitorRestoreFeature, FileMonitorUndoFeature},
	}
	if _, err := validateFileMonitorPolicyWorkspaceRequirement(manifest, func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if _, err := validateFileMonitorPolicyWorkspaceRequirement(manifest, func(feature string) bool { return feature != FileMonitorUndoFeature }); err == nil {
		t.Fatal("undo package used on a panel without its handler")
	}
	manifest.Version = FileMonitorRestoreVersion
	if _, err := validateFileMonitorPolicyWorkspaceRequirement(manifest, func(string) bool { return true }); err == nil {
		t.Fatal("older package borrowed the undo capability")
	}
}
