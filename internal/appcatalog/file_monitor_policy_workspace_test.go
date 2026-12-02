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
