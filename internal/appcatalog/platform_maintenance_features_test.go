package appcatalog

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"runtime"
	"strings"
	"testing"
)

func maintenanceRequirementFixture() Manifest {
	m := panelRequirementFixture()
	m.ID, m.Name, m.Version = "platform-ops", "Platform Ops", "1.3.0"
	m.Delivery.Target = m.ID
	m.RequiredPanelFeatures = []string{PlatformMaintenanceFeature}
	return m
}

func TestPlatformMaintenancePackageRequiresVersionedImplementationAndScope(t *testing.T) {
	m := maintenanceRequirementFixture()
	if e := validatePanelRequirements(m, func(feature string) bool { return feature == PlatformMaintenanceFeature }); e != nil {
		t.Fatal(e)
	}
	if e := validatePanelRequirements(m, func(string) bool { return false }); e == nil || !strings.Contains(e.Error(), "请先升级面板") {
		t.Fatal("health-only/prototype handler authorized new app", e)
	}
	for _, scenario := range []string{"missing", "wrong-feature", "duplicate", "old-version", "alias", "future", "other-app", "other-target", "runtime"} {
		bad := maintenanceRequirementFixture()
		switch scenario {
		case "missing":
			bad.RequiredPanelFeatures = nil
		case "wrong-feature":
			bad.RequiredPanelFeatures = []string{StatisticsRequestIdentityFeature}
		case "duplicate":
			bad.RequiredPanelFeatures = []string{PlatformMaintenanceFeature, PlatformMaintenanceFeature}
		case "old-version":
			bad.Version = "1.2.0"
		case "alias":
			bad.Version = "1.3.0-compat1"
		case "future":
			bad.Version = "1.4.0"
		case "other-app":
			bad.ID = "daily-report"
			bad.Delivery.Target = bad.ID
		case "other-target":
			bad.Delivery.Target = "daily-report"
		case "runtime":
			bad.Delivery.Provider = "runtime"
		}
		if validatePanelRequirements(bad, func(string) bool { return true }) == nil {
			t.Fatal("unbound maintenance admitted", scenario)
		}
	}
	legacy := maintenanceRequirementFixture()
	legacy.Version, legacy.RequiredPanelFeatures = "1.2.0", nil
	if e := validatePanelRequirements(legacy, nil); e != nil {
		t.Fatal("old readonly app no longer decodes", e)
	}
}

func TestPlatformMaintenanceManifestBytesCannotBorrowNewHandlerClaim(t *testing.T) {
	m := maintenanceRequirementFixture()
	raw, _ := json.Marshal(m)
	digest := sha256.Sum256(raw)
	item := CatalogItem{ID: m.ID, Name: m.Name, Category: m.Category, Version: m.Version, Summary: m.Summary, Stage: m.Stage, Risk: m.Risk, Provider: m.Delivery.Provider, Target: m.Delivery.Target, ManageRoute: m.Delivery.ManageRoute, Capabilities: m.Capabilities, PackageURL: "https://example.invalid/dist/apps/platform-ops/1.3.0/manifest.json", SHA256: hex.EncodeToString(digest[:])}
	client := &Client{BaseURL: "https://example.invalid"}
	if _, e := client.verifyManifestData(item, raw); (e == nil) != (runtime.GOOS == "linux") {
		t.Fatal("actual compiled OS availability ignored", e)
	}
	m.RequiredPanelFeatures = nil
	changed, _ := json.Marshal(m)
	if _, e := client.verifyManifestData(item, changed); e == nil || !strings.Contains(e.Error(), "SHA-256") {
		t.Fatal("unbound manifest requirements accepted", e)
	}
	digest = sha256.Sum256(changed)
	item.SHA256 = hex.EncodeToString(digest[:])
	if _, e := client.verifyManifestData(item, changed); e == nil {
		t.Fatal("new app accepted omitted implementation requirement")
	}
}

func TestPlatformMaintenanceFleetExactVersionAndFeatureGate(t *testing.T) {
	m := maintenanceRequirementFixture()
	m.Version = "1.3.1"
	m.RequiredPanelFeatures = []string{PlatformMaintenanceFeature, PlatformMaintenanceFleetFeature}
	all := func(feature string) bool {
		return feature == PlatformMaintenanceFeature || feature == PlatformMaintenanceFleetFeature
	}
	if err := validatePanelRequirements(m, all); err != nil {
		t.Fatal(err)
	}
	if err := validatePanelRequirements(m, func(feature string) bool { return feature == PlatformMaintenanceFeature }); err == nil {
		t.Fatal("older panel accepted fleet package")
	}
	for _, version := range []string{"1.2.0", "1.3.0", "1.3.1-compat1", "1.3.2"} {
		bad := m
		bad.Version = version
		if err := validatePanelRequirements(bad, all); err == nil {
			t.Fatal("fleet feature escaped exact application version", version)
		}
	}
	m.RequiredPanelFeatures = []string{PlatformMaintenanceFeature}
	if err := validatePanelRequirements(m, all); err == nil {
		t.Fatal("fleet package had no fleet feature")
	}
}

func TestPlatformResourceAlertsPackageRequiresAllHandlers(t *testing.T) {
	m := maintenanceRequirementFixture()
	m.Version = PlatformResourceAlertsVersion
	m.RequiredPanelFeatures = []string{PlatformMaintenanceFeature, PlatformMaintenanceFleetFeature, PlatformResourceAlertsFeature}
	all := func(string) bool { return true }
	if err := validatePanelRequirements(m, all); err != nil {
		t.Fatal(err)
	}
	if err := validatePanelRequirements(m, func(feature string) bool { return feature != PlatformResourceAlertsFeature }); err == nil {
		t.Fatal("older panel accepted the resource-alerts package")
	}
	withoutAlerts := m
	withoutAlerts.RequiredPanelFeatures = m.RequiredPanelFeatures[:2]
	if err := validatePanelRequirements(withoutAlerts, all); err == nil {
		t.Fatal("resource-alerts version without the handler claim was accepted")
	}
	for _, bad := range []struct{ version, target, route string }{
		{"1.3.1", "platform-ops", "app-modules"}, {"1.3.2-compat1", "platform-ops", "app-modules"},
		{PlatformResourceAlertsVersion, "user-manager", "app-modules"}, {PlatformResourceAlertsVersion, "platform-ops", "security"},
	} {
		changed := m
		changed.Version, changed.Delivery.Target, changed.Delivery.ManageRoute = bad.version, bad.target, bad.route
		if err := validatePanelRequirements(changed, all); err == nil {
			t.Fatalf("handler claim escaped the signed application contract: %+v", bad)
		}
	}
}

func TestPlatformLoadAlertsRequiresExactSignedFeatures(t *testing.T) {
	m := Manifest{ID: "platform-ops", Version: PlatformLoadAlertsVersion,
		Delivery:              Delivery{Provider: "panel-module", Target: "platform-ops", ManageRoute: "app-modules"},
		RequiredPanelFeatures: []string{PlatformMaintenanceFeature, PlatformMaintenanceFleetFeature, PlatformResourceAlertsFeature, PlatformLoadAlertsFeature}}
	available := func(string) bool { return true }
	if err := validatePanelRequirements(m, available); err != nil {
		t.Fatal(err)
	}
	if err := validatePanelRequirements(m, func(name string) bool { return name != PlatformLoadAlertsFeature }); err == nil {
		t.Fatal("previous programme accepted the load alert update")
	}
	m.Version = PlatformResourceAlertsVersion
	if err := validatePanelRequirements(m, available); err == nil {
		t.Fatal("the new load capability accepted the previous version label")
	}
}

func TestPlatformHostAlertLifecycleRequiresExactSignedFeatures(t *testing.T) {
	m := maintenanceRequirementFixture()
	m.Version = PlatformHostAlertLifecycleVersion
	m.RequiredPanelFeatures = []string{PlatformMaintenanceFeature, PlatformMaintenanceFleetFeature,
		PlatformResourceAlertsFeature, PlatformLoadAlertsFeature, PlatformSwapAlertsFeature, PlatformHostAlertLifecycleFeature}
	all := func(string) bool { return true }
	if err := validatePanelRequirements(m, all); err != nil {
		t.Fatal(err)
	}
	if err := validatePanelRequirements(m, func(feature string) bool { return feature != PlatformHostAlertLifecycleFeature }); err == nil {
		t.Fatal("previous panel admitted the host-alert lifecycle application")
	}
	old := m
	old.Version = PlatformSwapAlertsVersion
	if err := validatePanelRequirements(old, all); err == nil {
		t.Fatal("new lifecycle feature accepted the previous version")
	}
	old.RequiredPanelFeatures = old.RequiredPanelFeatures[:5]
	if err := validatePanelRequirements(old, all); err != nil {
		t.Fatal("historical signed Swap package refused", err)
	}
	m.RequiredPanelFeatures = m.RequiredPanelFeatures[:5]
	if err := validatePanelRequirements(m, all); err == nil {
		t.Fatal("lifecycle package accepted without its handler")
	}
}
