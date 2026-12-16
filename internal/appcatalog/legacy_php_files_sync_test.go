package appcatalog

import "testing"

func TestLegacyPHPFilesSyncRequirements(t *testing.T) {
	for _, release := range []struct{ id, version, target string }{
		{"php-80", "8.0.30-compat3", "php-legacy-80-bullseye-compat3"},
		{"php-80", "8.0.30-compat2", "php-legacy-80-bullseye-compat2"},
		{"php-81", "8.1.34-compat3", "php-legacy-81-bookworm-compat3"},
		{"php-81", "8.1.34-compat2", "php-legacy-81-bookworm-compat2"},
	} {
		t.Run(release.id, func(t *testing.T) {
			manifest := Manifest{ID: release.id, Version: release.version, Risk: "eol"}
			manifest.Delivery.Provider = "compose"
			manifest.Delivery.Target = release.target
			manifest.Delivery.Isolation = "legacy-container"
			manifest.Delivery.ManageRoute = "docker"
			manifest.RequiredPanelFeatures = []string{LegacyPHPFilesSyncFeature}
			supported := func(f string) bool { return f == LegacyPHPFilesSyncFeature }
			if err := validatePanelRequirements(manifest, supported); err != nil {
				t.Fatal(err)
			}
			if err := validatePanelRequirements(manifest, func(string) bool { return false }); err == nil {
				t.Fatal("accepted on a panel without isolated PHP file synchronization")
			}
			missing := manifest
			missing.RequiredPanelFeatures = nil
			if err := validatePanelRequirements(missing, supported); err == nil {
				t.Fatal("accepted without the required capability")
			}
			foreign := manifest
			foreign.Delivery.Target = "php-legacy-80"
			if err := validatePanelRequirements(foreign, supported); err == nil {
				t.Fatal("accepted a different isolated PHP template")
			}
		})
	}
}
