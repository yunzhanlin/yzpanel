package appcatalog

import (
	"runtime"
	"testing"
)

func TestNFSNativeConfigurationManifestRequiresAllThreeCompiledHandlers(t *testing.T) {
	valid := Manifest{ID: "nfs-manager", Version: NFSFixedServiceVersion, Delivery: Delivery{Provider: "panel-module", Target: "nfs-manager", ManageRoute: "app-modules"}, Health: Health{Probe: "panel-api", Target: "/api/app-modules/nfs-manager"}, RequiredPanelFeatures: []string{NFSSiteArchivePreflightFeature, NFSFixedServiceFeature, NFSNativeConfigurationFeature}}
	all := func(string) bool { return true }
	if err := validatePanelRequirements(valid, all); err != nil {
		t.Fatal(err)
	}
	for _, missing := range valid.RequiredPanelFeatures {
		if err := validatePanelRequirements(valid, func(f string) bool { return f != missing }); err == nil {
			t.Fatal("incomplete programme admitted native configuration manifest", missing)
		}
	}
	for _, edit := range []func(*Manifest){func(m *Manifest) { m.ID = "pure-ftpd" }, func(m *Manifest) { m.Version = "1.3.2" }, func(m *Manifest) { m.Version = "1.3.4" }, func(m *Manifest) { m.Delivery.Provider = "runtime" }, func(m *Manifest) { m.Delivery.Target = "other" }, func(m *Manifest) { m.Delivery.ManageRoute = "files" }, func(m *Manifest) { m.Health.Target = "/api/other" }, func(m *Manifest) { m.Health.Probe = "binary" }, func(m *Manifest) { m.RequiredPanelFeatures = []string{NFSNativeConfigurationFeature} }, func(m *Manifest) {
		m.RequiredPanelFeatures = []string{NFSFixedServiceFeature, NFSSiteArchivePreflightFeature, NFSNativeConfigurationFeature}
	}, func(m *Manifest) {
		m.RequiredPanelFeatures = append(append([]string{}, m.RequiredPanelFeatures...), NFSNativeConfigurationFeature)
	}} {
		m := valid
		edit(&m)
		if err := validatePanelRequirements(m, all); err == nil {
			t.Fatal("unbound native configuration manifest", m)
		}
	}
	if panelFeatureAvailable(NFSNativeConfigurationFeature) != (runtime.GOOS == "linux" && (runtime.GOARCH == "arm64" || runtime.GOARCH == "amd64")) {
		t.Fatal("incorrect compiled platform feature")
	}
}
