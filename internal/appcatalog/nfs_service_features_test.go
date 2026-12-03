package appcatalog

import (
	"runtime"
	"testing"
)

func TestNFSFixedServiceRequiresExactNewPackageAndBothCompiledHandlers(t *testing.T) {
	valid := Manifest{ID: "nfs-manager", Version: NFSFixedServiceVersion,
		Delivery:              Delivery{Provider: "panel-module", Target: "nfs-manager", ManageRoute: "app-modules"},
		Health:                Health{Probe: "panel-api", Target: "/api/app-modules/nfs-manager"},
		RequiredPanelFeatures: []string{NFSSiteArchivePreflightFeature, NFSFixedServiceFeature}}
	all := func(f string) bool { return f == NFSSiteArchivePreflightFeature || f == NFSFixedServiceFeature }
	if ok, err := validateNFSFixedServiceRequirement(valid, all); !ok || err != nil {
		t.Fatal(ok, err)
	}
	if err := validatePanelRequirements(valid, all); err != nil {
		t.Fatal("complete publication requirement chain rejected 1.3.3", err)
	}
	for _, available := range []func(string) bool{nil, func(string) bool { return false }, func(f string) bool { return f == NFSSiteArchivePreflightFeature }, func(f string) bool { return f == NFSFixedServiceFeature }} {
		if ok, err := validateNFSFixedServiceRequirement(valid, available); !ok || err == nil {
			t.Fatal("old or incomplete programme admitted 1.3.3", ok, err)
		}
	}
	for _, edit := range []func(*Manifest){
		func(m *Manifest) { m.Version = "1.3.2" }, func(m *Manifest) { m.Version = "1.3.4" },
		func(m *Manifest) { m.ID = "pure-ftpd" }, func(m *Manifest) { m.Delivery.Target = "other" },
		func(m *Manifest) { m.Delivery.Provider = "runtime" }, func(m *Manifest) { m.Delivery.ManageRoute = "files" },
		func(m *Manifest) { m.Health.Target = "/api/other" }, func(m *Manifest) { m.Health.Probe = "binary" },
		func(m *Manifest) { m.RequiredPanelFeatures = nil }, func(m *Manifest) { m.RequiredPanelFeatures = []string{NFSSiteArchivePreflightFeature} },
		func(m *Manifest) { m.RequiredPanelFeatures = []string{NFSFixedServiceFeature} },
		func(m *Manifest) {
			m.RequiredPanelFeatures = []string{NFSFixedServiceFeature, NFSSiteArchivePreflightFeature}
		},
	} {
		m := valid
		edit(&m)
		if ok, err := validateNFSFixedServiceRequirement(m, all); !ok || err == nil {
			t.Fatal("unbound 1.3.3 admitted", m, ok, err)
		}
	}
}

func TestNFSFixedServiceFeatureMatchesCompiledNativePlatform(t *testing.T) {
	expected := runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
	if panelFeatureAvailable(NFSFixedServiceFeature) != expected {
		t.Fatal("fixed NFS service feature does not match the compiled native platform")
	}
}
