package appcatalog

import (
	"runtime"
	"testing"
)

func TestWAFSharedFeatureRequiresExactVersionAndScopedCompiledHandler(t *testing.T) {
	known := func(s string) bool { return s == WAFSharedRulesFeature || s == WAFBoundHealthFeature }
	valid := boundHealthManifest()
	valid.Version = "2.6.0"
	valid.RequiredPanelFeatures = []string{WAFSharedRulesFeature}
	if err := validatePanelRequirements(valid, known); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Manifest){
		func(m *Manifest) { m.Version = "2.5.2" }, func(m *Manifest) { m.Version = "2.6.1" }, func(m *Manifest) { m.Version = "2.6.0-dev" },
		func(m *Manifest) { m.RequiredPanelFeatures = nil }, func(m *Manifest) { m.RequiredPanelFeatures = []string{WAFBoundHealthFeature} },
		func(m *Manifest) { m.RequiredPanelFeatures = append(m.RequiredPanelFeatures, WAFSharedRulesFeature) },
		func(m *Manifest) { m.ID = "apache-waf"; m.Delivery.Target = m.ID }, func(m *Manifest) { m.Delivery.Target = "apache-waf" },
		func(m *Manifest) { m.Delivery.Provider = "runtime" }, func(m *Manifest) { m.Delivery.ManageRoute = "terminal" },
	} {
		m := valid
		m.RequiredPanelFeatures = append([]string(nil), valid.RequiredPanelFeatures...)
		change(&m)
		if validatePanelRequirements(m, known) == nil {
			t.Fatal("unreviewed shared handler authority accepted", m)
		}
	}
	if validatePanelRequirements(valid, func(string) bool { return false }) == nil {
		t.Fatal("version substituted for compiled support")
	}
	if panelFeatureAvailable(WAFSharedRulesFeature) != (runtime.GOOS == "linux") {
		t.Fatal("unimplemented platform feature reported")
	}
}
