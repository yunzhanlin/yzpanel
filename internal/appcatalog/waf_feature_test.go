package appcatalog

import (
	"runtime"
	"testing"
)

func boundHealthManifest() Manifest {
	return Manifest{ID: "nginx-waf", Version: "2.5.2", Delivery: Delivery{Provider: "panel-module", Target: "nginx-waf", ManageRoute: "security"}, RequiredPanelFeatures: []string{WAFBoundHealthFeature}}
}

func TestWAFBoundHealthFeatureRejectsUnimplementedOrForeignAuthority(t *testing.T) {
	known := func(s string) bool { return s == WAFBoundHealthFeature }
	for _, tc := range []struct {
		name string
		edit func(*Manifest)
	}{
		{"missing", func(m *Manifest) { m.RequiredPanelFeatures = nil }},
		{"duplicate", func(m *Manifest) { m.RequiredPanelFeatures = append(m.RequiredPanelFeatures, WAFBoundHealthFeature) }},
		{"future", func(m *Manifest) { m.Version = "2.5.3" }},
		{"alias", func(m *Manifest) { m.Version = "2.5.2-dev" }},
		{"legacy", func(m *Manifest) { m.Version = "2.5.1" }},
		{"foreign-app", func(m *Manifest) { m.ID, m.Delivery.Target = "system-hardening", "system-hardening"; m.Version = "1.0" }},
		{"foreign-target", func(m *Manifest) { m.Delivery.Target = "apache-waf" }},
		{"foreign-provider", func(m *Manifest) { m.Delivery.Provider = "runtime" }},
		{"foreign-route", func(m *Manifest) { m.Delivery.ManageRoute = "terminal" }},
		{"unknown", func(m *Manifest) { m.RequiredPanelFeatures = []string{"waf-future-health-v1"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := boundHealthManifest()
			tc.edit(&m)
			if err := validatePanelRequirements(m, known); err == nil {
				t.Fatal("invalid WAF handler authority accepted")
			}
		})
	}
	m := boundHealthManifest()
	if err := validatePanelRequirements(m, known); err != nil {
		t.Fatal(err)
	}
	for _, unavailable := range []func(string) bool{nil, func(string) bool { return false }} {
		if err := validatePanelRequirements(m, unavailable); err == nil {
			t.Fatal("missing compiled WAF handler accepted")
		}
	}
	m.Version, m.RequiredPanelFeatures = "2.5.1", nil
	if err := validatePanelRequirements(m, nil); err != nil {
		t.Fatal("historical manifest no longer verifiable", err)
	}
	if panelFeatureAvailable(WAFBoundHealthFeature) != (runtime.GOOS == "linux") || panelFeatureAvailable("waf-future-health-v1") {
		t.Fatal("unimplemented platform or handler accepted")
	}
}
