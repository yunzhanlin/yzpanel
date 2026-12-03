package appcatalog

import (
	"slices"
	"testing"
)

func TestNFSNativeStoreUpdatePackageRequiresExactCompiledStoreSupport(t *testing.T) {
	features := []string{NFSSiteArchivePreflightFeature, NFSFixedServiceFeature,
		NFSNativeConfigurationFeature, NFSNativeStoreUpdateFeature}
	current := Manifest{
		ID: "nfs-manager", Version: NFSNativeStoreUpdateVersion,
		Delivery:              Delivery{Provider: "panel-module", Target: "nfs-manager", ManageRoute: "app-modules"},
		Health:                Health{Probe: "panel-api", Target: "/api/app-modules/nfs-manager"},
		RequiredPanelFeatures: features,
	}
	available := func(string) bool { return true }
	if err := validatePanelRequirements(current, available); err != nil {
		t.Fatal(err)
	}
	for _, omitted := range features {
		if err := validatePanelRequirements(current, func(f string) bool { return f != omitted }); err == nil {
			t.Fatalf("accepted programme without %s", omitted)
		}
	}
	previous := current
	previous.Version = NFSFixedServiceVersion
	previous.RequiredPanelFeatures = slices.Clone(features[:3])
	if err := validatePanelRequirements(previous, available); err != nil {
		t.Fatalf("previous candidate package no longer validates: %v", err)
	}
	for _, mutate := range []func(*Manifest){
		func(m *Manifest) { m.RequiredPanelFeatures = nil },
		func(m *Manifest) { m.RequiredPanelFeatures = features[:3] },
		func(m *Manifest) { slices.Reverse(m.RequiredPanelFeatures) },
		func(m *Manifest) { m.Version = "1.3.4-compat1" },
		func(m *Manifest) { m.Version = NFSFixedServiceVersion },
		func(m *Manifest) { m.ID = "pure-ftpd" },
		func(m *Manifest) { m.Delivery.ManageRoute = "security" },
	} {
		probe := current
		probe.RequiredPanelFeatures = slices.Clone(features)
		mutate(&probe)
		if err := validatePanelRequirements(probe, available); err == nil {
			t.Fatalf("invalid identity accepted: %+v", probe)
		}
	}
}

func TestNFSKernelMountModePackageRequiresItsHandler(t *testing.T) {
	m := Manifest{ID: "nfs-manager", Version: NFSKernelMountModeVersion,
		Delivery: Delivery{Provider: "panel-module", Target: "nfs-manager", ManageRoute: "app-modules"},
		Health:   Health{Probe: "panel-api", Target: "/api/app-modules/nfs-manager"},
		RequiredPanelFeatures: []string{NFSSiteArchivePreflightFeature, NFSFixedServiceFeature,
			NFSNativeConfigurationFeature, NFSNativeStoreUpdateFeature, NFSKernelMountModeFeature}}
	if err := validatePanelRequirements(m, func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if validatePanelRequirements(m, func(feature string) bool { return feature != NFSKernelMountModeFeature }) == nil {
		t.Fatal("older panel accepted the new kernel verification contract")
	}
	m.Version = NFSNativeStoreUpdateVersion
	if validatePanelRequirements(m, func(string) bool { return true }) == nil {
		t.Fatal("older package borrowed the new capability")
	}
}
