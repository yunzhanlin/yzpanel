package appcatalog

import "testing"

func TestDiskHostCancelSealVersionRequiresExactCompiledCapability(t *testing.T) {
	features := []string{DiskInodeUsageFeature, DiskHostJobsFeature, DiskHostCancelSealFeature}
	manifest := diskHostRequirementFixture()
	manifest.Version, manifest.RequiredPanelFeatures = "1.4.1", features
	all := func(string) bool { return true }
	if err := validatePanelRequirements(manifest, all); err != nil {
		t.Fatal("complete fixed capability refused", err)
	}
	old := func(feature string) bool { return feature != DiskHostCancelSealFeature }
	if err := validatePanelRequirements(manifest, old); err == nil {
		t.Fatal("old compiled handler accepted cancellation-seal package")
	}
	for _, required := range [][]string{nil, features[:2], {DiskInodeUsageFeature, DiskHostJobsFeature, DiskHostJobsFeature}, append(append([]string{}, features...), "future")} {
		bad := manifest
		bad.RequiredPanelFeatures = required
		if err := validatePanelRequirements(bad, all); err == nil {
			t.Fatal("missing, duplicate or arbitrary capability accepted", required)
		}
	}
	for _, version := range []string{"1.4.1-rc1", "1.4.1-compat1", "1.4.2", "1.5.0"} {
		bad := manifest
		bad.Version = version
		if err := validatePanelRequirements(bad, all); err == nil {
			t.Fatal("unimplemented or aliased host revision accepted", version)
		}
	}
	legacy := manifest
	legacy.Version = "1.4.0"
	legacy.RequiredPanelFeatures = features[:2]
	if err := validatePanelRequirements(legacy, old); err != nil {
		t.Fatal("original1.4.0 fixed contract changed", err)
	}
}

func TestDiskHostFileAgeVersionRequiresAllFourExactFeatures(t *testing.T) {
	m := diskHostRequirementFixture()
	m.Version = "1.4.2"
	m.RequiredPanelFeatures = []string{DiskInodeUsageFeature, DiskHostJobsFeature, DiskHostCancelSealFeature, DiskHostFileAgeFeature}
	all := func(string) bool { return true }
	if err := validatePanelRequirements(m, all); err != nil {
		t.Fatal(err)
	}
	for _, absent := range m.RequiredPanelFeatures {
		if validatePanelRequirements(m, func(feature string) bool { return feature != absent }) == nil {
			t.Fatal("missing compiled disk handler accepted", absent)
		}
	}
	for _, version := range []string{"1.4.1", "1.4.2-rc1", "1.4.2+build", "1.4.3"} {
		changed := m
		changed.Version = version
		if validatePanelRequirements(changed, all) == nil {
			t.Fatal("wrong disk version accepted", version)
		}
	}
}
