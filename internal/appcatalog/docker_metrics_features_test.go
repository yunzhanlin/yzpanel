package appcatalog

import "testing"

func TestDockerMetricsPackageRequiresItsReviewedRuntimeTarget(t *testing.T) {
	m := panelRequirementFixture()
	m.ID, m.Version = "docker-manager", DockerMetricsVersion
	m.Delivery = Delivery{Provider: "runtime", Target: "docker-auto", ManageRoute: "docker"}
	available := func(feature string) bool { return feature == DockerMetricsFeature }
	if validatePanelRequirements(m, available) == nil {
		t.Fatal("missing resource monitoring handler was accepted")
	}
	m.RequiredPanelFeatures = []string{DockerMetricsFeature}
	if err := validatePanelRequirements(m, available); err != nil {
		t.Fatal(err)
	}
	if validatePanelRequirements(m, func(string) bool { return false }) == nil {
		t.Fatal("older panel admitted the resource monitoring package")
	}
	foreign := m
	foreign.Delivery.Target = "apache-2.4.68"
	if validatePanelRequirements(foreign, available) == nil {
		t.Fatal("a different runtime target borrowed Docker monitoring")
	}
	old := m
	old.Version = "1-compat1"
	old.RequiredPanelFeatures = nil
	if err := validatePanelRequirements(old, nil); err != nil {
		t.Fatal("original Docker install was refused", err)
	}
}

func TestDockerCurrentEnginePackageRequiresBothHandlers(t *testing.T) {
	m := panelRequirementFixture()
	m.ID, m.Version = "docker-manager", DockerCurrentEnginePackage
	m.Delivery = Delivery{Provider: "runtime", Target: "docker-auto", ManageRoute: "docker"}
	m.RequiredPanelFeatures = []string{DockerMetricsFeature, DockerCurrentEngineFeature}
	onlyMetrics := func(feature string) bool { return feature == DockerMetricsFeature }
	both := func(feature string) bool { return onlyMetrics(feature) || feature == DockerCurrentEngineFeature }
	if err := validatePanelRequirements(m, both); err != nil {
		t.Fatal(err)
	}
	if validatePanelRequirements(m, onlyMetrics) == nil {
		t.Fatal("older runtime selection accepted a package for a newer engine")
	}
	m.RequiredPanelFeatures = m.RequiredPanelFeatures[:1]
	if validatePanelRequirements(m, both) == nil {
		t.Fatal("application may not omit the compiled runtime requirement")
	}
}

func TestDockerVolumeReferencesPackageRequiresItsHandler(t *testing.T) {
	m := panelRequirementFixture()
	m.ID, m.Version = "docker-manager", DockerVolumeReferencesPackage
	m.Delivery = Delivery{Provider: "runtime", Target: "docker-auto", ManageRoute: "docker"}
	m.RequiredPanelFeatures = []string{DockerMetricsFeature, DockerCurrentEngineFeature, DockerVolumeReferencesFeature}
	available := func(feature string) bool { return feature != DockerVolumeReferencesFeature }
	if validatePanelRequirements(m, available) == nil {
		t.Fatal("an older panel admitted the volume reference package")
	}
	if err := validatePanelRequirements(m, func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	m.Version = DockerCurrentEnginePackage
	if validatePanelRequirements(m, func(string) bool { return true }) == nil {
		t.Fatal("the previous package borrowed a new management capability")
	}
}
