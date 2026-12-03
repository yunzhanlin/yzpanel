package appcatalog

import (
	"runtime"
	"strings"
	"testing"
)

func analyticsQueryManifestFixture() Manifest {
	m := analyticsRouteManifestFixture()
	m.Version = "2.4.2"
	m.RequiredPanelFeatures = append(m.RequiredPanelFeatures, AnalyticsNavigationOrderFeature, AnalyticsQueryContextFeature)
	return m
}

func TestAnalyticsQueryRequiresExactFiveHandlersAndRetainsOriginalABI(t *testing.T) {
	fixture := analyticsQueryManifestFixture()
	if err := validatePanelRequirements(fixture, func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	for _, absent := range fixture.RequiredPanelFeatures {
		if err := validatePanelRequirements(fixture, func(feature string) bool { return feature != absent }); err == nil || !strings.Contains(err.Error(), "请先升级面板") {
			t.Fatal("previous compiled handler accepted a query-only version label", absent, err)
		}
	}
	for _, scenario := range []string{"missing", "duplicate", "foreign-feature", "previous-version", "future-version", "alias", "build", "leading-zero", "foreign-app", "provider", "target", "route"} {
		t.Run(scenario, func(t *testing.T) {
			m := analyticsQueryManifestFixture()
			switch scenario {
			case "missing":
				m.RequiredPanelFeatures = m.RequiredPanelFeatures[:4]
			case "duplicate":
				m.RequiredPanelFeatures[0] = AnalyticsQueryContextFeature
			case "foreign-feature":
				m.RequiredPanelFeatures[0] = FilesSyncIndependentBackupFeature
			case "previous-version":
				m.Version = "2.4.1"
			case "future-version":
				m.Version = "2.4.3"
			case "alias":
				m.Version = "2.4.2-compat1"
			case "build":
				m.Version = "2.4.2+build"
			case "leading-zero":
				m.Version = "02.4.2"
			case "foreign-app":
				m.ID, m.Delivery.Target = "daily-report", "daily-report"
			case "provider":
				m.Delivery.Provider = "runtime"
			case "target":
				m.Delivery.Target = "website-statistics-v2"
			case "route":
				m.Delivery.ManageRoute = "security"
			}
			if err := validatePanelRequirements(m, func(string) bool { return true }); err == nil {
				t.Fatal("invalid query ABI admitted", scenario)
			}
		})
	}
	legacy := analyticsRouteManifestFixture()
	legacy.Version = "2.4.1"
	legacy.RequiredPanelFeatures = append(legacy.RequiredPanelFeatures, AnalyticsNavigationOrderFeature)
	if err := validatePanelRequirements(legacy, func(string) bool { return true }); err != nil {
		t.Fatal("previous signed four-handler ABI changed", err)
	}
	if panelFeatureAvailable(AnalyticsQueryContextFeature) != (runtime.GOOS == "linux") || panelFeatureAvailable("website-analytics-query-context-v2") {
		t.Fatal("compiled query feature availability is not exact")
	}
}

func TestAnalyticsComparisonAddsItsOwnRequiredFeature(t *testing.T) {
	available := func(string) bool { return true }
	m := analyticsQueryManifestFixture()
	m.Version = "2.4.3"
	if validatePanelRequirements(m, available) == nil {
		t.Fatal("comparison version borrowed the old report handler")
	}
	m.RequiredPanelFeatures = append(m.RequiredPanelFeatures, AnalyticsPeriodComparisonFeature)
	if err := validatePanelRequirements(m, available); err != nil {
		t.Fatal(err)
	}
	if validatePanelRequirements(m, func(feature string) bool { return feature != AnalyticsPeriodComparisonFeature }) == nil {
		t.Fatal("previous panel admitted the new package")
	}
	m.Version = "2.4.2"
	if validatePanelRequirements(m, available) == nil {
		t.Fatal("previous package borrowed the new handler")
	}
}

func TestAnalyticsHeatmapRequiresItsOwnCompiledFeature(t *testing.T) {
	available := func(string) bool { return true }
	m := analyticsQueryManifestFixture()
	m.Version = "2.4.4"
	m.RequiredPanelFeatures = append(m.RequiredPanelFeatures, AnalyticsPeriodComparisonFeature)
	if validatePanelRequirements(m, available) == nil {
		t.Fatal("previous feature set accepted the responsive heatmap")
	}
	m.RequiredPanelFeatures = append(m.RequiredPanelFeatures, AnalyticsLayoutHeatmapFeature)
	if err := validatePanelRequirements(m, available); err != nil {
		t.Fatal(err)
	}
	if validatePanelRequirements(m, func(feature string) bool { return feature != AnalyticsLayoutHeatmapFeature }) == nil {
		t.Fatal("a panel without the heatmap implementation accepted the package")
	}
	m.Version = "2.4.4-compat1"
	if validatePanelRequirements(m, available) == nil {
		t.Fatal("aliased heatmap manifest accepted")
	}
}

func TestAnalyticsGeographyRequiresDedicatedSignedFeature(t *testing.T) {
	m := analyticsQueryManifestFixture()
	m.Version = AnalyticsGeographyVersion
	m.RequiredPanelFeatures = append(m.RequiredPanelFeatures, AnalyticsPeriodComparisonFeature, AnalyticsLayoutHeatmapFeature)
	available := func(string) bool { return true }
	if validatePanelRequirements(m, available) == nil {
		t.Fatal("previous feature set granted geography")
	}
	m.RequiredPanelFeatures = append(m.RequiredPanelFeatures, AnalyticsGeographyFeature)
	if err := validatePanelRequirements(m, available); err != nil {
		t.Fatal(err)
	}
	if validatePanelRequirements(m, func(feature string) bool { return feature != AnalyticsGeographyFeature }) == nil {
		t.Fatal("older programme accepted geography manifest")
	}
}

func TestAnalyticsSessionActivityRequiresDedicatedSignedFeature(t *testing.T) {
	m := analyticsQueryManifestFixture()
	m.Version = AnalyticsSessionActivityVersion
	m.RequiredPanelFeatures = append(m.RequiredPanelFeatures, AnalyticsPeriodComparisonFeature, AnalyticsLayoutHeatmapFeature, AnalyticsGeographyFeature)
	all := func(string) bool { return true }
	if validatePanelRequirements(m, all) == nil {
		t.Fatal("old package declaration enabled new activity")
	}
	m.RequiredPanelFeatures = append(m.RequiredPanelFeatures, AnalyticsSessionActivityFeature)
	if err := validatePanelRequirements(m, all); err != nil {
		t.Fatal(err)
	}
	if validatePanelRequirements(m, func(feature string) bool { return feature != AnalyticsSessionActivityFeature }) == nil {
		t.Fatal("old panel accepted 2.4.6")
	}
	m.Version = AnalyticsSessionActivityVersion + "-compat1"
	if validatePanelRequirements(m, all) == nil {
		t.Fatal("unknown version alias accepted")
	}
}

func TestAnalyticsCampaignAttributionRequiresExactNewFeature(t *testing.T) {
	legacy := analyticsQueryManifestFixture()
	legacy.Version = AnalyticsSessionActivityVersion
	legacy.RequiredPanelFeatures = append(legacy.RequiredPanelFeatures, AnalyticsPeriodComparisonFeature,
		AnalyticsLayoutHeatmapFeature, AnalyticsGeographyFeature, AnalyticsSessionActivityFeature)
	if err := validatePanelRequirements(legacy, func(string) bool { return true }); err != nil {
		t.Fatal("previous signed package", err)
	}
	current := legacy
	current.Version = AnalyticsCampaignAttributionVersion
	all := func(string) bool { return true }
	if validatePanelRequirements(current, all) == nil {
		t.Fatal("new version without attribution handler was accepted")
	}
	current.RequiredPanelFeatures = append(current.RequiredPanelFeatures, AnalyticsCampaignAttributionFeature)
	if err := validatePanelRequirements(current, all); err != nil {
		t.Fatal(err)
	}
	if validatePanelRequirements(current, func(feature string) bool { return feature != AnalyticsCampaignAttributionFeature }) == nil {
		t.Fatal("previous programme accepted attribution manifest")
	}
	current.Version += "-compat"
	if validatePanelRequirements(current, all) == nil {
		t.Fatal("version alias reused a reviewed capability")
	}
}

func TestAnalyticsCollectionExclusionsRequiresItsSignedCapability(t *testing.T) {
	manifest := analyticsQueryManifestFixture()
	manifest.Version = AnalyticsCollectionExclusionsVersion
	manifest.RequiredPanelFeatures = append(manifest.RequiredPanelFeatures, AnalyticsPeriodComparisonFeature,
		AnalyticsLayoutHeatmapFeature, AnalyticsGeographyFeature, AnalyticsSessionActivityFeature, AnalyticsCampaignAttributionFeature)
	all := func(string) bool { return true }
	if validatePanelRequirements(manifest, all) == nil {
		t.Fatal("rules without a signed implementation requirement were accepted")
	}
	manifest.RequiredPanelFeatures = append(manifest.RequiredPanelFeatures, AnalyticsCollectionExclusionsFeature)
	if err := validatePanelRequirements(manifest, all); err != nil {
		t.Fatal(err)
	}
	if validatePanelRequirements(manifest, func(feature string) bool { return feature != AnalyticsCollectionExclusionsFeature }) == nil {
		t.Fatal("older programme accepted collection exclusion support")
	}
	manifest.Version = AnalyticsCampaignAttributionVersion
	if validatePanelRequirements(manifest, all) == nil {
		t.Fatal("historical version accepted a later capability")
	}
}

func TestAnalyticsAdvertisingRequiresItsSignedCapability(t *testing.T) {
	manifest := analyticsQueryManifestFixture()
	manifest.Version = AnalyticsAdvertisingVersion
	manifest.RequiredPanelFeatures = append(manifest.RequiredPanelFeatures, AnalyticsPeriodComparisonFeature,
		AnalyticsLayoutHeatmapFeature, AnalyticsGeographyFeature, AnalyticsSessionActivityFeature,
		AnalyticsCampaignAttributionFeature, AnalyticsCollectionExclusionsFeature)
	all := func(string) bool { return true }
	if validatePanelRequirements(manifest, all) == nil {
		t.Fatal("advertising without its exact capability was accepted")
	}
	manifest.RequiredPanelFeatures = append(manifest.RequiredPanelFeatures, AnalyticsAdvertisingFeature)
	if err := validatePanelRequirements(manifest, all); err != nil {
		t.Fatal(err)
	}
	if validatePanelRequirements(manifest, func(feature string) bool { return feature != AnalyticsAdvertisingFeature }) == nil {
		t.Fatal("an older programme accepted the advertising package")
	}
	manifest.Version = AnalyticsCollectionExclusionsVersion
	if validatePanelRequirements(manifest, all) == nil {
		t.Fatal("historical version reused a later capability")
	}
}

func TestAnalyticsSavedFunnelsRequiresNewAndInheritedHandlers(t *testing.T) {
	m := analyticsQueryManifestFixture()
	m.Version = AnalyticsSavedFunnelsVersion
	m.RequiredPanelFeatures = append(m.RequiredPanelFeatures, AnalyticsPeriodComparisonFeature, AnalyticsLayoutHeatmapFeature,
		AnalyticsGeographyFeature, AnalyticsSessionActivityFeature, AnalyticsCampaignAttributionFeature,
		AnalyticsCollectionExclusionsFeature, AnalyticsAdvertisingFeature)
	available := func(string) bool { return true }
	if validatePanelRequirements(m, available) == nil {
		t.Fatal("saved funnels accepted the previous signed capability set")
	}
	m.RequiredPanelFeatures = append(m.RequiredPanelFeatures, AnalyticsSavedFunnelsFeature)
	if err := validatePanelRequirements(m, available); err != nil {
		t.Fatal(err)
	}
	for _, omitted := range m.RequiredPanelFeatures {
		if validatePanelRequirements(m, func(feature string) bool { return feature != omitted }) == nil {
			t.Fatal("older panel accepted saved funnels package without", omitted)
		}
	}
	m.Version = AnalyticsSavedFunnelsVersion + "+build"
	if validatePanelRequirements(m, available) == nil {
		t.Fatal("saved funnels accepted an aliased release")
	}
}

func TestAnalyticsDashboardRequiresVerifiedHandlerAndPredecessors(t *testing.T) {
	m := analyticsQueryManifestFixture()
	m.Version = AnalyticsDashboardVersion
	m.RequiredPanelFeatures = append(m.RequiredPanelFeatures, AnalyticsPeriodComparisonFeature, AnalyticsLayoutHeatmapFeature,
		AnalyticsGeographyFeature, AnalyticsSessionActivityFeature, AnalyticsCampaignAttributionFeature,
		AnalyticsCollectionExclusionsFeature, AnalyticsAdvertisingFeature, AnalyticsSavedFunnelsFeature)
	available := func(string) bool { return true }
	if validatePanelRequirements(m, available) == nil {
		t.Fatal("dashboard package accepted the preceding version's requirements")
	}
	m.RequiredPanelFeatures = append(m.RequiredPanelFeatures, AnalyticsDashboardFeature)
	if err := validatePanelRequirements(m, available); err != nil {
		t.Fatal(err)
	}
	for _, absent := range m.RequiredPanelFeatures {
		if validatePanelRequirements(m, func(feature string) bool { return feature != absent }) == nil {
			t.Fatal("dashboard lost a required handler", absent)
		}
	}
	m.Version = AnalyticsSavedFunnelsVersion
	if validatePanelRequirements(m, available) == nil {
		t.Fatal("preceding version accepted a dashboard declaration")
	}
}
