package appcatalog

import "testing"

func TestDailyOutboundWorkspaceRequiresNewProgrammeAndRetainsSchedule141(t *testing.T) {
	manifest := func(version string, features []string) Manifest {
		return Manifest{ID: "daily-report", Version: version, Delivery: Delivery{Provider: "panel-module", Target: "daily-report", ManageRoute: "app-modules"}, RequiredPanelFeatures: features}
	}
	old := manifest(DailyReportScheduleVersion, []string{DailyReportScheduleFeature})
	scheduleOnly := func(feature string) bool { return feature == DailyReportScheduleFeature }
	if err := validatePanelRequirements(old, scheduleOnly); err != nil {
		t.Fatal("historical1.4.1 lost its original handler", err)
	}
	current := manifest(DailyReportOutboundWorkspaceVersion, []string{DailyReportScheduleFeature, DailyReportOutboundWorkspaceFeature})
	if err := validatePanelRequirements(current, scheduleOnly); err == nil {
		t.Fatal("schedule-only programme authorized unreachable outbound workspace")
	}
	if err := validatePanelRequirements(current, func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"1.4.2-compat1", "1.4.2-dev", "1.4.3", "2.0.0"} {
		m := current
		m.Version = version
		if err := validatePanelRequirements(m, func(string) bool { return true }); err == nil {
			t.Fatal("unimplemented complete version accepted", version)
		}
	}
	for _, features := range [][]string{nil, {DailyReportScheduleFeature}, {DailyReportOutboundWorkspaceFeature}, {DailyReportScheduleFeature, DailyReportScheduleFeature}, {DailyReportOutboundWorkspaceFeature, DailyReportScheduleFeature}} {
		m := current
		m.RequiredPanelFeatures = features
		if err := validatePanelRequirements(m, func(string) bool { return true }); err == nil {
			t.Fatal("incomplete or reordered feature identity accepted", features)
		}
	}
	for _, change := range []func(*Manifest){
		func(m *Manifest) { m.ID = "other-app" },
		func(m *Manifest) { m.Delivery.Target = "other-app" },
		func(m *Manifest) { m.Delivery.Provider = "runtime" },
		func(m *Manifest) { m.Delivery.ManageRoute = "security" },
	} {
		m := current
		change(&m)
		if err := validatePanelRequirements(m, func(string) bool { return true }); err == nil {
			t.Fatal("foreign application borrowed workspace authority")
		}
	}
	for _, version := range []string{DailyReportScheduleVersion, DailyReportOutboundWorkspaceVersion, DailyReportArchiveDateVersion} {
		if !DailyReportScheduleSupported(version) {
			t.Fatal("supported schedule handler unavailable", version)
		}
	}
	if DailyReportScheduleSupported("1.4.2-compat1") {
		t.Fatal("alias borrowed schedule handler")
	}
}

func TestDailyArchiveDateRangeRequiresExactSignedVersionAndHandlers(t *testing.T) {
	m := Manifest{ID: "daily-report", Version: DailyReportArchiveDateVersion,
		Delivery:              Delivery{Provider: "panel-module", Target: "daily-report", ManageRoute: "app-modules"},
		RequiredPanelFeatures: []string{DailyReportScheduleFeature, DailyReportOutboundWorkspaceFeature, DailyReportArchiveDateFeature}}
	available := func(string) bool { return true }
	if err := validatePanelRequirements(m, available); err != nil {
		t.Fatal(err)
	}
	for _, absent := range m.RequiredPanelFeatures {
		if validatePanelRequirements(m, func(feature string) bool { return feature != absent }) == nil {
			t.Fatal("missing required capability accepted", absent)
		}
	}
	m.Version = DailyReportArchiveDateVersion + "+build"
	if validatePanelRequirements(m, available) == nil {
		t.Fatal("unreviewed version alias accepted")
	}
}

func TestDailyReportHeadingRequiresFourExactSignedFeatures(t *testing.T) {
	m := Manifest{
		ID: "daily-report", Version: DailyReportHeadingVersion,
		Delivery: Delivery{Provider: "panel-module", Target: "daily-report", ManageRoute: "app-modules"},
		RequiredPanelFeatures: []string{DailyReportScheduleFeature, DailyReportOutboundWorkspaceFeature,
			DailyReportArchiveDateFeature, DailyReportHeadingFeature},
	}
	if err := validatePanelRequirements(m, func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if err := validatePanelRequirements(m, func(feature string) bool { return feature != DailyReportHeadingFeature }); err == nil {
		t.Fatal("previous programme accepted the heading update")
	}
	m.RequiredPanelFeatures = m.RequiredPanelFeatures[:3]
	if err := validatePanelRequirements(m, func(string) bool { return true }); err == nil {
		t.Fatal("incomplete manifest accepted")
	}
}
