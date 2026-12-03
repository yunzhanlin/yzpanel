package appcatalog

import "testing"

func TestFilesSyncUnpublishedRetentionRequiresBothExactCompiledHandlers(t *testing.T) {
	m := Manifest{ID: "files-sync", Version: FilesSyncUnpublishedRetentionVersion, Delivery: Delivery{Provider: "panel-module", Target: "files-sync", ManageRoute: "app-modules"}, RequiredPanelFeatures: []string{FilesSyncIndependentBackupFeature, FilesSyncUnpublishedRetentionFeature}}
	available := func(f string) bool {
		return f == FilesSyncIndependentBackupFeature || f == FilesSyncUnpublishedRetentionFeature
	}
	for _, version := range []string{FilesSyncUnpublishedRetentionVersion, FilesSyncUnpublishedStableRevision} {
		v := m
		v.Version = version
		if err := validatePanelRequirements(v, available); err != nil {
			t.Fatal(version, err)
		}
		if got := FilesSyncIndependentBackupRecordVersion(version); got != FilesSyncUnpublishedRetentionVersion {
			t.Fatalf("package %s would write incompatible record version %s", version, got)
		}
	}
	if cmp, ok := CompareVersions(FilesSyncUnpublishedStableRevision, FilesSyncUnpublishedRetentionVersion); !ok || cmp <= 0 {
		t.Fatal("signed stable release would not update an installed candidate")
	}
	for name, change := range map[string]func(*Manifest){
		"old copy ABI only": func(v *Manifest) { v.RequiredPanelFeatures = []string{FilesSyncIndependentBackupFeature} },
		"new handler only":  func(v *Manifest) { v.RequiredPanelFeatures = []string{FilesSyncUnpublishedRetentionFeature} },
		"no handler":        func(v *Manifest) { v.RequiredPanelFeatures = nil },
		"duplicate handler": func(v *Manifest) {
			v.RequiredPanelFeatures = []string{FilesSyncUnpublishedRetentionFeature, FilesSyncUnpublishedRetentionFeature}
		},
		"borrowed handler": func(v *Manifest) {
			v.RequiredPanelFeatures = []string{FilesSyncUnpublishedRetentionFeature, AnalyticsQueryContextFeature}
		},
		"unknown version":   func(v *Manifest) { v.Version = "2.0.4" },
		"alias":             func(v *Manifest) { v.Version += "-compat1" },
		"old label":         func(v *Manifest) { v.Version = FilesSyncIndependentBackupVersion },
		"other application": func(v *Manifest) { v.ID = "website-tamper-proof" },
		"other target":      func(v *Manifest) { v.Delivery.Target = "website-tamper-proof" },
		"other provider":    func(v *Manifest) { v.Delivery.Provider = "system-package" },
		"other route":       func(v *Manifest) { v.Delivery.ManageRoute = "software" },
	} {
		t.Run(name, func(t *testing.T) {
			v := m
			change(&v)
			if validatePanelRequirements(v, available) == nil {
				t.Fatal("unbound unpublished-retention capability accepted")
			}
		})
	}
	for _, missing := range []string{FilesSyncIndependentBackupFeature, FilesSyncUnpublishedRetentionFeature} {
		if validatePanelRequirements(m, func(f string) bool { return available(f) && f != missing }) == nil {
			t.Fatal("missing compiled capability accepted", missing)
		}
	}
	for _, version := range []string{"1.9.0", FilesSyncIndependentBackupVersion} {
		v := m
		v.Version, v.RequiredPanelFeatures = version, nil
		if version == FilesSyncIndependentBackupVersion {
			v.RequiredPanelFeatures = []string{FilesSyncIndependentBackupFeature}
		}
		if err := validatePanelRequirements(v, available); err != nil {
			t.Fatal("original signed version changed", version, err)
		}
	}
}

func TestFilesSyncPlanPreviewRequiresItsOwnCompiledFeature(t *testing.T) {
	manifest := Manifest{ID: "files-sync", Version: FilesSyncPlanPreviewVersion,
		Delivery:              Delivery{Provider: "panel-module", Target: "files-sync", ManageRoute: "app-modules"},
		RequiredPanelFeatures: []string{FilesSyncIndependentBackupFeature, FilesSyncUnpublishedRetentionFeature, FilesSyncPlanPreviewFeature}}
	if err := validatePanelRequirements(manifest, func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}
	if got := FilesSyncIndependentBackupRecordVersion(manifest.Version); got != FilesSyncUnpublishedRetentionVersion {
		t.Fatal("existing backup record format changed", got)
	}
	if err := validatePanelRequirements(manifest, func(feature string) bool { return feature != FilesSyncPlanPreviewFeature }); err == nil {
		t.Fatal("older programme accepted the preview package")
	}
	manifest.Version = FilesSyncUnpublishedStableRevision
	if err := validatePanelRequirements(manifest, func(string) bool { return true }); err == nil {
		t.Fatal("older app version borrowed the preview feature")
	}
}
