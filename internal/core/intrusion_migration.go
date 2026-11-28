package core

import "local/panel/internal/appcatalog"

// The migration producer and its queue use the same release qualification as
// the signed intrusion package. A catalog/version label cannot enable it.
func CheckIntrusionMigrationRelease() error {
	return appcatalog.CheckPanelRequirements(appcatalog.Manifest{
		ID: appcatalog.IntrusionRegistryID, Version: IntrusionAppVersion,
		Delivery:              appcatalog.Delivery{Provider: "panel-module", Target: "intrusion-prevention", ManageRoute: "security"},
		RequiredPanelFeatures: []string{appcatalog.IntrusionJournalFeature},
	})
}
