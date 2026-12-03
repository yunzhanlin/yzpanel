package core

import (
	"local/panel/internal/appcatalog"
	"testing"
)

func TestFTPAccountWorkspaceCurrentVersionAndHistoricalReceipts(t *testing.T) {
	found := false
	for _, app := range moduleSoftwareCatalog() {
		if app.ID == "pure-ftpd" {
			found = true
			if app.Version != appcatalog.FTPTransferWorkspaceVersion {
				t.Fatal("current FTP catalogue has no workspace fix", app.Version)
			}
		}
	}
	if !found {
		t.Fatal("FTP omitted from actual module catalogue")
	}
	for _, version := range []string{appcatalog.FTPTransferHistoryVersion, appcatalog.FTPFileQuotaVersion, appcatalog.FTPConfinedBuildVersion, appcatalog.FTPAccountWorkspaceVersion, appcatalog.FTPTransferWorkspaceVersion} {
		if err := ValidateSoftwareUpdate("pure-ftpd", version); err != nil {
			t.Fatal("implemented historical or current FTP rejected", version, err)
		}
		if !appcatalog.FTPTransferHistorySupported(version) {
			t.Fatal("existing FTP history unavailable", version)
		}
	}
	for _, version := range []string{"1.0.54-compat10.0", "1.0.54-compat10-alias", "1.0.54-compat11-preview", "1.0.54-compat11.0", "1.0.54-compat12", "1.0.55", "99.0.0"} {
		if err := ValidateSoftwareUpdate("pure-ftpd", version); err == nil {
			t.Fatal("unimplemented FTP revision accepted", version)
		}
	}
}
