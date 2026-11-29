package core

import (
	"context"
	"local/panel/internal/appcatalog"
	"strings"
	"testing"
)

func TestRegistryNewRuntimeTargetRetainsActualPreviousPackageReceipt(t *testing.T) {
	a := runtimeRegistryFixture(t, `{"installed":[{"id":"redis-8.2.10","family":"redis","version":"8.2.10","status":"installed"}]}`)
	app := appcatalog.CatalogItem{ID: "redis", Provider: "runtime", Target: "redis-8.2.11", Stage: "ready", Version: "8.2.11-compat3", SHA256: strings.Repeat("1", 64)}
	_, err := a.Store.DB.Exec(`INSERT INTO app_registry_receipts VALUES('redis','redis-8.2.10','8.2.10-compat1',?,'redis-8.2.10',?)`, strings.Repeat("2", 64), Now())
	if err != nil {
		t.Fatal(err)
	}
	row := a.appRegistryStatuses(context.Background(), appcatalog.Catalog{Apps: []appcatalog.CatalogItem{app}})[0]
	if !row.Installed || !row.StateKnown || !row.Healthy || !row.UpdateAvailable || row.TargetRuntimeInstalled || row.InstalledRuntimeVersion != "8.2.10" || row.InstalledPackageVersion != "8.2.10-compat1" || row.TargetRuntimeVersion != "8.2.11" || row.RuntimeUpdateIssue != "" {
		t.Fatal(row)
	}
	var version, target string
	if err = a.Store.DB.QueryRow(`SELECT version,target FROM app_registry_receipts`).Scan(&version, &target); err != nil || version != "8.2.10-compat1" || target != "redis-8.2.10" {
		t.Fatal("read modified original receipt", version, target, err)
	}
	for _, table := range []string{"app_registry_pending", "runtime_jobs", "app_registry_update_requests"} {
		var count int
		if err = a.Store.DB.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&count); err != nil || count != 0 {
			t.Fatal("catalog read admitted an installation", table, count, err)
		}
	}
}

func TestRegistryPreviousReceiptMustBindSelectedActualRuntime(t *testing.T) {
	for _, scenario := range []string{"real-old", "no-receipt", "foreign-app", "foreign-scope", "foreign-target", "foreign-program", "bad-digest", "uppercase-digest", "different-family", "not-installed", "unselected-version", "conflicting-system-copy", "future-unreviewed-target"} {
		t.Run(scenario, func(t *testing.T) {
			app := appcatalog.CatalogItem{ID: "redis", Provider: "runtime", Target: "redis-8.2.11", Stage: "ready", Version: "8.2.11-compat3", SHA256: strings.Repeat("1", 64)}
			row := registryInstalledRuntime{ID: "redis-8.2.10", Family: "redis", Version: "8.2.10", Status: "installed"}
			rows := []registryInstalledRuntime{row}
			receipt := registryReceipt{AppID: "redis", Scope: row.ID, Target: row.ID, Version: "8.2.10-compat1", SHA256: strings.Repeat("2", 64)}
			receipts := map[string]registryReceipt{}
			wantPackage, wantIssue, wantInstalled, wantUpdate := receipt.Version, false, true, true
			switch scenario {
			case "no-receipt":
				wantPackage = ""
			case "foreign-app":
				receipt.AppID = "nginx"
				wantPackage = ""
				wantIssue = true
			case "foreign-scope":
				receipt.Scope = app.Target
				wantPackage = ""
				wantIssue = true
			case "foreign-target":
				receipt.Target = app.Target
				wantPackage = ""
				wantIssue = true
			case "foreign-program":
				receipt.Version = "8.2.11-compat1"
				wantPackage = ""
				wantIssue = true
			case "bad-digest":
				receipt.SHA256 = "invalid"
				wantPackage = ""
				wantIssue = true
			case "uppercase-digest":
				receipt.SHA256 = strings.Repeat("A", 64)
				wantPackage = ""
				wantIssue = true
			case "different-family":
				rows[0] = registryInstalledRuntime{ID: "mysql-8.4.11", Family: "mysql", Version: "8.4.11", Status: "installed"}
				wantPackage = ""
				wantInstalled = false
				wantUpdate = false
			case "not-installed":
				rows[0].Status = "failed"
				wantPackage = ""
				wantInstalled = false
				wantUpdate = false
			case "unselected-version":
				rows = append(rows, registryInstalledRuntime{ID: "redis-8.2.12", Family: "redis", Version: "8.2.12", Status: "installed"})
				wantPackage = ""
				wantUpdate = false
			case "conflicting-system-copy":
				rows = append(rows, registryInstalledRuntime{ID: "redis-system", Family: "redis", Version: "8.2.10", Status: "installed"})
				receipts["redis:redis-system"] = registryReceipt{AppID: "redis", Scope: "redis-system", Target: "redis-system", Version: "8.2.10-compat2", SHA256: strings.Repeat("3", 64)}
				wantPackage = ""
				wantIssue = true
			case "future-unreviewed-target":
				app.Target = "redis-8.2.99"
				app.Version = "8.2.99-compat1"
			}
			if scenario != "no-receipt" {
				receipts["redis:"+row.ID] = receipt
			}
			before := receipts["redis:"+row.ID]
			status := AppRegistryStatus{StateKnown: true}
			applyRegistryRuntimeStatus(&status, app, rows, receipts, "debian-12")
			if !status.StateKnown || status.InstalledPackageVersion != wantPackage || (status.RuntimeUpdateIssue != "") != wantIssue || status.Installed != wantInstalled || status.UpdateAvailable != wantUpdate || status.TargetRuntimeInstalled {
				t.Fatal(scenario, status)
			}
			if receipts["redis:"+row.ID] != before {
				t.Fatal("previous receipt mutated")
			}
			if scenario == "future-unreviewed-target" && (status.UpdateSupported || status.UpdateKind != "panel-upgrade") {
				t.Fatal("displaying old receipt admitted an unreviewed runtime", status)
			}
		})
	}
}
