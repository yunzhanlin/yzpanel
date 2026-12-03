package core

import (
	"context"
	"io"
	"local/panel/internal/appcatalog"
	"net/http"
	"strings"
	"testing"
)

func runtimeRegistryFixture(t *testing.T, inventory string) *Server {
	t.Helper()
	return &Server{Store: testStore(t), Executor: registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Error("inventory performed mutation", r.Method)
		}
		switch r.URL.Path {
		case "/v1/runtimes":
			io.WriteString(w, inventory)
		case "/v1/software":
			io.WriteString(w, "[]")
		case "/v1/docker/projects":
			io.WriteString(w, `{"projects":[]}`)
		default:
			http.NotFound(w, r)
		}
	})}
}

func runtimeRegistryApp(version, target string) appcatalog.CatalogItem {
	return appcatalog.CatalogItem{ID: "nginx", Provider: "runtime", Target: target, Stage: "ready", Version: version, SHA256: strings.Repeat("1", 64)}
}

func TestRegistryRuntimeReceiptDoesNotReplaceProgramIdentity(t *testing.T) {
	a := runtimeRegistryFixture(t, `{"installed":[{"id":"nginx-1.30.4","family":"nginx","version":"1.30.4","status":"installed"}]}`)
	app := runtimeRegistryApp("1.30.4-compat1", "nginx-1.30.4")
	_, err := a.Store.DB.Exec(`INSERT INTO app_registry_receipts VALUES(?,?,?,?,?,?)`, app.ID, app.Target, app.Version, app.SHA256, app.Target, Now())
	if err != nil {
		t.Fatal(err)
	}
	row := a.appRegistryStatuses(context.Background(), appcatalog.Catalog{Apps: []appcatalog.CatalogItem{app}})[0]
	if !row.Installed || !row.VersionKnown || row.InstalledVersion != "1.30.4" || row.UpdateAvailable {
		t.Fatal("package revision replaced real program identity", row)
	}
}

func TestRegistryRuntimePackageRevisionNeedsARealReceipt(t *testing.T) {
	a := runtimeRegistryFixture(t, `{"installed":[{"id":"nginx-1.30.4","family":"nginx","version":"1.30.4","status":"installed"}]}`)
	app := runtimeRegistryApp("1.30.4-compat2", "nginx-1.30.4")
	row := a.appRegistryStatuses(context.Background(), appcatalog.Catalog{Apps: []appcatalog.CatalogItem{app}})[0]
	if !row.Installed || row.InstalledVersion != "1.30.4" || !row.UpdateAvailable {
		t.Fatal("unrecorded application revision was mistaken for current", row)
	}
	var count int
	if err := a.Store.DB.QueryRow(`SELECT COUNT(*) FROM app_registry_receipts`).Scan(&count); err != nil || count != 0 {
		t.Fatal("inventory fabricated a package receipt", count, err)
	}
}

func TestRegistryNginxStableUpdateNotHiddenByMainline(t *testing.T) {
	a := runtimeRegistryFixture(t, `{"installed":[{"id":"nginx-1.30.4","family":"nginx","version":"1.30.4","status":"installed"},{"id":"nginx-1.31.5","family":"nginx","version":"1.31.5","status":"installed"}]}`)
	row := a.appRegistryStatuses(context.Background(), appcatalog.Catalog{Apps: []appcatalog.CatalogItem{runtimeRegistryApp("1.30.6-compat1", "nginx-1.30.6")}})[0]
	if !row.Installed || row.InstalledVersion != "1.30.4" || !row.UpdateAvailable {
		t.Fatal("mainline program hid the stable series upgrade", row)
	}
}

func TestRegistryRuntimePackageScopeConflictsAndSideBySideSeries(t *testing.T) {
	for _, scenario := range []string{"no-receipt", "older-package", "newer-package", "wrong-digest", "wrong-program", "wrong-scope", "wrong-target", "bad-digest", "mainline-only", "newer-program", "duplicate", "reported-mismatch"} {
		t.Run(scenario, func(t *testing.T) {
			app := runtimeRegistryApp("1.30.6-compat2", "nginx-1.30.6")
			row := registryInstalledRuntime{ID: app.Target, Family: "nginx", Version: "1.30.6", Status: "installed"}
			rows := []registryInstalledRuntime{row}
			receipt := registryReceipt{AppID: app.ID, Scope: app.Target, Target: app.Target, Version: "1.30.6-compat1", SHA256: strings.Repeat("2", 64)}
			receipts := map[string]registryReceipt{}
			wantUpdate, wantPackage, wantIssue, known := true, "", false, true
			switch scenario {
			case "older-package":
				wantPackage = receipt.Version
			case "newer-package":
				app.Version = "1.30.6-compat1"
				receipt.Version = "1.30.6-compat2"
				wantPackage = receipt.Version
				wantUpdate = false
			case "wrong-digest":
				receipt.Version = app.Version
				wantIssue = true
			case "wrong-program":
				receipt.Version = "9.0.0-compat1"
				wantIssue = true
			case "wrong-scope":
				receipt.Scope = "nginx-1.31.8"
				wantIssue = true
			case "wrong-target":
				receipt.Target = "nginx-1.31.8"
				wantIssue = true
			case "bad-digest":
				receipt.SHA256 = "not-a-digest"
				wantIssue = true
			case "mainline-only":
				rows = []registryInstalledRuntime{{ID: "nginx-1.31.8", Family: "nginx", Version: "1.31.8", Status: "installed"}}
			case "newer-program":
				rows = []registryInstalledRuntime{{ID: "nginx-1.30.7", Family: "nginx", Version: "1.30.7", Status: "installed"}}
				wantUpdate = false
			case "duplicate":
				rows = append(rows, row)
				known = false
				wantUpdate = false
			case "reported-mismatch":
				rows[0].Version = "1.30.60"
				known = false
				wantUpdate = false
			}
			if scenario != "no-receipt" {
				receipts[app.ID+":"+app.Target] = receipt
			}
			status := AppRegistryStatus{StateKnown: true}
			applyRegistryRuntimeStatus(&status, app, rows, receipts, "debian-12")
			if status.StateKnown != known || status.UpdateAvailable != wantUpdate || status.InstalledPackageVersion != wantPackage || (status.RuntimeUpdateIssue != "") != wantIssue {
				t.Fatal(scenario, status)
			}
			if known && (!status.Installed || !status.Healthy || !status.VersionKnown || strings.Contains(status.InstalledVersion, "compat") || status.InstalledVersion != status.InstalledRuntimeVersion) {
				t.Fatal("package state corrupted actual inventory", status)
			}
		})
	}
}

func TestRegistryUnreviewedPHPAnnouncementDoesNotAdmitForeignBranchOrSource(t *testing.T) {
	app := appcatalog.CatalogItem{ID: "php-85", Provider: "runtime", Target: "php-8.5.12", Version: "8.5.12-compat2"}
	status := AppRegistryStatus{StateKnown: true}
	applyRegistryRuntimeStatus(&status, app, []registryInstalledRuntime{{ID: "php-8.5.10", Family: "php", Version: "8.5.10", Status: "installed"}}, nil, "debian-12")
	if !status.Installed || !status.UpdateAvailable || status.InstalledRuntimeVersion != "8.5.10" || status.InstalledPackageVersion != "" || status.TargetRuntimeVersion != "8.5.12" {
		t.Fatal(status)
	}
	for _, bad := range []appcatalog.CatalogItem{
		{ID: "php-84", Provider: "runtime", Target: app.Target, Version: app.Version},
		{ID: "php-85", Provider: "runtime", Target: "php-08.5.12", Version: "08.5.12-compat2"},
		{ID: "php-85", Provider: "runtime", Target: app.Target, Version: "8.5.12-dev"},
		{ID: "php-85", Provider: "compose", Target: app.Target, Version: app.Version},
		{ID: "other", Provider: "runtime", Target: app.Target, Version: app.Version},
	} {
		if _, ok := registryAnnouncedRuntimeVersion(bad, "php"); ok {
			t.Fatal("announcement granted an unrelated identity", bad)
		}
	}
}

func TestRegistryMySQLFourPartPatchOffersPanelUpgradeWithoutInstall(t *testing.T) {
	app := appcatalog.CatalogItem{ID: "mysql", Provider: "runtime", Target: "mysql-8.4.13.2", Version: "8.4.13.2-compat1"}
	rows := []registryInstalledRuntime{{ID: "mysql-8.4.13.1", Family: "mysql", Status: "installed", Version: "8.4.13.1"}}
	status := AppRegistryStatus{StateKnown: true}
	applyRegistryRuntimeStatus(&status, app, rows, nil, "debian-12")
	if !status.UpdateAvailable || status.UpdateSupported || status.UpdateKind != "panel-upgrade" || status.TargetRuntimeVersion != "8.4.13.2" || status.TargetRuntimeInstalled {
		t.Fatal("unreviewed MySQL patch did not preserve notification and delivery boundary", status)
	}
	app.Target = "mysql-8.4.13.02"
	if _, ok := registryAnnouncedRuntimeVersion(app, "mysql"); ok {
		t.Fatal("noncanonical MySQL patch was accepted")
	}
}

func TestRegistryUnverifiedPHPTargetRequiresReview(t *testing.T) {
	const oldPHP = `{"id":"php-8.5.10","family":"php","version":"8.5.10","status":"installed"}`
	app := appcatalog.CatalogItem{ID: "php-85", Provider: "runtime", Target: "php-8.5.12", Stage: "ready", Version: "8.5.12-compat2", SHA256: strings.Repeat("1", 64)}
	for _, tc := range []struct {
		name, inventory   string
		installed, review bool
	}{
		{"retains older healthy runtime", `{"installed":[` + oldPHP + `],"unverified_php_releases":["php-8.5.12"]}`, true, true},
		{"does not claim a fresh runtime is installed", `{"installed":[],"unverified_php_releases":["php-8.5.12"]}`, false, true},
		{"other PHP version does not block this package", `{"installed":[` + oldPHP + `],"unverified_php_releases":["php-8.5.13"]}`, true, false},
		{"compatible with an older executor response", `{"installed":[` + oldPHP + `]}`, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := runtimeRegistryFixture(t, tc.inventory)
			status := server.appRegistryStatuses(context.Background(), appcatalog.Catalog{Apps: []appcatalog.CatalogItem{app}})[0]
			if !status.StateKnown || status.Installed != tc.installed || status.Healthy != tc.installed {
				t.Fatal(status)
			}
			if tc.installed && (status.InstalledRuntimeVersion != "8.5.10" || !status.UpdateAvailable || status.TargetRuntimeInstalled) {
				t.Fatal("the older working runtime and the new package must keep distinct identities", status)
			}
			if (status.UpdateKind == "runtime-record-review") != tc.review {
				t.Fatal("review applies only to the exact target release", status)
			}
			if tc.review && (status.UpdateSupported || !strings.Contains(status.UpdateDetail, "未通过运行时完整性校验")) {
				t.Fatal("unverified runtime offered as directly updatable", status)
			}
			if tc.review && !tc.installed && (status.Supported || status.CompatibilityDetail == "") {
				t.Fatal("unverified directory offered as a fresh install", status)
			}
			var receipts int
			if err := server.Store.DB.QueryRow(`SELECT COUNT(*) FROM app_registry_receipts`).Scan(&receipts); err != nil || receipts != 0 {
				t.Fatal("read-only inventory changed signed receipts", receipts, err)
			}
		})
	}
}
