package core

import (
	"encoding/hex"
	"local/panel/internal/appcatalog"
	"local/panel/internal/runtimecatalog"
	"strings"
)

type registryInstalledRuntime struct {
	ID      string `json:"id"`
	Family  string `json:"family"`
	Status  string `json:"status"`
	Version string `json:"version"`
}

// Program versions come only from the executor inventory. A successful
// application receipt records a separate package revision for one exact target.
// Merely reading the catalog cannot create a receipt or replace the program's
// identity. A mainline install cannot hide a stable-series update.
func applyRegistryRuntimeStatus(status *AppRegistryStatus, app appcatalog.CatalogItem, rows []registryInstalledRuntime, receipts map[string]registryReceipt, platform string) {
	target := app.Target
	if target == "docker-auto" {
		if releases := runtimecatalog.DockerReleaseOn(platform); len(releases) == 1 {
			target = releases[0].ID
		}
	}
	release, reviewed := runtimecatalog.Find(target)
	family := map[string]string{"nginx": "nginx", "apache": "apache", "mysql": "mysql", "redis": "redis", "docker-manager": "docker"}[app.ID]
	if strings.HasPrefix(app.ID, "php-") {
		family = "php"
	}
	announced, validAnnouncement := registryAnnouncedRuntimeVersion(app, family)
	branch := versionBranch(announced)
	if reviewed {
		branch = versionBranch(release.Version)
		status.TargetRuntimeVersion = release.Version
	} else if validAnnouncement {
		status.TargetRuntimeVersion = announced
	}
	seen := map[string]bool{}
	maximum, sameSeries := "", ""
	exact := false
	for _, row := range rows {
		if row.ID != target && (family == "" || row.Family != family) {
			continue
		}
		if reviewed && row.ID == target && (row.Family != release.Family || row.Version != release.Version) {
			status.StateKnown = false
			return
		}
		if family == "php" && versionBranch(row.Version) != branch {
			continue
		}
		if row.ID == "" || seen[row.ID] {
			status.StateKnown = false
			return
		}
		seen[row.ID] = true
		if row.Status != "installed" {
			if row.ID == target {
				status.RuntimeUpdateIssue = "目标运行时状态需要核对，请先在版本管理中检查实际程序"
			}
			continue
		}
		known, ok := runtimecatalog.Find(row.ID)
		if !appcatalog.ValidVersion(row.Version) || ok && (known.Version != row.Version || known.Family != row.Family) || !ok && row.ID != row.Family+"-"+row.Version && row.ID != row.Family+"-system" {
			status.StateKnown = false
			return
		}
		status.Installed = true
		if comparison, valid := appcatalog.CompareVersions(row.Version, maximum); maximum == "" || valid && comparison > 0 {
			maximum = row.Version
		}
		if versionBranch(row.Version) == branch {
			if comparison, valid := appcatalog.CompareVersions(row.Version, sameSeries); sameSeries == "" || valid && comparison > 0 {
				sameSeries = row.Version
			}
		}
		exact = exact || reviewed && row.ID == target
	}
	if !status.Installed {
		return
	}
	selected := sameSeries
	if selected == "" {
		selected = maximum
	}
	status.InstalledVersion, status.InstalledRuntimeVersion = selected, selected
	status.VersionSource = "upstream-runtime"
	status.VersionKnown, status.Healthy = true, true
	status.TargetRuntimeInstalled = exact
	// A newer catalogue target does not erase the receipt of the selected,
	// actually installed runtime. This is display provenance only; update
	// admission still requires the current signed target and its own receipt.
	if !exact && family != "docker" {
		applyRegistryPreviousRuntimeReceipt(status, app, rows, receipts, family, selected)
	}
	if !reviewed {
		if validAnnouncement {
			comparison, comparable := appcatalog.CompareVersions(selected, announced)
			status.UpdateAvailable = comparable && comparison < 0
			if status.UpdateAvailable {
				status.UpdateSupported = false
				status.UpdateKind = "panel-upgrade"
				status.UpdateDetail = "仓库已公布更新运行时，但当前面板没有已审核安装源；请先升级面板"
			}
		}
		return
	}
	if sameSeries == "" {
		status.UpdateAvailable = true
		return
	}
	comparison, comparable := appcatalog.CompareVersions(sameSeries, release.Version)
	if !comparable {
		status.StateKnown = false
		return
	}
	if comparison > 0 {
		return // Never offer an older program as an automatic update.
	}
	if comparison < 0 {
		status.UpdateAvailable = true
		return
	}
	status.UpdateAvailable, status.UpdateKind = true, "runtime-package-review"
	receipt, exists := receipts[app.ID+":"+target]
	if !exact || !exists {
		status.UpdateAvailable, status.UpdateKind = true, "runtime-package-review"
		if exact && dockerReviewablePackage(app, release.Version) {
			status.UpdateKind = "docker-metrics-review"
		}
		return
	}
	digest, digestErr := hex.DecodeString(receipt.SHA256)
	base, _, _ := strings.Cut(receipt.Version, "-")
	legacyDockerPackage := app.ID == "docker-manager" && family == "docker" && app.Target == "docker-auto" && app.ManageRoute == "docker" &&
		(receipt.Version == "1-compat1" || receipt.Version == appcatalog.DockerMetricsVersion)
	if receipt.AppID != app.ID || receipt.Scope != target || receipt.Target != app.Target && receipt.Target != target || !appcatalog.ValidVersion(receipt.Version) || base != release.Version && !legacyDockerPackage || digestErr != nil || len(digest) != 32 || hex.EncodeToString(digest) != receipt.SHA256 || receipt.Version == app.Version && receipt.SHA256 != app.SHA256 {
		status.RuntimeUpdateIssue = "应用包版本记录与实际运行时或当前签名摘要不一致，请核对原安装任务"
		return
	}
	status.InstalledPackageVersion = receipt.Version
	comparison, comparable = appcatalog.CompareVersions(receipt.Version, app.Version)
	status.UpdateAvailable = comparable && comparison < 0
	if status.UpdateAvailable && exact && dockerReviewablePackage(app, release.Version) {
		status.UpdateKind = "docker-metrics-review"
	}
}

// Read the receipt only for the runtime whose upstream version is displayed.
// Never borrow another family, PHP branch, installed version or target's receipt.
func applyRegistryPreviousRuntimeReceipt(status *AppRegistryStatus, app appcatalog.CatalogItem, rows []registryInstalledRuntime, receipts map[string]registryReceipt, family, selected string) {
	var installed *registryReceipt
	for _, row := range rows {
		if row.Status != "installed" || row.Family != family || row.Version != selected {
			continue
		}
		receipt, exists := receipts[app.ID+":"+row.ID]
		if !exists {
			continue
		}
		digest, err := hex.DecodeString(receipt.SHA256)
		base, _, _ := strings.Cut(receipt.Version, "-")
		if receipt.AppID != app.ID || receipt.Scope != row.ID || receipt.Target != row.ID ||
			!appcatalog.ValidVersion(receipt.Version) || base != row.Version ||
			err != nil || len(digest) != 32 || hex.EncodeToString(digest) != receipt.SHA256 ||
			receipt.Version == app.Version && receipt.SHA256 != app.SHA256 {
			status.RuntimeUpdateIssue = "原运行时的应用包记录与实际程序不一致，请核对原安装任务"
			return
		}
		if installed != nil && (installed.Version != receipt.Version || installed.SHA256 != receipt.SHA256) {
			status.RuntimeUpdateIssue = "相同程序版本的应用包记录存在冲突，请在版本管理中核对原安装任务"
			return
		}
		copy := receipt
		installed = &copy
	}
	if installed != nil {
		status.InstalledPackageVersion = installed.Version
	}
}

// A future signed announcement can inform the user that a program is newer.
// It never admits a URL or marks an unreviewed source as installable.
func registryAnnouncedRuntimeVersion(app appcatalog.CatalogItem, family string) (string, bool) {
	if app.Provider != "runtime" || family == "" || family == "docker" || !strings.HasPrefix(app.Target, family+"-") {
		return "", false
	}
	version := strings.TrimPrefix(app.Target, family+"-")
	parts := strings.Split(version, ".")
	if len(parts) != 3 && !(family == "mysql" && len(parts) == 4) {
		return "", false
	}
	for _, part := range parts {
		if part == "" || len(part) > 1 && part[0] == '0' {
			return "", false
		}
		for _, digit := range part {
			if digit < '0' || digit > '9' {
				return "", false
			}
		}
	}
	if !appcatalog.ValidVersion(version) {
		return "", false
	}
	if app.Version != version {
		base, revision, found := strings.Cut(app.Version, "-compat")
		if !found || base != version || len(revision) == 0 || len(revision) > 4 || revision[0] == '0' {
			return "", false
		}
		for _, digit := range revision {
			if digit < '0' || digit > '9' {
				return "", false
			}
		}
	}
	if family == "php" {
		branch := map[string]string{"php-82": "8.2", "php-83": "8.3", "php-84": "8.4", "php-85": "8.5"}[app.ID]
		if branch == "" || versionBranch(version) != branch {
			return "", false
		}
	} else if app.ID != family {
		return "", false
	}
	return version, true
}

func announcedUnreviewedRuntimeVersion(app appcatalog.CatalogItem, family string) (string, bool) {
	if app.Provider != "runtime" || family == "" || family == "docker" || !strings.HasPrefix(app.Target, family+"-") {
		return "", false
	}
	version := strings.TrimPrefix(app.Target, family+"-")
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return "", false
	}
	for _, part := range parts {
		if part == "" || len(part) > 1 && part[0] == '0' {
			return "", false
		}
		for _, digit := range part {
			if digit < '0' || digit > '9' {
				return "", false
			}
		}
	}
	if _, comparable := appcatalog.CompareVersions(version, version); !comparable {
		return "", false
	}
	if app.Version != version {
		base, revision, found := strings.Cut(app.Version, "-compat")
		if !found || base != version || len(revision) == 0 || len(revision) > 4 || revision[0] == '0' {
			return "", false
		}
		for _, digit := range revision {
			if digit < '0' || digit > '9' {
				return "", false
			}
		}
	}
	if family == "php" {
		branch := map[string]string{"php-82": "8.2", "php-83": "8.3", "php-84": "8.4", "php-85": "8.5"}[app.ID]
		if branch == "" || parts[0]+"."+parts[1] != branch {
			return "", false
		}
	} else if app.ID != family {
		return "", false
	}
	return version, true
}
