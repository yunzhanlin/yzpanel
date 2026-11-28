package core

import (
	"context"
	"fmt"
	"local/panel/internal/appcatalog"
	"local/panel/internal/runtimecatalog"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
)

const registryPackageWorkers = 4

type registryPackageCheck struct {
	manifest appcatalog.Manifest
	err      error
}

// Package metadata and installed-state probes share the request deadline and
// run independently. Missing or unsupported metadata cannot erase an existing
// installation, nor advertise an install/update that the action gate rejects.
func (a *Server) appRegistryStatusesWithPackages(ctx context.Context, catalog appcatalog.Catalog) []AppRegistryStatus {
	var rows []AppRegistryStatus
	var inventory sync.WaitGroup
	inventory.Add(1)
	go func() {
		defer inventory.Done()
		rows = a.appRegistryStatuses(ctx, catalog)
	}()
	checks := a.inspectRegistryPackages(ctx, catalog)
	inventory.Wait()
	for i := range rows {
		if catalog.Apps[i].Stage == "ready" {
			applyRegistryPackageCheck(&rows[i], checks[i], runtimecatalog.HostPlatform(), runtime.GOARCH)
		}
	}
	return rows
}

func (a *Server) inspectRegistryPackages(ctx context.Context, catalog appcatalog.Catalog) []registryPackageCheck {
	checks := make([]registryPackageCheck, len(catalog.Apps))
	queue := make(chan int)
	var workers sync.WaitGroup
	for range registryPackageWorkers {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for i := range queue {
				if err := ctx.Err(); err != nil {
					checks[i].err = err
					continue
				}
				if a.AppCatalog == nil {
					checks[i].err = fmt.Errorf("应用仓库尚未配置")
					continue
				}
				checks[i].manifest, checks[i].err = a.AppCatalog.InspectManifest(ctx, catalog.Apps[i], filepath.Join(a.appRegistryCacheDir(), "inspection"))
			}
		}()
	}
	for i, item := range catalog.Apps {
		if item.Stage == "ready" {
			queue <- i
		}
	}
	close(queue)
	workers.Wait()
	return checks
}

func applyRegistryPackageCheck(status *AppRegistryStatus, check registryPackageCheck, platform, arch string) {
	state, detail := "verified", ""
	if check.err != nil {
		state, detail = "unverified", "应用清单尚未核对，请检查更新后重试："+check.err.Error()
	} else {
		status.PackageVerified = true
		compatibility := check.manifest.Compatibility
		status.PackageCompatibility = &compatibility
		if err := appCompatibleOn(check.manifest, platform, arch); err != nil {
			state = "incompatible"
			detail = fmt.Sprintf("%s；当前 %s / %s，清单支持 %s / %s", err, platform, arch, strings.Join(compatibility.OS, "、"), strings.Join(compatibility.Architectures, "、"))
		} else if err := appcatalog.CheckPanelRequirements(check.manifest); err != nil {
			state, detail = "panel-upgrade", err.Error()
		}
	}
	status.PackageState = state
	if detail == "" {
		return
	}
	status.Supported, status.UpdateSupported = false, false
	status.CompatibilityDetail = detail
	if status.UpdateAvailable {
		status.UpdateKind, status.UpdateDetail = "package-"+state, detail
	}
}
