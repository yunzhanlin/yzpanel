package core

import (
	"context"
	"database/sql"
	"errors"
	"local/panel/internal/appcatalog"
	"local/panel/internal/runtimecatalog"
	"net/http"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

type AppRegistryStatus struct {
	ID                      string                    `json:"id"`
	StateKnown              bool                      `json:"state_known"`
	Installed               bool                      `json:"installed"`
	Healthy                 bool                      `json:"healthy"`
	HealthPending           bool                      `json:"health_pending,omitempty"`
	Detail                  string                    `json:"detail"`
	Supported               bool                      `json:"supported"`
	ComposeReady            *bool                     `json:"compose_ready,omitempty"`
	ComposeStopped          bool                      `json:"compose_stopped,omitempty"`
	CompatibilityDetail     string                    `json:"compatibility_detail,omitempty"`
	InstalledVersion        string                    `json:"installed_version,omitempty"`
	VersionSource           string                    `json:"version_source,omitempty"`
	LatestVersion           string                    `json:"latest_version"`
	VersionKnown            bool                      `json:"version_known"`
	UpdateAvailable         bool                      `json:"update_available"`
	UpdateSupported         bool                      `json:"update_supported"`
	UpdateKind              string                    `json:"update_kind,omitempty"`
	UpdateDetail            string                    `json:"update_detail,omitempty"`
	Instances               []AppRegistryInstance     `json:"instances,omitempty"`
	PackageVerified         bool                      `json:"package_verified"`
	PackageState            string                    `json:"package_state,omitempty"`
	PackageCompatibility    *appcatalog.Compatibility `json:"package_compatibility,omitempty"`
	InstalledRuntimeVersion string                    `json:"installed_runtime_version,omitempty"`
	InstalledPackageVersion string                    `json:"installed_package_version,omitempty"`
	TargetRuntimeVersion    string                    `json:"target_runtime_version,omitempty"`
	TargetRuntimeInstalled  bool                      `json:"target_runtime_installed,omitempty"`
	RuntimeUpdateIssue      string                    `json:"runtime_update_issue,omitempty"`
	WAFPackageReview        bool                      `json:"waf_package_review,omitempty"`
}

type AppRegistryInstance struct {
	ID              string `json:"id"`
	Version         string `json:"version,omitempty"`
	VersionSource   string `json:"version_source,omitempty"`
	UpdateAvailable bool   `json:"update_available"`
}

type AppRegistryPage struct {
	Catalog appcatalog.Catalog  `json:"catalog"`
	Status  []AppRegistryStatus `json:"status"`
	Source  appcatalog.LoadInfo `json:"source"`
	Host    AppRegistryHost     `json:"host"`
}

type AppRegistryHost struct {
	Platform     string `json:"platform"`
	Architecture string `json:"architecture"`
}

// Version 1 catalogues omit compatibility. Keep the verified scope of the
// exact published package visible without loading its manifest in the store.
func registryPackagePlatformDetail(app appcatalog.CatalogItem, platform string) string {
	if app.Provider == "panel-module" && app.ID == "nginx-waf" && app.Target == "nginx-waf" &&
		app.Version == "2.6.0" && app.SHA256 == "465bd0775b41e8d7dd8d02de9497294a815a7467e919786fcae719791314c9f2" &&
		platform != "debian-13" && platform != "ubuntu-24.04" {
		return "Nginx 请求防火墙 2.6.0 签名包支持 Debian 13 和 Ubuntu 24.04"
	}
	if app.Provider == "panel-module" && app.ID == "nginx-waf" && app.Target == "nginx-waf" &&
		app.Version == appcatalog.CountryDataDebian12Version && !appcatalog.CountryDataDebian12Supports(platform) {
		return "Nginx 请求防火墙 2.6.1 签名包支持 Debian 12/13 和 Ubuntu 24.04"
	}
	return ""
}

func registrySupportOn(app appcatalog.CatalogItem, platform, arch string) (bool, string) {
	supportedOS := platform == "debian-12" || platform == "debian-13" || platform == "ubuntu-22.04" || platform == "ubuntu-24.04" || platform == "ubuntu-26.04"
	if !supportedOS || (arch != "amd64" && arch != "arm64") {
		return false, "当前系统不在 Debian 12/13、Ubuntu 22.04/24.04/26.04 的 64 位支持范围内"
	}
	if app.Stage != "ready" {
		return false, "该应用尚未完成安装器接入"
	}
	switch app.Provider {
	case "compose":
		if !IsDockerTemplate(app.Target) {
			return false, "当前面板没有该应用的受限安装器"
		}
		if _, legacy := LegacyPHPImage(app.Target); legacy && !LegacyPHPArchitectureSupported(app.Target, arch) {
			return false, "固定应用镜像仅支持 x86_64；ARM64 不启用模拟运行"
		}
	case "runtime":
		if app.Target == "docker-auto" {
			_, ok := runtimecatalog.DockerSpecOn(platform)
			return ok, ""
		}
		if _, ok := runtimecatalog.Find(app.Target); !ok {
			return false, "当前系统或架构没有该运行时的已审核安装源"
		}
	case "panel-module":
		if app.ID == "anti-intrusion" && app.Target == "intrusion-prevention" && app.Version == IntrusionAppVersion &&
			!appcatalog.IntrusionDebian12Supports(platform, arch) {
			return false, "SSH 防入侵 1.1.2 签名包支持 Debian 12/13、Ubuntu 22.04 和 Ubuntu 24.04"
		}
		// The version-1 catalogue has no compatibility field. This exact
		// published manifest is pinned by its digest and remains lazy-loaded.
		if app.ID == "anti-intrusion" && app.Target == "intrusion-prevention" &&
			app.Version == "1.1.1" && app.SHA256 == "6d612505ac72ec97fdafdbc0eb8dae999df296e5203bb47058f799dd2aa6f01e" &&
			platform != "debian-13" && platform != "ubuntu-22.04" && platform != "ubuntu-24.04" {
			return false, "SSH 防入侵 1.1.1 签名包支持 Debian 13、Ubuntu 22.04 和 Ubuntu 24.04"
		}
		if reason := registryPackagePlatformDetail(app, platform); reason != "" {
			return false, reason
		}
		if _, ok := FindAppModule(app.Target); !ok && app.Target != "nginx-waf" && app.Target != "system-hardening" && app.Target != "intrusion-prevention" {
			return false, "当前面板没有该功能处理器"
		}
		if app.Version != "" && ValidateSoftwareUpdate(app.Target, app.Version) != nil {
			return false, "新版应用需要先升级面板的受限功能处理器"
		}
	default:
		return false, "不支持该应用处理器"
	}
	return true, ""
}

func (a *Server) appRegistryCacheDir() string {
	return filepath.Join(a.Config.DataDir, "app-registry")
}

const (
	registryCatalogTimeout = 60 * time.Second
	registryPackageTimeout = 30 * time.Second
)

func (a *Server) loadAppCatalog(ctxTimeout time.Duration, r *http.Request) (appcatalog.Catalog, appcatalog.LoadInfo, error) {
	if a.AppCatalog == nil {
		return appcatalog.Catalog{}, appcatalog.LoadInfo{}, errors.New("应用目录客户端尚未就绪；未提交操作")
	}

	ctx, cancel := contextWithTimeout(r.Context(), ctxTimeout)
	defer cancel()
	maxAge := 5 * time.Minute
	if r.URL.Query().Get("refresh") == "1" {
		maxAge = 0
	}
	cache := filepath.Join(a.appRegistryCacheDir(), "catalog")
	platform := runtimecatalog.HostPlatform()
	if runtime.GOOS == "linux" && platform != "" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64") {
		scope := appcatalog.CatalogScope{Platform: platform, Architecture: runtime.GOARCH}
		if r.URL.Query().Get("refresh") == "1" {
			return a.AppCatalog.RefreshCatalogForHost(ctx, cache, scope)
		}
		return a.AppCatalog.LoadCatalogForHost(ctx, cache, maxAge, scope)
	}
	if r.URL.Query().Get("refresh") == "1" {
		return a.AppCatalog.RefreshCatalog(ctx, cache)
	}
	return a.AppCatalog.LoadCatalog(ctx, cache, maxAge)
}

// contextWithTimeout is a small seam for tests and keeps every GitHub request bounded.
var contextWithTimeout = func(parent context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, timeout)
}

func (a *Server) appRegistryStatuses(ctx context.Context, catalog appcatalog.Catalog) []AppRegistryStatus {
	var receiptErr error
	receipts := map[string]registryReceipt{}
	var runtimes struct {
		Installed     []registryInstalledRuntime `json:"installed"`
		UnverifiedPHP []string                   `json:"unverified_php_releases"`
	}
	software := map[string]SoftwareAppStatus{}
	var softwareRows []SoftwareAppStatus
	compose := map[string]bool{}
	composeHealthy := map[string]bool{}
	var projects struct {
		ComposeReady *bool `json:"compose_ready"`
		Projects     []struct {
			ID                  string   `json:"id"`
			TemplateID          string   `json:"template_id"`
			TemplateProfile     string   `json:"template_profile,omitempty"`
			State               string   `json:"state"`
			AllContainersExited bool     `json:"all_containers_exited"`
			StateKnown          *bool    `json:"state_known,omitempty"`
			Services            int      `json:"services"`
			Running             int      `json:"running"`
			Healthy             int      `json:"healthy"`
			Images              []string `json:"images"`
		} `json:"projects"`
	}
	// Independent probes must not inherit time already spent by a slow earlier probe.
	var runtimeErr, softwareErr, composeErr error
	var probes sync.WaitGroup
	if a.Store != nil {
		probes.Add(1)
		go func() {
			defer probes.Done()
			receiptErr = a.reconcileRegistryReceipts(ctx)
			var readErr error
			receipts, readErr = a.Store.registryReceipts()
			if readErr != nil {
				receiptErr = readErr
			}
		}()
	}
	softwarePath := "/v1/software?inventory=1"
	var loadBalanceReceipt SoftwareAppStatus
	var loadBalanceErr error
	observeLoadBalance := slices.ContainsFunc(catalog.Apps, func(app appcatalog.CatalogItem) bool {
		return app.Provider == "panel-module" && app.Target == "load-balance" && app.Stage == "ready"
	})
	if observeLoadBalance {
		softwarePath += "&exclude_load_balance=1"
		probes.Add(1)
		go func() {
			defer probes.Done()
			loadBalanceErr = a.Executor.Call(ctx, http.MethodGet, LoadBalanceInventoryPath, nil, &loadBalanceReceipt)
		}()
	}
	probes.Add(3)
	go func() {
		defer probes.Done()
		runtimeErr = a.Executor.Call(ctx, http.MethodGet, "/v1/runtimes", nil, &runtimes)
	}()
	go func() {
		defer probes.Done()
		softwareErr = a.Executor.Call(ctx, http.MethodGet, softwarePath, nil, &softwareRows)
	}()
	go func() {
		defer probes.Done()
		composeErr = a.Executor.Call(ctx, http.MethodGet, "/v1/docker/projects", nil, &projects)
	}()
	probes.Wait()
	if softwareErr == nil {
		for _, item := range softwareRows {
			if _, duplicate := software[item.ID]; duplicate {
				item.StateUnknown = true
			}
			software[item.ID] = item
		}
	}
	if composeErr == nil {
		for _, project := range projects.Projects {
			if project.TemplateID != "" {
				if project.TemplateID == "memcached-cache" && project.TemplateProfile == MemcachedUnixProfile && project.State == "retired" {
					continue // Historical receipt stays; no live installation is invented.
				}
				compose[project.TemplateID] = true
				if project.State == "running" && project.Services > 0 && project.Running == project.Services && project.Healthy == project.Services {
					composeHealthy[project.TemplateID] = true
				}
			}
		}
	}
	out := make([]AppRegistryStatus, 0, len(catalog.Apps))
	for _, app := range catalog.Apps {
		supported, compatibilityDetail := registrySupportOn(app, runtimecatalog.HostPlatform(), runtime.GOARCH)
		if supported && app.Provider == "compose" && IsMongoDBTemplate(app.Target) {
			if err := MongoDBKernelCompatibility(app.Target); err != nil {
				supported, compatibilityDetail = false, err.Error()
			}
		}
		status := AppRegistryStatus{ID: app.ID, StateKnown: true, Detail: "未安装", Supported: supported, CompatibilityDetail: compatibilityDetail, LatestVersion: app.Version}
		phpRelease, finalLegacyPHP := findFinalLegacyPHPRelease(app.Target)
		finalLegacyPHP = finalLegacyPHP && app.ID == phpRelease.appID && app.Version == phpRelease.appVersion
		phpMyAdminUpgrade := app.ID == "phpmyadmin" && app.Version == phpMyAdminTemplateAppVersion(app.Target)
		openLiteSpeedUpgrade := app.ID == "openlitespeed" && app.Version == openLiteSpeedTemplateAppVersion(app.Target)
		rabbitMQUpgrade := app.ID == "rabbitmq" && app.Target == RabbitMQ440Template && app.Version == rabbitMQ440AppVersion
		mongoDBUpgrade := app.ID == "mongodb" && app.Target == MongoDB8038Template && app.Version == mongoDB8038AppVersion
		elasticUpgrade := app.ID == "elasticsearch" && app.Version == elasticsearchSnapshotTemplateVersion(app.Target)
		var previousComposeTargets []string
		if finalLegacyPHP {
			previousComposeTargets = previousLegacyPHPTemplates(phpRelease)
		} else if phpMyAdminUpgrade {
			previousComposeTargets = []string{PhpMyAdminLegacyTemplate}
			if app.Target == PhpMyAdmin523PHP8337Template {
				previousComposeTargets = append(previousComposeTargets, PhpMyAdmin523Template)
			}
		} else if openLiteSpeedUpgrade {
			previousComposeTargets = []string{OpenLiteSpeedLegacyTemplate}
			if app.Target == OpenLiteSpeed194PHP8337Template {
				previousComposeTargets = append(previousComposeTargets, OpenLiteSpeed194Template)
			}
		} else if rabbitMQUpgrade {
			previousComposeTargets = []string{RabbitMQLegacyTemplate}
		} else if mongoDBUpgrade {
			previousComposeTargets = []string{MongoDBLegacyTemplate}
		} else if elasticUpgrade {
			previousComposeTargets = []string{ElasticsearchLegacyTemplate}
			if app.Target == Elasticsearch957Template {
				previousComposeTargets = append(previousComposeTargets, ElasticsearchSnapshotTemplate)
			}
		}
		if app.Stage != "ready" {
			status.Detail = map[string]string{"integration": "正在接入安装器", "design": "功能实现中"}[app.Stage]
			out = append(out, status)
			continue
		}
		switch app.Provider {
		case "runtime":
			status.StateKnown = runtimeErr == nil
			if status.StateKnown {
				applyRegistryRuntimeStatus(&status, app, runtimes.Installed, receipts, runtimecatalog.HostPlatform())
				if strings.HasPrefix(app.ID, "php-") && slices.Contains(runtimes.UnverifiedPHP, app.Target) {
					status.RuntimeUpdateIssue = "目标 PHP 目录已存在，但未通过运行时完整性校验。原文件保留，请先核对版本记录。"
					if !status.Installed {
						status.Supported = false
						status.Detail, status.CompatibilityDetail = status.RuntimeUpdateIssue, status.RuntimeUpdateIssue
					}
				}
			}
		case "panel-module":
			row, present := software[app.Target]
			if app.Target == "load-balance" && observeLoadBalance {
				var httpErr *ExecutorHTTPError
				switch {
				case loadBalanceErr == nil:
					row, present = loadBalanceReceipt, loadBalanceReceipt.ID == app.Target
				case errors.As(loadBalanceErr, &httpErr) && httpErr.Status == http.StatusNotFound:
					// Before this endpoint existed, the inventory included the row.
				default:
					row, present = SoftwareAppStatus{}, false
				}
			}
			status.StateKnown = present && !row.StateUnknown
			status.Installed, status.Healthy = row.Installed, row.Healthy
			status.HealthPending = status.StateKnown && row.Installed && row.HealthPending && !row.Healthy
			status.InstalledVersion = row.Version
			status.VersionKnown = status.Installed && appcatalog.ValidVersion(row.Version)
			if row.Detail != "" {
				status.Detail = row.Detail
			}
		case "compose":
			status.StateKnown = composeErr == nil
			if composeErr == nil {
				status.ComposeReady = projects.ComposeReady
			}
			status.Installed = compose[app.Target]
			status.Healthy = composeHealthy[app.Target]
			previousComposeInstalled := false
			if !status.Installed || rabbitMQUpgrade || mongoDBUpgrade || elasticUpgrade {
				for _, target := range previousComposeTargets {
					if compose[target] {
						previousComposeInstalled = true
						status.Installed = true
						status.Healthy = status.Healthy || composeHealthy[target]
						status.UpdateAvailable = true
					}
				}
			}
			exitedInstances := 0
			for _, project := range projects.Projects {
				if project.TemplateID != app.Target && !(previousComposeInstalled && slices.Contains(previousComposeTargets, project.TemplateID)) {
					continue
				}
				if project.TemplateProfile == MemcachedUnixProfile && project.State == "retired" {
					if project.StateKnown == nil || !*project.StateKnown || project.Services != 0 || project.Running != 0 || project.Healthy != 0 {
						status.StateKnown = false
					}
					continue
				}
				if project.StateKnown != nil && !*project.StateKnown {
					status.StateKnown = false
					continue
				}
				if project.AllContainersExited && project.State == "stopped" && project.Running == 0 && project.Healthy == 0 {
					exitedInstances++
				}
				instance := AppRegistryInstance{ID: project.ID}
				instance.Version = registryImageVersion(app, project.Images)
				if instance.Version != "" {
					instance.VersionSource = "upstream-image"
				}
				hasPackageReceipt := false
				if receipt, ok := receipts[app.ID+":"+project.ID]; ok && receipt.Target == project.TemplateID {
					instance.Version = receipt.Version
					instance.VersionSource = "application-receipt"
					hasPackageReceipt = true
				}
				cmp, valid := appcatalog.CompareVersions(instance.Version, app.Version)
				instance.UpdateAvailable = valid && cmp < 0 || registryLegacyMemcachedPackageReview(app, project.Images, hasPackageReceipt) || registryLegacyMemcachedUnixReview(app, project.TemplateProfile, project.Images, hasPackageReceipt)
				status.Instances = append(status.Instances, instance)
				status.UpdateAvailable = status.UpdateAvailable || instance.UpdateAvailable
			}
			status.ComposeStopped = status.Installed && status.StateKnown && exitedInstances > 0 && exitedInstances == len(status.Instances)
			if len(status.Instances) == 1 {
				status.InstalledVersion = status.Instances[0].Version
				status.VersionSource = status.Instances[0].VersionSource
				status.VersionKnown = appcatalog.ValidVersion(status.InstalledVersion)
			}
		}
		if !status.StateKnown {
			status.Installed, status.Healthy, status.VersionKnown = false, false, false
			status.InstalledVersion = ""
			status.VersionSource = ""
			status.UpdateAvailable = false
		}
		if app.Provider != "runtime" && status.Installed && status.VersionKnown {
			cmp, valid := appcatalog.CompareVersions(status.InstalledVersion, app.Version)
			status.UpdateAvailable = status.UpdateAvailable || (valid && cmp < 0)
		}
		if !status.StateKnown {
			status.UpdateAvailable = false
		}
		applyWAFRegistryPackageReview(&status, app, software[app.Target], receipts)
		if status.UpdateAvailable {
			switch app.Provider {
			case "panel-module":
				status.UpdateKind = "module"
				status.UpdateSupported = supported && ValidateSoftwareUpdate(app.Target, app.Version) == nil
				status.UpdateDetail = "新版功能由签名面板提供；更新保留配置、数据、基线和历史报告"
				if status.WAFPackageReview {
					status.UpdateKind = "waf-package-review"
					status.UpdateDetail = "核对正在运行的 WAF 规则，成功后登记同版本签名应用包"
				}
			case "runtime":
				if status.UpdateKind == "docker-metrics-review" {
					status.UpdateSupported = supported
					status.UpdateDetail = "核对已安装的 Docker Engine 和服务后登记签名应用包，保留容器和数据卷"
					break
				}
				if status.UpdateKind != "runtime-package-review" {
					status.UpdateKind = "runtime"
				}
				status.UpdateSupported = supported
				status.UpdateDetail = "安装或核对已审核的运行时版本；不自动切换网站或迁移数据库"
				if status.UpdateKind == "runtime-package-review" {
					status.UpdateDetail = "未记录此应用包修订；核对已安装精确版本，若目标已缺失则安装签名目录固定版本。不自动切换网站或迁移数据库"
				}
				if app.ID == "docker-manager" {
					status.UpdateKind, status.UpdateSupported = "runtime-host-review", false
					status.UpdateDetail = "Docker 为宿主软件，须先核对固定软件包、容器影响和维护窗口；此处不自动替换 Docker 服务，请打开运行环境核对"
				}
			case "compose":
				status.UpdateKind = "compose-review"
				status.UpdateDetail = "请在 Docker 管理中逐项目核对镜像和数据迁移；不批量替换容器或重建数据卷"
				if finalLegacyPHP && !compose[app.Target] {
					status.UpdateKind, status.UpdateSupported = "compose-parallel", supported
					status.UpdateDetail = "在另一个回环端口创建独立的 PHP " + phpRelease.version + " 容器和数据卷。现有容器继续使用原镜像和原卷。"
				}
				if phpMyAdminUpgrade && !compose[app.Target] {
					status.UpdateKind, status.UpdateSupported = "compose-parallel", supported
					status.UpdateDetail = "在另一个回环端口安装 phpMyAdmin 5.2.3，现有管理入口继续运行。可选择连接同一个 MySQL 实例。"
				}
				if openLiteSpeedUpgrade && !compose[app.Target] {
					status.UpdateKind, status.UpdateSupported = "compose-parallel", supported
					status.UpdateDetail = "在另一对回环端口安装 OpenLiteSpeed 1.9.4。原网站、管理后台和数据卷继续保留。"
				}
				if rabbitMQUpgrade {
					status.UpdateDetail = "已有 RabbitMQ 4.1 项目需要按 4.1 → 4.2 → 4.4 迁移原数据。请在 Docker 管理逐项目核对。新装使用独立数据卷。"
				}
				if mongoDBUpgrade {
					status.UpdateDetail = "旧实例和数据卷继续保留。请备份并核对数据迁移后再切换连接。"
					if !compose[app.Target] {
						status.UpdateKind, status.UpdateSupported = "compose-parallel", supported
						status.UpdateDetail = "可先在另一回环端口安装 MongoDB 8.0.38，用独立卷验证数据迁移。旧实例继续使用原端口和原卷。"
					}
				}
				if elasticUpgrade {
					status.UpdateDetail = "旧实例继续使用原端口和原卷。新版使用独立快照卷，恢复时请使用新索引名。"
					if !compose[app.Target] {
						status.UpdateKind, status.UpdateSupported = "compose-parallel", supported
					}
				}
				if app.ID == "memcached" && app.Target == "memcached-cache" && app.Version == appcatalog.MemcachedDigestVersion {
					status.UpdateKind = "memcached-original"
					status.UpdateSupported = supported
					status.UpdateDetail = "逐实例预检并明确确认缓存可能清空；保留原镜像，实际健康后才记录新版，未知结果不重发"
				} else if app.ID == "memcached" && app.Target == "memcached-cache" && app.Version == appcatalog.MemcachedUnixVersion {
					status.UpdateKind, status.UpdateSupported = "memcached-unix-migration", false
					status.UpdateDetail = "新版使用独立 Unix Socket，旧 TCP 实例不能原地转换。请先新建 Socket 实例、修改网站连接并核对，再单独停用旧实例；不复制缓存、不自动停用或卸载旧实例"
				}
			}
			if !status.UpdateSupported && app.Provider != "compose" && status.UpdateKind != "runtime-host-review" {
				if reason := registryPackagePlatformDetail(app, runtimecatalog.HostPlatform()); reason != "" {
					status.UpdateKind = "platform-incompatible"
					status.UpdateDetail = reason
				} else {
					status.UpdateKind = "panel-upgrade"
					status.UpdateDetail = "仓库已有新版，但当前面板缺少已审核处理器，请先升级面板"
				}
			}
		} else if status.Installed && !status.VersionKnown {
			status.UpdateDetail = "旧安装未记录应用包版本，不能据此判定已是最新版；请核对管理页"
		}
		if status.RuntimeUpdateIssue != "" {
			status.UpdateSupported = false
			status.UpdateKind, status.UpdateDetail = "runtime-record-review", status.RuntimeUpdateIssue
		}
		if receiptErr != nil {
			status.UpdateSupported = false
			status.UpdateDetail = "应用版本记录读取失败，请稍后重试"
		}
		applyRegistryWAFConfigurationReview(&status, app)
		a.applyLoadBalanceStreamStoreReview(ctx, app, &status)
		if !status.StateKnown {
			status.Detail = "状态暂未确认，请刷新；不会据此重复安装"
		}
		if status.Installed && status.Detail == "未安装" {
			switch {
			case status.Healthy:
				status.Detail = "已安装且健康探针通过"
			case status.ComposeStopped:
				status.Detail = "应用实例均已停止，可在管理页查看或启动"
			default:
				status.Detail = "已安装，需要核对运行状态"
			}
		}
		out = append(out, status)
	}
	return out
}

func versionBranch(version string) string {
	parts := strings.Split(strings.SplitN(version, "-", 2)[0], ".")
	if len(parts) >= 2 {
		return strings.Join(parts[:2], ".")
	}
	return version
}

func registryImageVersion(app appcatalog.CatalogItem, images []string) string {
	if app.ID == "mongodb" && len(images) == 1 && images[0] == dockerMongoDBImage {
		return "8.0.32"
	}
	if app.ID == "openlitespeed" && IsOpenLiteSpeed194Template(app.Target) && len(images) == 1 && images[0] == openLiteSpeedTemplateImage(app.Target) {
		return "1.9.4"
	}
	for _, release := range finalLegacyPHPReleases {
		if app.ID != release.appID {
			continue
		}
		for _, image := range images {
			if image == release.image {
				return release.version
			}
		}
	}
	prefix := map[string]string{"memcached": "memcached:", "phpmyadmin": "phpmyadmin:", "mongodb": "mongo:", "elasticsearch": "docker.elastic.co/elasticsearch/elasticsearch:", "rabbitmq": "rabbitmq:", "openlitespeed": "litespeedtech/openlitespeed:"}[app.ID]
	if strings.HasPrefix(app.ID, "php-") {
		prefix = "devilbox/php-fpm:"
	}
	if prefix == "" {
		return ""
	}
	for _, image := range images {
		if !strings.HasPrefix(image, prefix) {
			continue
		}
		version := strings.SplitN(strings.TrimPrefix(image, prefix), "@", 2)[0]
		version = strings.SplitN(version, "-", 2)[0]
		// Floating major/minor tags cannot prove an exact installed version.
		if len(strings.Split(version, ".")) < 3 {
			return ""
		}
		if appcatalog.ValidVersion(version) {
			return version
		}
	}
	return ""
}

// An upstream daemon version is not a recorded application package revision.
// Semver correctly orders 1.6.45 above its prerelease-shaped compat2 suffix,
// but that must not hide this exact supported legacy-template migration when
// this instance has NO package receipt. Keep the actual upstream display, do
// not fabricate compat1/compat2 receipts or weaken global version comparison.
// This only offers explicit native preflight; it cannot queue or authorize an
// update. Changed/ambiguous images, other packages, and real newer receipts
// retain their existing conservative behavior.
func registryLegacyMemcachedPackageReview(app appcatalog.CatalogItem, images []string, hasPackageReceipt bool) bool {
	return !hasPackageReceipt && app.ID == "memcached" && app.Provider == "compose" && app.Target == "memcached-cache" && app.Version == appcatalog.MemcachedDigestVersion && len(images) == 1 && images[0] == "memcached:1.6.45-alpine"
}

func (a *Server) installRegistryApp(w http.ResponseWriter, r *http.Request, u identity) {
	var in registryInstallInput
	if !decode(w, r, &in) {
		return
	}
	requestInput := in // Preserve client identity before Compose defaults/names.
	key := r.Header.Get("Idempotency-Key")
	replay := func() bool {
		prior, found, err := a.Store.registryInstallReplay(r.PathValue("id"), u.ID, key, requestInput)
		if err != nil {
			fail(w, 409, err.Error())
			return true
		}
		if found {
			a.sendRegistryInstallReplay(w, r, prior)
			return true
		}
		return false
	}
	if replay() {
		return
	}
	query := r.URL.Query()
	query.Set("refresh", "1")
	r.URL.RawQuery = query.Encode()
	catalog, source, err := a.loadAppCatalog(registryCatalogTimeout, r)
	if err != nil || source.Stale {
		if replay() {
			return
		}
		fail(w, 503, "无法确认当前签名应用目录，未执行安装")
		return
	}
	item, ok := appcatalog.Find(catalog, strings.TrimSpace(r.PathValue("id")))
	if !ok {
		if replay() {
			return
		}
		fail(w, 404, "应用不在已签名目录中")
		return
	}
	if (in.ExpectedVersion != "" && in.ExpectedVersion != item.Version) || (in.ExpectedSHA256 != "" && in.ExpectedSHA256 != item.SHA256) {
		if replay() {
			return
		}
		fail(w, 409, "应用目录已变化，请刷新后重试")
		return
	}
	ctx, cancel := contextWithTimeout(r.Context(), registryPackageTimeout)
	defer cancel()
	manifest, err := a.AppCatalog.FetchManifest(ctx, item, filepath.Join(a.appRegistryCacheDir(), "packages"))
	if err != nil {
		if replay() {
			return
		}
		fail(w, 409, err.Error())
		return
	}
	if err = appCompatible(manifest); err != nil {
		if replay() {
			return
		}
		fail(w, 409, err.Error())
		return
	}
	if manifest.Delivery.Provider == "compose" {
		err = validateRegistryComposeDelivery(manifest)
		if err == nil && IsMongoDBTemplate(manifest.Delivery.Target) {
			err = MongoDBKernelCompatibility(manifest.Delivery.Target)
		}
		if err != nil {
			if replay() {
				return
			}
			fail(w, 409, err.Error())
			return
		}
	}
	if loadBalanceStreamStoreRelease(item) {
		if detail := a.loadBalanceStreamStoreBlock(ctx); detail != "" {
			if replay() {
				return
			}
			fail(w, 409, detail)
			return
		}
	}
	_ = a.Store.Audit(u.Username, "app-registry.pull", manifest.ID+"@"+manifest.Version, "verified")
	switch manifest.Delivery.Provider {
	case "runtime":
		releaseID := manifest.Delivery.Target
		if releaseID == "docker-auto" {
			releases := runtimecatalog.DockerReleaseOn(runtimecatalog.HostPlatform())
			if len(releases) != 1 {
				fail(w, 409, "当前系统没有已审核的 Docker 安装包")
				return
			}
			releaseID = releases[0].ID
		}
		if _, ok := runtimecatalog.Find(releaseID); !ok {
			fail(w, 409, "应用包引用的运行时未纳入本机允许列表")
			return
		}
		job, err := a.Store.queueInstallBound(releaseID, key, u.Username, a.Store.bindRegistryInstall(item, releaseID, key, u.ID, in))
		if err != nil {
			if replay() {
				return
			}
			fail(w, 409, err.Error())
			return
		}
		send(w, 202, map[string]any{"job_id": job, "provider": "runtime", "target": releaseID})
	case "panel-module":
		_, moduleOK := FindAppModule(manifest.Delivery.Target)
		if !moduleOK && manifest.Delivery.Target != "nginx-waf" && manifest.Delivery.Target != "system-hardening" && manifest.Delivery.Target != "intrusion-prevention" {
			fail(w, 409, "当前面板版本尚未提供该功能处理器")
			return
		}
		if err = ValidateSoftwareInstallVersion(manifest.Delivery.Target, manifest.Version); err != nil {
			fail(w, 409, err.Error())
			return
		}
		if manifest.Delivery.Target == "nginx-waf" && !NginxWAFReleaseSupported(manifest.Version) {
			fail(w, 409, "Nginx WAF 新安装须使用与面板实现匹配的签名版本；请刷新应用商店，未排队或隐式提升旧包")
			return
		}
		bind := a.Store.bindRegistryInstall(item, manifest.Delivery.Target, key, u.ID, in)
		bind = a.Store.bindLoadBalanceStreamRegistryRequest(u.ID, key, manifest.Delivery.Target, manifest.Version, bind)
		if wafApplyApp(manifest.Delivery.Target) {
			registryBind := bind
			wafBind := a.Store.bindWAFApplyRequest(manifest.Delivery.Target, key, u)
			bind = func(tx *sql.Tx, job string, existing bool) error {
				if err := registryBind(tx, job, existing); err != nil {
					return err
				}
				return wafBind(tx, job, existing)
			}
		}
		// Every module keeps the exact verified package identity. An empty
		// selection lets a newer executor silently substitute its implementation
		// version (notably mobile1.3.0 ->1.3.2), hiding a genuine store update.
		var job string
		if securityRegistryTarget(manifest.Delivery.Target) {
			original := registrySecurityRequest(u, requestInput)
			if in.ExpectedVersion == "" || in.ExpectedSHA256 == "" {
				original = signedSecurityRequest{}
			}
			job, err = a.Store.queueSignedSecurityActionIntegrated(item, "install", in.Settings, key, u.Username, original, false, bind)
		} else {
			job, err = a.Store.queueSoftwareActionBound(manifest.Delivery.Target, "install", in.Settings, manifest.Version, key, u.Username, bind)
		}
		if err != nil {
			if replay() {
				return
			}
			fail(w, 409, err.Error())
			return
		}
		send(w, 202, map[string]any{"job_id": job, "provider": "panel-module", "target": manifest.Delivery.Target})
	case "compose":
		if !IsDockerTemplate(manifest.Delivery.Target) {
			fail(w, 409, "当前面板版本尚未提供该 Compose 处理器")
			return
		}
		var op DockerProjectRequest
		if appcatalog.IsMemcachedUnixManifest(manifest) {
			// Never feed a socket-only package into the legacy host-port
			// template. The immutable reservation binds actor, website and
			// the fixed placeholder payload; only Root resolves Linux IDs.
			op, err = registryMemcachedUnixRequest(manifest, in, u.ID, ID())
			if err != nil {
				fail(w, 409, err.Error())
				return
			}
		} else {
			if in.HostPort == 0 {
				in.HostPort = map[string]int{
					"memcached-cache": 21211, MongoDBLegacyTemplate: 27017, MongoDB8038Template: 27017, ElasticsearchLegacyTemplate: 19200, ElasticsearchSnapshotTemplate: 19201, Elasticsearch957Template: 19202, RabbitMQLegacyTemplate: 15672, RabbitMQ440Template: 15672,
					PhpMyAdminLegacyTemplate: 18080, PhpMyAdmin523Template: 18081, PhpMyAdmin523PHP8337Template: 18092,
					legacyPHP81BookwormCompat3Template: 18094, legacyPHP80BullseyeCompat3Template: 18093,
					legacyPHP81BookwormCompat2Template: 18082, legacyPHP80BullseyeCompat2Template: 18083,
					legacyPHP74BullseyeCompat3Template: 18084,
					"php-legacy-54-bookworm-compat3":   18085,
					"php-legacy-55-bookworm-compat3":   18086,
					"php-legacy-56-stretch-compat3":    18087,
					"php-legacy-70-stretch-compat3":    18088,
					"php-legacy-71-stretch-compat3":    18089,
					"php-legacy-72-buster-compat3":     18090,
					"php-legacy-73-buster-compat3":     18091,
					OpenLiteSpeedLegacyTemplate:        18888, OpenLiteSpeed194Template: 18890, OpenLiteSpeed194PHP8337Template: 18896,
				}[manifest.Delivery.Target]
				if in.HostPort == 0 {
					in.HostPort = 18080
				}
			}
			if strings.TrimSpace(in.Name) == "" {
				in.Name = manifest.Delivery.Target + "-" + ID()[:8]
			}
			compose, err := dockerTemplate(manifest.Delivery.Target, in.HostPort)
			if err != nil {
				fail(w, 409, err.Error())
				return
			}
			op = DockerProjectRequest{JobID: ID(), ProjectID: ID(), Action: "create", Name: strings.TrimSpace(in.Name), Compose: compose, TemplateID: manifest.Delivery.Target}
			if IsPhpMyAdminTemplate(op.TemplateID) && in.Settings["mysql_server_id"] != nil {
				databaseRequest := r.Clone(ctx)
				databaseRequest.Method, databaseRequest.URL.Path = http.MethodGet, "/api/databases"
				if !a.appRoleAllowed(u, databaseRequest) {
					fail(w, 403, "当前角色无法访问本机 MySQL 实例")
					return
				}
				serverID, valid := in.Settings["mysql_server_id"].(string)
				server, readErr := a.Store.DatabaseServer(serverID)
				if !valid || !ValidID(serverID) || readErr != nil || !ValidDatabaseServer(server) || server.Status != "running" {
					fail(w, 409, "请选择正在运行的云栈 MySQL 实例")
					return
				}
				op.MySQLServerID = serverID
			}
		}
		if err = ValidateDockerProject(op); err != nil {
			fail(w, 409, err.Error())
			return
		}
		var unixSubmission *MemcachedUnixInstallSubmission
		if op.TemplateProfile == MemcachedUnixProfile {
			// Fetch signed catalog/manifest bytes only, before the one atomic
			// reservation. Root re-verifies its own compiled key independently.
			envelope, fetchErr := a.AppCatalog.FetchMemcachedUnixReleaseEnvelope(ctx, item.Version, item.SHA256)
			if fetchErr != nil {
				fail(w, 409, fetchErr.Error())
				return
			}
			value, bindErr := NewMemcachedUnixInstallSubmission(op, MemcachedUnixBinding{Version: item.Version, ManifestSHA256: item.SHA256}, envelope)
			if bindErr != nil {
				fail(w, 409, bindErr.Error())
				return
			}
			unixSubmission = &value
		}
		prior, fresh, err := a.Store.reserveRegistryCompose(item, key, u, requestInput, op)
		if err != nil || !fresh {
			if replay() {
				return
			}
			fail(w, 409, "无法保留 Compose 安装身份，未提交")
			return
		}
		var result DockerJobResult
		endpoint := "/v1/docker/projects/jobs"
		var transfer any = op
		if unixSubmission != nil {
			endpoint = "/v1/docker/memcached-unix/installs/" + op.JobID
			transfer = *unixSubmission
		}
		if err = a.Executor.Call(r.Context(), http.MethodPost, endpoint, transfer, &result); err != nil ||
			result.JobID != op.JobID || result.ProjectID != op.ProjectID || result.Kind != "compose" || !validRegistryComposeJobState(result.State) {
			var refused *ExecutorHTTPError
			if endpoint == "/v1/docker/projects/jobs" && errors.As(err, &refused) &&
				refused.Status == http.StatusConflict && refused.Code == ComposeDispatchRefusedCode && refused.OperationID == prior.JobID &&
				a.Store.recordRegistryComposeDispatchRefusal(prior) == nil {
				sendRegistryComposeDispatchRefused(w, prior)
				return
			}
			// A timeout may hide a successful write. Query the reserved job only;
			// do not generate another project or resubmit the original POST.
			a.sendRegistryInstallReplay(w, r, prior)
			return
		}
		send(w, 202, result)
	default:
		fail(w, 409, "应用包处理器不受支持")
	}
}

func (a *Server) updateRegistryApp(w http.ResponseWriter, r *http.Request, u identity) {
	var in registryUpdateRequest
	if !decode(w, r, &in) {
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if a.replaySignedRegistryAction(w, r, "update", in.ExpectedVersion, in.ExpectedSHA256, registrySecurityRequest(u, in)) {
		return
	}
	replay := func() bool {
		prior, found, err := a.Store.registryUpdateReplay(r.PathValue("id"), u.ID, key, registryUpdateInput{in.ExpectedVersion, in.ExpectedSHA256})
		if err != nil {
			fail(w, 409, err.Error())
			return true
		}
		if found {
			send(w, 202, map[string]string{"job_id": prior.JobID, "provider": prior.Provider})
			return true
		}
		return false
	}
	if replay() {
		return
	}
	q := r.URL.Query()
	q.Set("refresh", "1")
	r.URL.RawQuery = q.Encode()
	catalog, source, err := a.loadAppCatalog(registryCatalogTimeout, r)
	if err != nil || source.Stale {
		if replay() {
			return
		}
		fail(w, 503, "无法确认仓库最新版本，未执行更新")
		return
	}
	item, ok := appcatalog.Find(catalog, r.PathValue("id"))
	if !ok {
		if replay() {
			return
		}
		fail(w, 404, "应用不在签名目录中")
		return
	}
	if in.ExpectedVersion != item.Version || in.ExpectedSHA256 != item.SHA256 {
		if replay() {
			return
		}
		fail(w, 409, "应用目录已变化，请刷新后重试")
		return
	}
	ctx, cancel := contextWithTimeout(r.Context(), registryPackageTimeout)
	defer cancel()
	var status AppRegistryStatus
	for _, row := range a.appRegistryStatuses(ctx, catalog) {
		if row.ID == item.ID {
			status = row
		}
	}
	if !status.StateKnown || !status.Installed || !status.UpdateAvailable || !status.UpdateSupported || in.ReviewPackage != status.WAFPackageReview {
		// The first request may commit and finish after our initial lookup.
		if replay() {
			return
		}
		fail(w, 409, "当前应用不能自动更新: "+status.UpdateDetail)
		return
	}
	manifest, err := a.AppCatalog.FetchManifest(ctx, item, filepath.Join(a.appRegistryCacheDir(), "packages"))
	if err != nil {
		if replay() {
			return
		}
		fail(w, 409, err.Error())
		return
	}
	if err = appCompatible(manifest); err != nil {
		if replay() {
			return
		}
		fail(w, 409, err.Error())
		return
	}
	job, scope := "", manifest.Delivery.Target
	switch manifest.Delivery.Provider {
	case "panel-module":
		bind := a.Store.bindRegistryUpdate(item, scope, key, u.ID)
		bind = a.Store.bindLoadBalanceStreamRegistryRequest(u.ID, key, scope, manifest.Version, bind)
		if securityRegistryTarget(scope) {
			job, err = a.Store.queueSignedSecurityActionIntegrated(item, "update", nil, key, u.Username, registrySecurityRequest(u, in), status.WAFPackageReview, bind)
		} else {
			job, err = a.Store.queueSoftwareActionBound(scope, "update", nil, manifest.Version, key, u.Username, bind)
		}
	case "runtime":
		if status.UpdateKind == "docker-metrics-review" {
			job, err = a.reviewDockerMetricsPackage(ctx, item, key, u)
			break
		}
		if scope == "docker-auto" {
			releases := runtimecatalog.DockerReleaseOn(runtimecatalog.HostPlatform())
			if len(releases) != 1 {
				fail(w, 409, "没有已审核的 Docker 版本")
				return
			}
			scope = releases[0].ID
		}
		job, err = a.Store.queueInstallBound(scope, key, u.Username, a.Store.bindRegistryUpdate(item, scope, key, u.ID))
	default:
		fail(w, 409, "该类型暂不允许自动替换，请核对项目与迁移方案")
		return
	}
	if err != nil {
		if replay() {
			return
		}
		fail(w, 409, err.Error())
		return
	}
	_ = a.Store.Audit(u.Username, "app-registry.update", item.ID+"@"+item.Version, "verified-and-queued")
	send(w, 202, map[string]string{"job_id": job, "provider": item.Provider})
}

func (a *Server) appRegistryRoutes(m *http.ServeMux) {
	a.memcachedRegistryPlanRoutes(m)
	a.memcachedUpdateStatusRoutes(m)
	a.memcachedUpdateProducerRoutes(m)
	a.memcachedUnixWorkspaceRoutes(m)
	a.memcachedUnixControlRoutes(m)
	a.loadBalanceStreamControlRoutes(m)
	m.HandleFunc("GET /api/app-registry", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		catalog, source, err := a.loadAppCatalog(registryCatalogTimeout, r)
		if err != nil {
			fail(w, 503, "加载已签名应用目录失败: "+err.Error())
			return
		}
		ctx, cancel := contextWithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		send(w, 200, AppRegistryPage{Catalog: catalog, Status: a.appRegistryStatusesWithPackages(ctx, catalog), Source: source, Host: AppRegistryHost{Platform: runtimecatalog.HostPlatform(), Architecture: runtime.GOARCH}})
	}))
	m.HandleFunc("POST /api/app-registry/{id}/install", a.authorize(a.installRegistryApp))
	m.HandleFunc("POST /api/app-registry/{id}/update", a.authorize(a.updateRegistryApp))
	m.HandleFunc("GET /api/app-registry/{id}/requests/{key}", a.authorize(a.registryRequestStatus))
	m.HandleFunc("POST /api/app-registry/{id}/requests/{key}/close", a.authorize(a.closeRegistryRequest))
}

func appCompatible(manifest appcatalog.Manifest) error {
	return appCompatibleOn(manifest, runtimecatalog.HostPlatform(), runtime.GOARCH)
}

func appCompatibleOn(manifest appcatalog.Manifest, osID, architecture string) error {
	if manifest.Risk == "eol" {
		if manifest.Delivery.Isolation != "legacy-container" || validateRegistryComposeDelivery(manifest) != nil ||
			!LegacyPHPArchitectureSupported(manifest.Delivery.Target, architecture) {
			return errors.New("旧版 PHP 必须使用本机允许列表中的固定摘要隔离环境")
		}
	}
	foundOS, foundArch := false, false
	for _, item := range manifest.Compatibility.OS {
		foundOS = foundOS || item == osID
	}
	for _, item := range manifest.Compatibility.Architectures {
		foundArch = foundArch || item == architecture
	}
	if !foundOS || !foundArch {
		return errors.New("该应用包不支持当前系统或 CPU 架构")
	}
	return nil
}

func applyWAFRegistryPackageReview(status *AppRegistryStatus, app appcatalog.CatalogItem, live SoftwareAppStatus, receipts map[string]registryReceipt) {
	if app.ID != "nginx-waf" || app.Provider != "panel-module" || !sharedWAFUpdate(app.Target, "update", app.Version) ||
		!status.StateKnown || !status.Installed || status.InstalledVersion != app.Version {
		return
	}
	receipt, exists := receipts[app.ID+":"+app.Target]
	if exists && receipt.Version == app.Version && receipt.SHA256 == app.SHA256 && receipt.Target == app.Target {
		status.InstalledPackageVersion = receipt.Version
		return
	}
	if exists {
		comparison, valid := appcatalog.CompareVersions(receipt.Version, app.Version)
		if !valid || comparison >= 0 || receipt.Target != app.Target || !validLowerSHA256(receipt.SHA256) {
			status.UpdateDetail = "签名包安装记录与仓库清单不一致，请核对原安装记录"
			return
		}
	}
	if !live.Enabled || !status.Healthy || !validLowerSHA256(app.SHA256) || live.Recovery != nil && live.Recovery.Blocked {
		return
	}
	status.UpdateAvailable, status.WAFPackageReview = true, true
}

type registryUpdateRequest struct {
	ExpectedVersion string `json:"expected_version"`
	ExpectedSHA256  string `json:"expected_sha256"`
	ReviewPackage   bool   `json:"review_package,omitempty"`
}
