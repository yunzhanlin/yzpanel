package core

import (
	"context"
	"errors"
	"local/panel/internal/appcatalog"
	"local/panel/internal/runtimecatalog"
	"net/http"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

type AppRegistryStatus struct {
	ID                      string                    `json:"id"`
	StateKnown              bool                      `json:"state_known"`
	Installed               bool                      `json:"installed"`
	Healthy                 bool                      `json:"healthy"`
	Detail                  string                    `json:"detail"`
	Supported               bool                      `json:"supported"`
	CompatibilityDetail     string                    `json:"compatibility_detail,omitempty"`
	PackageVerified         bool                      `json:"package_verified"`
	PackageState            string                    `json:"package_state,omitempty"`
	PackageCompatibility    *appcatalog.Compatibility `json:"package_compatibility,omitempty"`
	InstalledVersion        string                    `json:"installed_version,omitempty"`
	InstalledRuntimeVersion string                    `json:"installed_runtime_version,omitempty"`
	InstalledPackageVersion string                    `json:"installed_package_version,omitempty"`
	TargetRuntimeVersion    string                    `json:"target_runtime_version,omitempty"`
	TargetRuntimeInstalled  bool                      `json:"target_runtime_installed,omitempty"`
	RuntimeUpdateIssue      string                    `json:"runtime_update_issue,omitempty"`
	WAFPackageReview        bool                      `json:"waf_package_review,omitempty"`
	LatestVersion           string                    `json:"latest_version"`
	VersionKnown            bool                      `json:"version_known"`
	UpdateAvailable         bool                      `json:"update_available"`
	UpdateSupported         bool                      `json:"update_supported"`
	UpdateKind              string                    `json:"update_kind,omitempty"`
	UpdateDetail            string                    `json:"update_detail,omitempty"`
	Instances               []AppRegistryInstance     `json:"instances,omitempty"`
}

type AppRegistryInstance struct {
	ID              string `json:"id"`
	Version         string `json:"version,omitempty"`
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
		if arch == "arm64" {
			if _, legacy := LegacyPHPImages[app.Target]; legacy {
				return false, "固定应用镜像仅支持 x86_64；ARM64 不启用模拟运行"
			}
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

func (a *Server) loadAppCatalog(parent context.Context, refresh bool) (appcatalog.Catalog, appcatalog.LoadInfo, error) {
	ctx, cancel := contextWithTimeout(parent, 15*time.Second)
	defer cancel()
	maxAge := 5 * time.Minute
	if refresh {
		maxAge = 0
	}
	cache := filepath.Join(a.appRegistryCacheDir(), "catalog")
	platform := runtimecatalog.HostPlatform()
	if runtime.GOOS == "linux" && platform != "" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64") {
		return a.AppCatalog.LoadCatalogForHost(ctx, cache, maxAge, appcatalog.CatalogScope{
			Platform: platform, Architecture: runtime.GOARCH,
		})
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
	if a.Store != nil {
		receiptErr = a.reconcileRegistryReceipts(ctx)
		var readErr error
		receipts, readErr = a.Store.registryReceipts()
		if readErr != nil {
			receiptErr = readErr
		}
	}
	var runtimes struct {
		Installed []registryInstalledRuntime `json:"installed"`
	}
	software := map[string]SoftwareAppStatus{}
	var softwareRows []SoftwareAppStatus
	compose := map[string]bool{}
	composeHealthy := map[string]bool{}
	var projects struct {
		Projects []struct {
			ID         string   `json:"id"`
			TemplateID string   `json:"template_id"`
			State      string   `json:"state"`
			Services   int      `json:"services"`
			Running    int      `json:"running"`
			Healthy    int      `json:"healthy"`
			Images     []string `json:"images"`
		} `json:"projects"`
	}
	// Independent probes must not inherit time already spent by a slow earlier probe.
	var runtimeErr, softwareErr, composeErr error
	var probes sync.WaitGroup
	probes.Add(3)
	go func() {
		defer probes.Done()
		runtimeErr = a.Executor.Call(ctx, http.MethodGet, "/v1/runtimes", nil, &runtimes)
	}()
	go func() {
		defer probes.Done()
		softwareErr = a.Executor.Call(ctx, http.MethodGet, "/v1/software", nil, &softwareRows)
	}()
	go func() {
		defer probes.Done()
		composeErr = a.Executor.Call(ctx, http.MethodGet, "/v1/docker/projects", nil, &projects)
	}()
	probes.Wait()
	if softwareErr == nil {
		for _, item := range softwareRows {
			software[item.ID] = item
		}
	}
	if composeErr == nil {
		for _, project := range projects.Projects {
			if project.TemplateID != "" {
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
		status := AppRegistryStatus{ID: app.ID, StateKnown: true, Detail: "未安装", Supported: supported, CompatibilityDetail: compatibilityDetail, LatestVersion: app.Version}
		if app.Stage != "ready" {
			status.Detail = map[string]string{"integration": "正在接入安装器", "design": "功能实现中"}[app.Stage]
			out = append(out, status)
			continue
		}
		switch app.Provider {
		case "runtime":
			status.StateKnown = runtimeErr == nil
			applyRegistryRuntimeStatus(&status, app, runtimes.Installed, receipts, runtimecatalog.HostPlatform())
		case "panel-module":
			status.StateKnown = softwareErr == nil
			row := software[app.Target]
			status.StateKnown = status.StateKnown && !row.StateUnknown
			status.Installed, status.Healthy = row.Installed, row.Healthy
			status.InstalledVersion = row.Version
			status.VersionKnown = status.Installed && appcatalog.ValidVersion(row.Version)
			if row.Detail != "" {
				status.Detail = row.Detail
			}
		case "compose":
			status.StateKnown = composeErr == nil
			status.Installed = compose[app.Target]
			status.Healthy = composeHealthy[app.Target]
			for _, project := range projects.Projects {
				if project.TemplateID != app.Target {
					continue
				}
				instance := AppRegistryInstance{ID: project.ID}
				instance.Version = registryImageVersion(app, project.Images)
				if receipt, ok := receipts[app.ID+":"+project.ID]; ok && receipt.Target == app.Target {
					instance.Version = receipt.Version
				}
				cmp, valid := appcatalog.CompareVersions(instance.Version, app.Version)
				instance.UpdateAvailable = valid && cmp < 0
				status.Instances = append(status.Instances, instance)
				status.UpdateAvailable = status.UpdateAvailable || instance.UpdateAvailable
			}
			if len(status.Instances) == 1 {
				status.InstalledVersion = status.Instances[0].Version
				status.VersionKnown = appcatalog.ValidVersion(status.InstalledVersion)
			}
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
				if status.UpdateKind != "runtime-package-review" {
					status.UpdateKind = "runtime"
				}
				status.UpdateSupported = supported
				status.UpdateDetail = "安装或核对已审核的运行时版本；不自动切换网站或迁移数据库"
				if status.UpdateKind == "runtime-package-review" {
					status.UpdateDetail = "目标程序已安装，需核对并登记应用包修订；保留原安装时间及运行入口"
				}
			case "compose":
				status.UpdateKind = "compose-review"
				status.UpdateDetail = "请在 Docker 管理中逐项目核对镜像和数据迁移；不批量替换容器或重建数据卷"
			}
			if !status.UpdateSupported && app.Provider != "compose" {
				status.UpdateKind = "panel-upgrade"
				status.UpdateDetail = "仓库已有新版，但当前面板缺少已审核处理器，请先升级面板"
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
		if !status.StateKnown {
			status.Detail = "状态暂未确认，请刷新；不会据此重复安装"
		}
		if status.Installed && status.Detail == "未安装" {
			if status.Healthy {
				status.Detail = "已安装且健康探针通过"
			} else {
				status.Detail = "已安装，需要核对运行状态"
			}
		}
		out = append(out, status)
	}
	return out
}

// An existing shared WAF may have been installed from the built-in page.
// Register it only through the same version's native verification job.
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

func versionBranch(version string) string {
	parts := strings.Split(strings.SplitN(version, "-", 2)[0], ".")
	if len(parts) >= 2 {
		return strings.Join(parts[:2], ".")
	}
	return version
}

func registryImageVersion(app appcatalog.CatalogItem, images []string) string {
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

func (a *Server) installRegistryApp(w http.ResponseWriter, r *http.Request, u identity) {
	var in struct {
		Settings        map[string]any `json:"settings"`
		Name            string         `json:"name"`
		HostPort        int            `json:"host_port"`
		ExpectedVersion string         `json:"expected_version"`
		ExpectedSHA256  string         `json:"expected_sha256"`
	}
	if !decode(w, r, &in) {
		return
	}
	original := registrySecurityRequest(u, in)
	if a.replaySignedRegistryAction(w, r, "install", in.ExpectedVersion, in.ExpectedSHA256, original) {
		return
	}
	catalog, source, err := a.loadAppCatalog(r.Context(), true)
	if err != nil || source.Stale {
		fail(w, 503, "无法确认当前签名应用目录，未执行安装")
		return
	}
	item, ok := appcatalog.Find(catalog, strings.TrimSpace(r.PathValue("id")))
	if !ok {
		fail(w, 404, "应用不在已签名目录中")
		return
	}
	if (in.ExpectedVersion != "" && in.ExpectedVersion != item.Version) || (in.ExpectedSHA256 != "" && in.ExpectedSHA256 != item.SHA256) {
		fail(w, 409, "应用目录已变化，请刷新后重试")
		return
	}
	ctx, cancel := contextWithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	manifest, err := a.AppCatalog.FetchManifest(ctx, item, filepath.Join(a.appRegistryCacheDir(), "packages"))
	if err != nil {
		fail(w, 409, err.Error())
		return
	}
	if err = appCompatible(manifest); err != nil {
		fail(w, 409, err.Error())
		return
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
		job, err := a.Store.QueueInstall(releaseID, r.Header.Get("Idempotency-Key"), u.Username)
		if err != nil {
			fail(w, 409, err.Error())
			return
		}
		if err = a.Store.trackRegistryJob(item, releaseID, job); err != nil {
			fail(w, 503, "任务已提交，但应用版本记录未保存，请核对任务")
			return
		}
		send(w, 202, map[string]any{"job_id": job, "provider": "runtime", "target": releaseID})
	case "panel-module":
		_, moduleOK := FindAppModule(manifest.Delivery.Target)
		if !moduleOK && manifest.Delivery.Target != "nginx-waf" && manifest.Delivery.Target != "system-hardening" && manifest.Delivery.Target != "intrusion-prevention" {
			fail(w, 409, "当前面板版本尚未提供该功能处理器")
			return
		}
		if err = ValidateSoftwareUpdate(manifest.Delivery.Target, manifest.Version); err != nil {
			fail(w, 409, err.Error())
			return
		}
		var job string
		bound := securityRegistryTarget(manifest.Delivery.Target)
		if bound {
			if in.ExpectedVersion == "" || in.ExpectedSHA256 == "" {
				original = signedSecurityRequest{}
			}
			job, err = a.Store.queueSignedSecurityAction(item, "install", in.Settings, r.Header.Get("Idempotency-Key"), u.Username, original)
		} else {
			job, err = a.Store.QueueSoftwareAction(manifest.Delivery.Target, "install", in.Settings, r.Header.Get("Idempotency-Key"), u.Username)
		}
		if err != nil {
			fail(w, 409, err.Error())
			return
		}
		if !bound {
			if err = a.Store.trackRegistryJob(item, manifest.Delivery.Target, job); err != nil {
				fail(w, 503, "任务已提交，但应用版本记录未保存，请核对任务")
				return
			}
		}
		send(w, 202, map[string]any{"job_id": job, "provider": "panel-module", "target": manifest.Delivery.Target})
	case "compose":
		if !IsDockerTemplate(manifest.Delivery.Target) {
			fail(w, 409, "当前面板版本尚未提供该 Compose 处理器")
			return
		}
		if in.HostPort == 0 {
			in.HostPort = map[string]int{"memcached-cache": 21211, "phpmyadmin": 18080, "mongodb": 27017, "elasticsearch": 19200, "rabbitmq": 15672, "openlitespeed": 18888}[manifest.Delivery.Target]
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
		op := DockerProjectRequest{JobID: ID(), ProjectID: ID(), Action: "create", Name: strings.TrimSpace(in.Name), Compose: compose, TemplateID: manifest.Delivery.Target}
		if err = ValidateDockerProject(op); err != nil {
			fail(w, 409, err.Error())
			return
		}
		var result DockerJobResult
		if err = a.Executor.Call(r.Context(), http.MethodPost, "/v1/docker/projects/jobs", op, &result); err != nil {
			fail(w, 409, err.Error())
			return
		}
		_ = a.Store.Audit(u.Username, "app-registry.install", manifest.ID, "queued")
		if err = a.Store.trackRegistryJob(item, op.ProjectID, result.JobID); err != nil {
			fail(w, 503, "任务已提交，但应用版本记录未保存，请核对 Docker 任务")
			return
		}
		send(w, 202, result)
	default:
		fail(w, 409, "应用包处理器不受支持")
	}
}

type registryUpdateRequest struct {
	ExpectedVersion string `json:"expected_version"`
	ExpectedSHA256  string `json:"expected_sha256"`
	ReviewPackage   bool   `json:"review_package,omitempty"`
}

func (a *Server) updateRegistryApp(w http.ResponseWriter, r *http.Request, u identity) {
	var in registryUpdateRequest
	if !decode(w, r, &in) {
		return
	}
	original := registrySecurityRequest(u, in)
	if a.replaySignedRegistryAction(w, r, "update", in.ExpectedVersion, in.ExpectedSHA256, original) {
		return
	}
	catalog, source, err := a.loadAppCatalog(r.Context(), true)
	if err != nil || source.Stale {
		fail(w, 503, "无法确认仓库最新版本，未执行更新")
		return
	}
	item, ok := appcatalog.Find(catalog, r.PathValue("id"))
	if !ok {
		fail(w, 404, "应用不在签名目录中")
		return
	}
	if in.ExpectedVersion != item.Version || in.ExpectedSHA256 != item.SHA256 {
		fail(w, 409, "应用目录已变化，请刷新后重试")
		return
	}
	ctx, cancel := contextWithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	var status AppRegistryStatus
	for _, row := range a.appRegistryStatuses(ctx, catalog) {
		if row.ID == item.ID {
			status = row
		}
	}
	if !status.StateKnown || !status.Installed || !status.UpdateAvailable || !status.UpdateSupported || in.ReviewPackage != status.WAFPackageReview {
		if a.replaySignedRegistryAction(w, r, "update", in.ExpectedVersion, in.ExpectedSHA256, original) {
			return
		}
		if in.ReviewPackage != status.WAFPackageReview {
			fail(w, 409, "应用核对方式已变化，请刷新后再操作")
			return
		}
		fail(w, 409, "当前应用不能自动更新: "+status.UpdateDetail)
		return
	}
	manifest, err := a.AppCatalog.FetchManifest(ctx, item, filepath.Join(a.appRegistryCacheDir(), "packages"))
	if err != nil {
		fail(w, 409, err.Error())
		return
	}
	if err = appCompatible(manifest); err != nil {
		fail(w, 409, err.Error())
		return
	}
	job, scope := "", manifest.Delivery.Target
	bound := manifest.Delivery.Provider == "panel-module" && securityRegistryTarget(scope)
	switch manifest.Delivery.Provider {
	case "panel-module":
		if bound {
			job, err = a.Store.queueSignedSecurityActionWithReview(item, "update", nil, r.Header.Get("Idempotency-Key"), u.Username, original, status.WAFPackageReview)
		} else {
			job, err = a.Store.queueSoftwareAction(scope, "update", nil, manifest.Version, r.Header.Get("Idempotency-Key"), u.Username)
		}
	case "runtime":
		if scope == "docker-auto" {
			releases := runtimecatalog.DockerReleaseOn(runtimecatalog.HostPlatform())
			if len(releases) != 1 {
				fail(w, 409, "没有已审核的 Docker 版本")
				return
			}
			scope = releases[0].ID
		}
		job, err = a.Store.QueueInstall(scope, r.Header.Get("Idempotency-Key"), u.Username)
	default:
		fail(w, 409, "该类型暂不允许自动替换，请核对项目与迁移方案")
		return
	}
	if err != nil {
		fail(w, 409, err.Error())
		return
	}
	if !bound {
		if err = a.Store.trackRegistryJob(item, scope, job); err != nil {
			fail(w, 503, "更新任务已提交，但版本记录未保存，请核对任务")
			return
		}
	}
	_ = a.Store.Audit(u.Username, "app-registry.update", item.ID+"@"+item.Version, "verified-and-queued")
	send(w, 202, map[string]string{"job_id": job, "provider": item.Provider})
}

func (a *Server) appRegistryRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /api/app-registry", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		catalog, source, err := a.loadAppCatalog(r.Context(), r.URL.Query().Get("refresh") == "1")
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
}

func appCompatible(manifest appcatalog.Manifest) error {
	return appCompatibleOn(manifest, runtimecatalog.HostPlatform(), runtime.GOARCH)
}

func appCompatibleOn(manifest appcatalog.Manifest, osID, architecture string) error {
	if manifest.Risk == "eol" {
		image, ok := LegacyPHPImages[manifest.Delivery.Target]
		if !ok || manifest.ID != strings.Replace(manifest.Delivery.Target, "php-legacy-", "php-", 1) || manifest.Delivery.Provider != "compose" || manifest.Delivery.Isolation != "legacy-container" || manifest.Delivery.Image != image {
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
