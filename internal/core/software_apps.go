package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"local/panel/internal/appcatalog"
	"net/http"
	"strings"
)

type SoftwareAppCatalogItem struct {
	ID           string         `json:"id"`
	Family       string         `json:"family"`
	Name         string         `json:"name"`
	Category     string         `json:"category"`
	Version      string         `json:"version"`
	Description  string         `json:"description"`
	Source       string         `json:"source"`
	Capabilities []string       `json:"capabilities"`
	Defaults     map[string]any `json:"defaults"`
}

const LoadBalanceInventoryPath = "/v1/software/load-balance/install-receipt"

type SoftwareAppStatus struct {
	ID              string                  `json:"id"`
	StateUnknown    bool                    `json:"state_unknown,omitempty"`
	Installed       bool                    `json:"installed"`
	Enabled         bool                    `json:"enabled"`
	Healthy         bool                    `json:"healthy"`
	HealthPending   bool                    `json:"health_pending,omitempty"`
	Version         string                  `json:"version,omitempty"`
	Detail          string                  `json:"detail"`
	Settings        map[string]any          `json:"settings,omitempty"`
	Recovery        *SecurityRecoveryStatus `json:"recovery,omitempty"`
	HardeningChecks *HardeningChecks        `json:"hardening_checks,omitempty"`

	InstallationID string `json:"installation_id,omitempty"`
}

// HardeningChecks contains current, read-only observations of the managed
// allowlist. Installation originals and the private recovery journal stay private.
type HardeningChecks struct {
	Profile   string           `json:"profile"`
	CheckedAt string           `json:"checked_at"`
	Items     []HardeningCheck `json:"items"`
	Detail    string           `json:"detail,omitempty"`
}

type HardeningCheck struct {
	Key      string  `json:"key"`
	Expected string  `json:"expected"`
	Actual   *string `json:"actual"`
	State    string  `json:"state"`
	Detail   string  `json:"detail,omitempty"`
}

// Only public metadata leaves the private root journal, never saved images or
// kernel values, credentials, command output or filesystem paths.
type SecurityRecoveryRecord struct {
	ID        string `json:"id"`
	App       string `json:"app"`
	Action    string `json:"action"`
	Phase     string `json:"phase"`
	UpdatedAt string `json:"updated_at"`
}
type SecurityRecoveryStatus struct {
	State   string                  `json:"state"`
	Blocked bool                    `json:"blocked"`
	Detail  string                  `json:"detail"`
	Record  *SecurityRecoveryRecord `json:"record,omitempty"`
}
type SecurityRecoveryPage struct {
	State         string                   `json:"state"`
	Blocked       bool                     `json:"blocked"`
	Detail        string                   `json:"detail"`
	Current       *SecurityRecoveryRecord  `json:"current,omitempty"`
	Records       []SecurityRecoveryRecord `json:"records"`
	HasMore       bool                     `json:"has_more"`
	HistoryDetail string                   `json:"history_detail,omitempty"`
}

type SoftwareAppsPage struct {
	Catalog []SoftwareAppCatalogItem `json:"catalog"`
	Status  []SoftwareAppStatus      `json:"status"`
}

type WAFEvent struct {
	Country       string `json:"country,omitempty"`
	CountryData   string `json:"country_data,omitempty"`
	SiteID        string `json:"site_id,omitempty"`
	Path          string `json:"path,omitempty"`
	PathTruncated bool   `json:"path_truncated,omitempty"`
	Reason        string `json:"reason,omitempty"`
	Action        string `json:"action,omitempty"`
	Time          string `json:"time"`
	Site          string `json:"site"`
	IP            string `json:"ip"`
	Peer          string `json:"peer,omitempty"`
	Status        int    `json:"status"`
	Method        string `json:"method"`
	BadMethod     string `json:"bad_method"`
	BadArgs       string `json:"bad_args"`
	BadURI        string `json:"bad_uri"`
	BadAgent      string `json:"bad_agent"`
	Rate          string `json:"rate"`
}

type WAFEventsPage struct {
	Events                 []WAFEvent `json:"events"`
	HasMore                bool       `json:"has_more"`
	MetadataBestEffort     bool       `json:"metadata_best_effort,omitempty"`
	CCLogCapacityNearLimit bool       `json:"cc_log_capacity_near_limit,omitempty"`
	CCLogTailIncomplete    bool       `json:"cc_log_tail_incomplete,omitempty"`
}

var softwareAppCatalog = []SoftwareAppCatalogItem{
	{ID: "nginx-waf", Family: "waf", Name: "Nginx 请求防火墙", Category: "security", Version: WAFVersion, Description: "站点策略、IP/URL/UA 名单、CC 和攻击日志；原生请求体防护按站点启用", Source: "云栈独立开源规则", Capabilities: []string{"分类防护规则", "IPv4/IPv6 名单", "站点独立策略", "单 URL CC", "攻击报表", "原生请求体防护", "日志轮转与保留", "Nginx 校验与回滚"}, Defaults: map[string]any{"profile": "balanced", "rate_per_second": 20}},
	{ID: "system-hardening", Family: "hardening", Name: "系统基线加固", Category: "security", Version: HardeningAppVersion, Description: "实际内核、配置与原值逐项核对；可逆基线切换、持久事务及显式恢复", Source: "面板内置固定 Linux sysctl 基线", Capabilities: []string{"15项参数核对", "真实原值与偏差", "可逆BPF禁用", "持久事务回执", "中断显式恢复", "卸载恢复原值"}, Defaults: map[string]any{"profile": "baseline"}},
	{ID: "intrusion-prevention", Family: "intrusion", Name: "SSH 防入侵", Category: "security", Version: appcatalog.IntrusionUbuntu26Version, Description: "自动绑定实际 SSH 端口，核对 Debian Fail2ban 的封禁动作，支持端口偏差检测与旧配置迁移", Source: "Debian 签名仓库 Fail2ban", Capabilities: []string{"实际 SSH 端口核对", "尝试窗口与封禁时长", "配置偏差检测", "封禁 IP 查询与解封"}, Defaults: map[string]any{"max_retry": 5, "find_time_minutes": 10, "ban_time_minutes": 60}},
}

func SoftwareAppCatalog() []SoftwareAppCatalogItem {
	out := make([]SoftwareAppCatalogItem, len(softwareAppCatalog))
	copy(out, softwareAppCatalog)
	return append(out, moduleSoftwareCatalog()...)
}

func findSoftwareApp(id string) (SoftwareAppCatalogItem, bool) {
	for _, app := range SoftwareAppCatalog() {
		if app.ID == id {
			return app, true
		}
	}
	return SoftwareAppCatalogItem{}, false
}

// Candidate capability implemented by this program. An installed app must still
// pass its independent signed registry receipt and installation-instance checks.
const DiskAnalysisAppVersion = "1.4.2"
const HardeningAppVersion = "1.1.0"
const IntrusionAppVersion = appcatalog.IntrusionDebian12Version
const NFSPrivateClientAppVersion = appcatalog.NFSSiteArchivePreflightVersion
const NFSFixedServiceAppVersion = appcatalog.NFSFixedServiceVersion
const NFSNativeStoreUpdateAppVersion = appcatalog.NFSNativeStoreUpdateVersion
const NFSKernelMountModeAppVersion = appcatalog.NFSKernelMountModeVersion

func NFSPrivateClientVersionSupported(version string) bool {
	return version == "1.3.1" || version == NFSPrivateClientAppVersion || version == NFSFixedServiceAppVersion || version == NFSNativeStoreUpdateAppVersion || version == NFSKernelMountModeAppVersion
}

const NetworkIDSMaintainedEngineAppVersion = "1.3.2"

// Module implementations ship in the signed panel executor, not arbitrary
// GitHub scripts. A newer catalog cannot claim code this executor lacks.
func IntrusionSignedVersion(version string) bool {
	return version == "1.1.1" || IntrusionTransactionalVersion(version)
}

// Both signed releases use the same fixed jail transaction protocol. Keeping
// the original package version lets a later release observe the same job.
func IntrusionTransactionalVersion(version string) bool {
	return version == IntrusionAppVersion || version == appcatalog.IntrusionUbuntu26Version
}

func SoftwareImplementationVersion(id string) string {
	app, _ := findSoftwareApp(id)
	return app.Version
}

func NginxWAFReleaseSupported(version string) bool {
	return version == WAFVersion ||
		WAFCountryVersion(version) && appcatalog.CountryDataSupportedForVersion(version)
}

func ValidateSoftwareUpdate(id, version string) error {
	if id == "file-monitor" {
		base, _, _ := strings.Cut(version, "-")
		if cmp, valid := appcatalog.CompareVersions(base, appcatalog.FileMonitorPolicyWorkspaceVersion); valid && cmp >= 0 &&
			version != appcatalog.FileMonitorPolicyWorkspaceVersion && version != appcatalog.FileMonitorSnapshotVersion && version != appcatalog.FileMonitorPolicyPageVersion && !appcatalog.FileMonitorRestoreSupported(version) {
			return errors.New("文件监控仅支持已核对的完整版本")
		}
	}

	if id == "nginx-waf" {
		if !NginxWAFReleaseSupported(version) {
			return errors.New("Nginx WAF 更新仅允许当前固定完整版本，拒绝未审核别名或历史版本")
		}
		return nil
	}
	if id == "network-threat-detection" {
		base, _, _ := strings.Cut(version, "-")
		if comparison, valid := appcatalog.CompareVersions(base, NetworkIDSMaintainedEngineAppVersion); valid && comparison >= 0 && version != NetworkIDSMaintainedEngineAppVersion && version != appcatalog.NetworkIDSDurableStopVersion && version != appcatalog.NetworkIDSIndependentArchiveVersion {
			return errors.New("网络威胁检测仅支持已实现的完整版本")
		}
	}
	if id == "daily-report" {
		if comparison, valid := appcatalog.CompareVersions(version, appcatalog.DailyReportScheduleVersion); !valid || comparison >= 0 && !appcatalog.DailyReportScheduleSupported(version) {
			return errors.New("日报生成时间仅支持已实现的完整版本")
		}
	}
	if id == "pure-ftpd" {
		if comparison, valid := appcatalog.CompareVersions(version, appcatalog.FTPTransferHistoryVersion); !valid || comparison >= 0 && !appcatalog.FTPTransferHistorySupported(version) {
			return errors.New("Pure-FTPd 传输日志仅支持已实现的完整版本")
		}
	}
	if id == "files-sync" {
		base, _, _ := strings.Cut(version, "-")
		if cmp, valid := appcatalog.CompareVersions(base, appcatalog.FilesSyncIndependentBackupVersion); valid && cmp >= 0 && !appcatalog.FilesSyncIndependentBackupSupported(version) {
			return errors.New("文件同步独立备份仅允许已审核的完整签名版本")
		}
	}
	if id == "pm2-manager" {
		base, _, _ := strings.Cut(version, "-")
		if comparison, valid := appcatalog.CompareVersions(base, "7.0.4"); valid && comparison >= 0 {
			known := false
			for _, v := range []string{"7.0.4-compat1", "7.0.4-compat2", "7.0.4-compat3", "7.0.4-compat4", "7.0.4-compat5", "7.0.4-compat6", "7.0.4-compat7", PM2OwnedListenerAppVersion, PM2ConfigurationAppVersion, PM2EvidencePreservingStopAppVersion, PM2RootVendorAppVersion, PM2ConfigurationArchiveAppVersion} {
				if version == v {
					known = true
					break
				}
			}
			if !known {
				return errors.New("PM2 更新仅允许固定完整的已实现修订；未接受别名或未来版本")
			}
		}
	}
	if id == "load-balance" {
		base, _, _ := strings.Cut(version, "-")
		comparison, valid := appcatalog.CompareVersions(base, "1.9.0")
		if !valid {
			return errors.New("负载均衡版本无法核对")
		}
		if comparison >= 0 {
			if version == "1.9.0" && appcatalog.LoadBalanceStreamAvailable() {
				return nil
			}
			return errors.New("TCP/UDP 交付需要对应的完整候选面板处理器；拒绝别名、未来版本或旧面板安装")
		}
	}
	if id == "apache-waf" {
		if ApacheWAFNativeVersion(version) {
			return nil
		}
		if base, _, _ := strings.Cut(version, "-"); ApacheWAFNativeVersion(base) {
			return errors.New("Apache 原生防护应用仅允许固定完整2.4.0或2.5.0，拒绝别名")
		}
	}
	if id == "mobile-pwa" {
		if !appcatalog.NativeMobileUpdateVersionAllowed(version) {
			return errors.New("原生移动端新交付仅允许固定完整1.3.2或1.3.3，拒绝别名及未审核版本")
		}
	}
	if id == "php-code-security" {
		base, _, _ := strings.Cut(version, "-")
		if comparison, valid := appcatalog.CompareVersions(base, appcatalog.PHPProcessPolicyVersion); valid && comparison >= 0 && version != appcatalog.PHPProcessPolicyVersion {
			return errors.New("PHP 代码安全进程限制仅允许固定完整 1.3.1 版本")
		}
	}
	if id == "site-diagnosis" {
		base, _, _ := strings.Cut(version, "-")
		if comparison, valid := appcatalog.CompareVersions(base, appcatalog.SiteDiagnosisVersion); valid && comparison >= 0 && !appcatalog.SiteDiagnosisSignedVersion(version) {
			return errors.New("网站诊断仅支持已实现的完整版本")
		}
	}
	if id == "user-manager" {
		base, _, _ := strings.Cut(version, "-")
		if comparison, valid := appcatalog.CompareVersions(base, appcatalog.UserAccessOverviewVersion); valid && comparison >= 0 && version != appcatalog.UserAccessOverviewVersion {
			return errors.New("账户权限总览仅允许固定完整 1.3.2 版本")
		}
	}
	if id == "task-manager" && !TaskInventoryVersionSupported(version) {
		if comparison, valid := appcatalog.CompareVersions(version, "1.2.1"); !valid || comparison > 0 {
			return errors.New("任务管理器系统清单仅支持已实现的完整版本")
		}
	}
	if id == "intrusion-prevention" && !IntrusionSignedVersion(version) {
		return errors.New("防入侵事务更新仅允许受支持的完整签名版本")
	}
	if id == "system-hardening" {
		base, _, _ := strings.Cut(version, "-")
		if comparison, valid := appcatalog.CompareVersions(base, HardeningAppVersion); valid && comparison >= 0 && version != HardeningAppVersion {
			return errors.New("持久加固版本仅允许固定完整1.1.0，拒绝未审核别名")
		}
	}
	if id == "nfs-manager" {
		base, _, _ := strings.Cut(version, "-")
		if cmp, valid := appcatalog.CompareVersions(base, "1.3.0"); valid && cmp >= 0 && version != "1.3.0" && !NFSPrivateClientVersionSupported(version) {
			return errors.New("NFS 仅支持已实现的完整版本 1.3.0–1.3.5，拒绝别名及未审核版本")
		}
	}
	if id == "website-analytics" {
		base, _, _ := strings.Cut(version, "-")
		if comparison, valid := appcatalog.CompareVersions(base, AnalyticsSessionAppVersion); valid && comparison >= 0 && version != AnalyticsSessionAppVersion && version != AnalyticsClientAddressAppVersion && version != AnalyticsRouteAppVersion && version != AnalyticsNavigationOrderAppVersion && version != AnalyticsQueryContextAppVersion && !analyticsPeriodComparisonSupported(version) {
			return errors.New("浏览器分析仅支持已实现的完整版本")
		}
	}
	if ValidIntegrityKernelApplication(id) {
		base, _, _ := strings.Cut(version, "-")
		if comparison, valid := appcatalog.CompareVersions(base, IntegrityKernelAppVersion); valid && comparison >= 0 && version != IntegrityKernelAppVersion {
			return errors.New("内核写保护仅允许固定完整版本 1.5.0，拒绝别名或未知未来版本")
		}
	}
	if id == "disk-analysis" {
		base, _, _ := strings.Cut(version, "-")
		if comparison, valid := appcatalog.CompareVersions(base, "1.3.0"); valid && comparison >= 0 && version != "1.3.0" && version != "1.4.0" && version != "1.4.1" && version != DiskAnalysisAppVersion {
			return errors.New("磁盘分析新版本仅允许固定完整版本1.3.0、1.4.0或1.4.1，拒绝别名或未审核修订")
		}
	}
	if id == "platform-ops" {
		base, _, _ := strings.Cut(version, "-")
		if comparison, valid := appcatalog.CompareVersions(base, PlatformMaintenanceAppVersion); valid && comparison >= 0 && !PlatformMaintenanceVersionSupported(version) {
			return errors.New("维护新版本须使用已支持的完整签名版本")
		}
	}
	if id == "website-statistics-v2" {
		base, _, _ := strings.Cut(version, "-")
		if comparison, valid := appcatalog.CompareVersions(base, "2.5.0"); valid && comparison >= 0 && version != "2.5.0" && version != "2.6.0" {
			return errors.New("统计新格式仅允许完整固定版本2.5.0或2.6.0，拒绝别名或未审核修订")
		}
	}
	cmp, valid := appcatalog.CompareVersions(version, SoftwareImplementationVersion(id))
	if !valid || cmp > 0 {
		return errors.New("新版应用需要先升级面板，当前受限处理器尚未提供该版本")
	}
	return nil
}

// An update may migrate a verified old Apache installation; a fresh install
// cannot run today's fixed renderer and label its output as an older schema.
// Generic modules, in contrast, retain their explicitly supported old package
// revisions instead of substituting the current implementation version.
func ValidateSoftwareInstallVersion(id, version string) error {
	if err := ValidateSoftwareUpdate(id, version); err != nil {
		return err
	}
	if id == "apache-waf" && version != ApacheWAFVersion && !ApacheWAFNativeVersion(version) {
		return errors.New("Apache 新安装须选择完整受支持的签名版本；旧包不能隐式安装为新版，请刷新应用商店")
	}
	return nil
}

func normalizeSoftwareSettings(id string, raw map[string]any) (map[string]any, error) {
	if id == "apache-waf" {
		cfg, err := DecodeApacheWAFConfig(raw)
		return WAFSettings(cfg), err
	}
	if _, ok := FindAppModule(id); ok {
		return validateModuleSettings(raw)
	}
	app, ok := findSoftwareApp(id)
	if !ok {
		return nil, errors.New("软件不在受管目录中")
	}
	if raw == nil {
		raw = app.Defaults
	}
	copyJSON, _ := json.Marshal(raw)
	var v map[string]any
	if json.Unmarshal(copyJSON, &v) != nil {
		return nil, errors.New("软件配置无效")
	}
	number := func(key string, min, max int) (int, error) {
		n, ok := v[key].(float64)
		if !ok || n != float64(int(n)) || int(n) < min || int(n) > max {
			return 0, errors.New("软件配置参数超出允许范围")
		}
		return int(n), nil
	}
	only := func(keys ...string) error {
		allowed := map[string]bool{}
		for _, key := range keys {
			allowed[key] = true
		}
		for key := range v {
			if !allowed[key] {
				return errors.New("软件配置包含未允许的字段")
			}
		}
		return nil
	}
	switch id {
	case "nginx-waf":
		cfg, e := DecodeWAFConfig(v)
		if e != nil {
			return nil, e
		}
		if _, advanced := v["policy"]; !advanced {
			if _, body := v["body"]; body {
				return nil, errors.New("请求体策略必须同时提交完整 policy 配置和当前修订号")
			}
			return map[string]any{"profile": cfg.Profile, "rate_per_second": cfg.Rate}, nil
		}
		return WAFSettings(cfg), nil
	case "system-hardening":
		if e := only("profile"); e != nil {
			return nil, e
		}
		profile, _ := v["profile"].(string)
		if profile != "baseline" && profile != "strict" {
			return nil, errors.New("系统加固等级只能是 baseline 或 strict")
		}
		return map[string]any{"profile": profile}, nil
	case "intrusion-prevention":
		if e := only("max_retry", "find_time_minutes", "ban_time_minutes"); e != nil {
			return nil, e
		}
		retry, e := number("max_retry", 2, 20)
		if e != nil {
			return nil, e
		}
		find, e := number("find_time_minutes", 1, 1440)
		if e != nil {
			return nil, e
		}
		ban, e := number("ban_time_minutes", 10, 10080)
		if e != nil {
			return nil, e
		}
		return map[string]any{"max_retry": retry, "find_time_minutes": find, "ban_time_minutes": ban}, nil
	}
	return nil, errors.New("软件配置无效")
}

func (s *Store) QueueSoftwareAction(id, action string, settings map[string]any, key, actor string) (string, error) {
	// Builtin applications ship inside the verified panel release. Their
	// closed API has no client-selected version: select only the compiled
	// implementation. Registry updates use queueSoftwareAction separately
	// after their signed package, digest and platform checks have passed.
	version := ""
	if action == "update" {
		version = SoftwareImplementationVersion(id)
	}
	return s.queueSoftwareAction(id, action, settings, version, key, actor)
}

func (s *Store) queueSoftwareAction(id, action string, settings map[string]any, version, key, actor string) (string, error) {
	return s.queueSoftwareActionWithPackage(id, action, settings, version, key, actor, nil, false)
}

func (s *Store) queueSoftwareActionWithPackage(id, action string, settings map[string]any, version, key, actor string, signed *signedSecurityPackage, verifyWAFOnly bool) (string, error) {
	return s.queueSoftwareActionIntegrated(id, action, settings, version, key, actor, signed, verifyWAFOnly, nil)
}

func (s *Store) queueSoftwareActionBound(id, action string, settings map[string]any, version, key, actor string, bind func(*sql.Tx, string, bool) error) (string, error) {
	return s.queueSoftwareActionIntegrated(id, action, settings, version, key, actor, nil, false, bind)
}

func (s *Store) queueSoftwareActionIntegrated(id, action string, settings map[string]any, version, key, actor string, signed *signedSecurityPackage, verifyWAFOnly bool, bind func(*sql.Tx, string, bool) error) (string, error) {
	if _, ok := findSoftwareApp(id); !ok {
		return "", errors.New("软件不在受管目录中")
	}
	if action != "install" && action != "configure" && action != "uninstall" && action != "update" && !(id == "intrusion-prevention" && action == "migrate") && !((id == "system-hardening" || id == "intrusion-prevention") && action == "recover") {
		return "", errors.New("软件生命周期操作无效")
	}
	if id == "system-hardening" && action == "install" {
		if version == "" {
			version = HardeningAppVersion
		}
		if version != HardeningAppVersion {
			return "", errors.New("安全软件安装版本与当前固定处理器不一致")
		}
	}
	nativeApache := id == "apache-waf" && ApacheWAFNativeVersion(version) && (action == "install" || action == "update")
	nativeMobile := id == "mobile-pwa" && MobileSignedApplicationVersion(version) && (action == "install" || action == "update")
	if nativeApache && bind == nil && signed == nil {
		return "", errors.New("Apache2.4原生安装或更新须使用匹配的签名仓库请求，旧直接接口不能提升能力")
	}
	if nativeMobile && bind == nil && signed == nil {
		return "", errors.New("移动端1.3.2安装或更新须使用原签名仓库请求；旧直接接口不能提升交付版本")
	}
	if id == "php-code-security" && version == appcatalog.PHPProcessPolicyVersion && (action == "install" || action == "update") && bind == nil && signed == nil {
		return "", errors.New("PHP 代码安全 1.3.1 须通过签名应用商店安装或更新")
	}
	if id == "website-analytics" && analyticsPeriodComparisonSupported(version) && (action == "install" || action == "update") && bind == nil && signed == nil {
		return "", errors.New("网站分析须通过签名应用商店安装或更新")
	}
	if id == "daily-report" && appcatalog.DailyReportScheduleSupported(version) && (action == "install" || action == "update") && bind == nil && signed == nil {
		return "", errors.New("日报生成时间版须通过签名应用商店安装或更新")
	}
	if id == "pure-ftpd" && appcatalog.FTPTransferHistorySupported(version) && (action == "install" || action == "update") && bind == nil && signed == nil {
		return "", errors.New("Pure-FTPd 传输日志版须通过签名应用商店安装或更新")
	}
	if id == "site-diagnosis" && appcatalog.SiteDiagnosisSignedVersion(version) && (action == "install" || action == "update") && bind == nil && signed == nil {
		return "", errors.New("网站诊断新版须通过签名应用商店安装或更新")
	}
	if id == "user-manager" && version == appcatalog.UserAccessOverviewVersion && (action == "install" || action == "update") && bind == nil && signed == nil {
		return "", errors.New("用户管理 1.3.2 须通过签名应用商店安装或更新")
	}
	if id == "task-manager" && TaskInventoryVersionSupported(version) && (action == "install" || action == "update") && bind == nil && signed == nil {
		return "", errors.New("任务管理器新版须通过签名应用商店安装或更新")
	}
	if id == "platform-ops" && PlatformMaintenanceFleetVersionSupported(version) && (action == "install" || action == "update") && bind == nil && signed == nil {
		return "", errors.New("平台运维新版须通过签名应用商店安装或更新")
	}
	if action == "install" && id == "platform-ops" && version == "" {
		return "", errors.New("维护应用安装需签名应用的明确版本，不能由旧直接安装接口启用新授权")
	}
	if id == "intrusion-prevention" && (action == "install" || action == "update") &&
		(!IntrusionSignedVersion(version) || IntrusionTransactionalVersion(version) && bind == nil && signed == nil) {
		return "", errors.New("防入侵安装或更新需要匹配的签名应用版本")
	}
	if action == "migrate" {
		if len(settings) != 0 || signed != nil || verifyWAFOnly || version != "" && version != IntrusionAppVersion {
			return "", errors.New("后端迁移只保留当前防护配置，不能附带软件包、版本别名或限额变更")
		}
		if err := CheckIntrusionMigrationRelease(); err != nil {
			return "", err
		}
		version, settings = IntrusionAppVersion, nil
	} else if action == "recover" {
		var err error
		if id == "intrusion-prevention" {
			settings, err = NormalizeIntrusionRecovery(settings)
		} else {
			settings, err = NormalizeHardeningRecovery(settings)
		}
		if err != nil {
			return "", err
		}
	} else if action == "update" {
		if err := ValidateSoftwareUpdate(id, version); err != nil {
			return "", err
		}
		settings = nil // never replace live configuration during an update
	} else if action != "uninstall" {
		var e error
		if id == "apache-waf" {
			var cfg WAFConfig
			cfg, e = apacheWAFRequestedSettings(settings, action, version)
			if e == nil {
				settings = WAFSettings(cfg)
			}
		} else {
			settings, e = normalizeSoftwareSettings(id, settings)
		}
		if e != nil {
			return "", e
		}
	} else {
		settings = map[string]any{}
	}
	if id == "nginx-waf" && action != "uninstall" && action != "update" {
		cfg, e := DecodeWAFConfig(settings)
		if e != nil {
			return "", e
		}
		if e = s.validateWAFSites(cfg); e != nil {
			return "", e
		}
	}
	if id == "apache-waf" && action != "uninstall" && action != "update" {
		cfg, err := apacheWAFRequestedSettings(settings, action, version)
		if err != nil {
			return "", err
		}
		if err = s.validateApacheWAFSites(cfg); err != nil {
			return "", err
		}
	}
	if key == "" || len(key) > 128 {
		return "", errors.New("请提供有效的幂等键")
	}
	kind := "software_" + action
	intent := map[string]any{"settings": settings, "version": version}
	if signed != nil {
		intent["signed_security"] = signed
	}
	if verifyWAFOnly {
		intent["verify_waf_only"] = true
	}
	payload, _ := json.Marshal(intent)
	tx, e := s.DB.Begin()
	if e != nil {
		return "", e
	}
	defer tx.Rollback()
	var oldID, oldTarget, oldKind, oldPayload string
	e = tx.QueryRow(`SELECT id,target_id,kind,payload FROM runtime_jobs WHERE idempotency_key=?`, key).Scan(&oldID, &oldTarget, &oldKind, &oldPayload)
	if e == nil {
		same := oldPayload == string(payload)
		if signed == nil && intrusionJournalJob(id, kind) {
			var fields map[string]json.RawMessage
			if json.Unmarshal([]byte(oldPayload), &fields) == nil &&
				(string(fields["intrusion_dispatch"]) == `"prepared"` || string(fields["intrusion_dispatch"]) == `"sent"`) {
				delete(fields, "intrusion_dispatch")
				oldIntent, _ := json.Marshal(fields)
				same = string(oldIntent) == string(payload)
			}
		}
		shared := sharedWAFUpdate(id, action, version)
		if signed != nil || shared {
			same = sameSignedSecurityIntent(oldPayload, softwareActionPayload{
				Settings: settings, Version: version, Package: signed, VerifyWAFOnly: verifyWAFOnly,
			}, shared)
		}
		if oldTarget != id || oldKind != kind || !same {
			return "", errors.New("幂等键已被不同请求使用")
		}
		if bind != nil {
			if e = bind(tx, oldID, true); e != nil {
				return "", e
			}
		}
		if nativeApache {
			if e = apacheNativeQueueBinding(tx, action, key, oldID, actor, oldPayload); e != nil {
				return "", e
			}
		}
		if nativeMobile {
			if e = mobileNativeQueueBinding(tx, action, key, oldID, actor, oldPayload); e != nil {
				return "", e
			}
		}
		return oldID, tx.Commit()
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return "", e
	}
	if id == "disk-analysis" {
		if e = checkHostDiskUpgrade(context.Background(), tx); e != nil {
			return "", e
		}
	}
	job := ID()
	if intrusionJournalJob(id, kind) && bind == nil {
		intent["intrusion_dispatch"] = "prepared"
		payload, _ = json.Marshal(intent)
	}
	if sharedWAFUpdate(id, action, version) {
		bound, err := newNativeInstallAttempt(string(payload), false)
		if err != nil {
			return "", err
		}
		payload = []byte(bound)
	}
	if _, e = tx.Exec(`INSERT INTO runtime_jobs(id,target_id,kind,state,payload,idempotency_key,created_at,updated_at) VALUES(?,?,?,'queued',?,?,?,?)`, job, id, kind, string(payload), key, Now(), Now()); e != nil {
		return "", errors.New("该软件已有正在执行的操作")
	}
	if intrusionJournalJob(id, kind) && bind != nil {
		if _, e = tx.Exec(`INSERT INTO intrusion_dispatch_states(job_id,state,payload_sha256) VALUES(?,'prepared',?)`, job, Hash(string(payload))); e != nil {
			return "", e
		}
	}
	if signed != nil {
		if e = trackRegistryJobAt(tx, signed.item(id, version), id, job); e != nil {
			return "", e
		}
	}
	if _, e = tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,?,?,'queued',?)`, actor, "software."+action, id, Now()); e != nil {
		return "", e
	}
	if bind != nil {
		if e = bind(tx, job, false); e != nil {
			return "", e
		}
	}
	if nativeApache {
		if e = apacheNativeQueueBinding(tx, action, key, job, actor, string(payload)); e != nil {
			return "", e
		}
	}
	if nativeMobile {
		if e = mobileNativeQueueBinding(tx, action, key, job, actor, string(payload)); e != nil {
			return "", e
		}
	}
	return job, tx.Commit()
}

func (a *Server) softwareAppRoutes(m *http.ServeMux) {
	a.intrusionRequirementsRoutes(m)
	a.intrusionInspectionRoutes(m)
	a.wafApplyTaskRoutes(m)
	a.wafApplyRecoveryRoutes(m)
	a.wafSiteRoutes(m)
	a.wafWorkspaceRoutes(m)
	a.hardeningRecoveryRoutes(m)
	a.intrusionRecoveryRoutes(m)
	m.HandleFunc("GET /api/software/nginx-waf/events", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var page WAFEventsPage
		if e := a.Executor.Call(r.Context(), http.MethodGet, "/v1/software/nginx-waf/events", nil, &page); e != nil {
			fail(w, 503, e.Error())
			return
		}
		send(w, 200, page)
	}))
	m.HandleFunc("GET /api/software", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var statuses []SoftwareAppStatus
		if e := a.Executor.Call(r.Context(), http.MethodGet, "/v1/software", nil, &statuses); e != nil {
			fail(w, 503, e.Error())
			return
		}
		send(w, 200, SoftwareAppsPage{Catalog: SoftwareAppCatalog(), Status: statuses})
	}))
	m.HandleFunc("GET /api/software/security-recovery", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var page SecurityRecoveryPage
		if e := a.Executor.Call(r.Context(), http.MethodGet, "/v1/software/security-recovery", nil, &page); e != nil {
			fail(w, 503, "安全软件恢复状态读取失败，请刷新或检查恢复服务日志")
			return
		}
		send(w, 200, page)
	}))
	m.HandleFunc("POST /api/software/{id}/{action}", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var in struct {
			Settings map[string]any `json:"settings"`
		}
		if !decode(w, r, &in) {
			return
		}
		id := strings.TrimSpace(r.PathValue("id"))
		action := strings.TrimSpace(r.PathValue("action"))
		var job string
		var e error
		if wafApplyApp(id) && (action == "install" || action == "configure") {
			job, e = a.Store.queueWAFApplyRequest(id, action, in.Settings, r.Header.Get("Idempotency-Key"), u)
		} else {
			job, e = a.Store.QueueSoftwareAction(id, action, in.Settings, r.Header.Get("Idempotency-Key"), u.Username)
		}
		if e != nil {
			fail(w, 409, e.Error())
			return
		}
		send(w, 202, map[string]string{"job_id": job})
	}))
}
