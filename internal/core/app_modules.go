package core

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"local/panel/internal/appcatalog"
	"net/http"
	"time"
)

// Module actions are fixed identifiers. Parameters never become shell source.
type AppModuleDefinition struct {
	ID      string           `json:"id"`
	Name    string           `json:"name"`
	Actions []string         `json:"actions"`
	Fields  []AppModuleField `json:"fields"`
}
type AppModuleField struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Kind  string `json:"kind"`
}
type DiagnosisRedirect struct {
	Domain        string `json:"domain"`
	CertificateID string `json:"certificate_id"`
	PublicIngress bool   `json:"public_ingress"`
}

type AppModuleInput struct {
	SiteID               string                          `json:"site_id,omitempty"`
	TargetSiteID         string                          `json:"target_site_id,omitempty"`
	TargetProjectID      string                          `json:"target_project_id,omitempty"`
	RemoteTargetID       string                          `json:"remote_target_id,omitempty"`
	RemoteTargetRevision int64                           `json:"remote_target_revision,omitempty"`
	RemoteTarget         *RemoteSyncTarget               `json:"remote_target,omitempty"`
	RemotePrivateKey     string                          `json:"remote_private_key,omitempty"`
	RemoteRequestID      string                          `json:"remote_request_id,omitempty"`
	SiteIDs              []string                        `json:"site_ids,omitempty"`
	MenuIDs              []string                        `json:"menu_ids"`
	Path                 string                          `json:"path,omitempty"`
	DiagnosisApacheSites map[string]string               `json:"diagnosis_apache_sites,omitempty"`
	DiagnosisRedirects   map[string]DiagnosisRedirect    `json:"diagnosis_https_redirects,omitempty"`
	DiagnosisSymptom     string                          `json:"diagnosis_symptom,omitempty"`
	Excludes             []string                        `json:"excludes,omitempty"`
	ExcludeSuffixes      []string                        `json:"exclude_suffixes,omitempty"`
	ExpectedSHA          string                          `json:"expected_sha,omitempty"`
	PHPScanRule          string                          `json:"php_scan_rule,omitempty"`
	Username             string                          `json:"username,omitempty"`
	Password             string                          `json:"password,omitempty"`
	Role                 string                          `json:"role,omitempty"`
	ResourceID           string                          `json:"resource_id,omitempty"`
	Entry                string                          `json:"entry,omitempty"`
	PID                  int                             `json:"pid,omitempty"`
	StartTime            uint64                          `json:"start_time,omitempty"`
	Port                 int                             `json:"port,omitempty"`
	Domain               string                          `json:"domain,omitempty"`
	Nodes                []AppUpstream                   `json:"nodes,omitempty"`
	Sticky               bool                            `json:"sticky,omitempty"`
	HealthCheck          *LoadBalanceHTTPHealth          `json:"health_check,omitempty"`
	BackendTLS           *LoadBalanceBackendTLS          `json:"backend_tls,omitempty"`
	URL                  string                          `json:"url,omitempty"`
	Token                string                          `json:"token,omitempty"`
	TokenID              string                          `json:"token_id,omitempty"`
	Source               string                          `json:"source,omitempty"`
	ReadOnly             bool                            `json:"read_only,omitempty"`
	Interval             int                             `json:"interval,omitempty"`
	AutoRestore          bool                            `json:"auto_restore,omitempty"`
	Realtime             bool                            `json:"realtime"`
	MonitorEventMask     *int                            `json:"monitor_event_mask,omitempty"`
	MonitorPHPChanges    *bool                           `json:"monitor_php_changes,omitempty"`
	Confirm              string                          `json:"confirm,omitempty"`
	DryRun               bool                            `json:"dry_run,omitempty"`
	FromTime             string                          `json:"from_time,omitempty"`
	FromDay              string                          `json:"from_day,omitempty"`
	ToDay                string                          `json:"to_day,omitempty"`
	ToTime               string                          `json:"to_time,omitempty"`
	Search               string                          `json:"search,omitempty"`
	HTTPMethod           string                          `json:"http_method,omitempty"`
	StatusCode           int                             `json:"status_code,omitempty"`
	MinSeconds           float64                         `json:"min_seconds,omitempty"`
	OnlyBots             bool                            `json:"only_bots,omitempty"`
	Severity             string                          `json:"severity,omitempty"`
	Instances            int                             `json:"instances,omitempty"`
	MemoryMB             int                             `json:"memory_mb,omitempty"`
	EnvironmentPatch     map[string]*string              `json:"environment_patch,omitempty"`
	AllowInstallScripts  bool                            `json:"allow_install_scripts,omitempty"`
	BindAddress          string                          `json:"bind_address,omitempty"`
	PassiveAddress       string                          `json:"passive_address,omitempty"`
	PassiveStart         int                             `json:"passive_start,omitempty"`
	PassiveEnd           int                             `json:"passive_end,omitempty"`
	CertificateID        string                          `json:"certificate_id,omitempty"`
	MaxClients           int                             `json:"max_clients,omitempty"`
	MaxPerIP             int                             `json:"max_per_ip,omitempty"`
	IdleMinutes          int                             `json:"idle_minutes,omitempty"`
	QuotaMB              int                             `json:"quota_mb"`
	QuotaFiles           int                             `json:"quota_files"`
	UploadKB             int                             `json:"upload_kb"`
	DownloadKB           int                             `json:"download_kb"`
	MaxSessions          int                             `json:"max_sessions"`
	ClientAllow          []string                        `json:"client_allow"`
	ClientDeny           []string                        `json:"client_deny"`
	Enabled              bool                            `json:"enabled"`
	ExpectedRevision     int64                           `json:"expected_revision,omitempty"`
	PM2InstallationID    string                          `json:"pm2_installation_id,omitempty"`
	PM2OperationID       string                          `json:"pm2_operation_id,omitempty"`
	NetworkInterface     string                          `json:"network_interface,omitempty"`
	HomeNetworks         []string                        `json:"home_networks,omitempty"`
	RuleProfile          *NetworkIDSRuleProfileSelection `json:"rule_profile,omitempty"`
	PrepareIDS           bool                            `json:"prepare_ids,omitempty"`
	Limit                int                             `json:"limit,omitempty"`
	Offset               int                             `json:"offset,omitempty"`
}
type AppUpstream struct {
	Address string `json:"address"`
	Weight  int    `json:"weight"`
	Backup  bool   `json:"backup"`
}

// Installed is not an identity proof by itself. Keep this check common to
// Core-owned mutations and executor dispatch; unhealthy/disabled applications
// may still need explicit inspection or repair.
func knownInstalledAppModule(id string, status SoftwareAppStatus) bool {
	_, declared := FindAppModule(id)
	return declared && status.ID == id && status.Installed && !status.StateUnknown
}

func AppModules() []AppModuleDefinition {
	site := AppModuleField{"site_id", "网站", "site"}
	path := AppModuleField{"path", "相对文件路径", "text"}
	definitions := []AppModuleDefinition{
		{"site-diagnosis", "网站诊断", []string{"run", "diagnosis-batch"}, []AppModuleField{
			site, {Key: "site_ids", Label: "诊断网站（最多 4 个）", Kind: "site-batch"},
			{Key: "path", Label: "测试路径（默认为 /）", Kind: "text"},
			{Key: "diagnosis_symptom", Label: "故障现象", Kind: "diagnosis-symptom"},
		}},
		{"network-threat-detection", "网络威胁检测", []string{"run", "baseline"}, nil},
		{"website-analytics", "网站分析", []string{"run"}, []AppModuleField{site}},
		{"files-sync", "文件同步", []string{"preview", "sync"}, []AppModuleField{site, {"target_site_id", "目标网站（与应用项目二选一）", "site"}, {"target_project_id", "目标旧版 PHP 项目 ID", "text"}}},
		{"daily-report", "每日运维报告", []string{"run"}, nil},
		{"website-statistics-v2", "网站统计 v2", []string{"run"}, []AppModuleField{site}},
		{"enterprise-tamper-proof", "企业网站防篡改", []string{"baseline", "check", "restore"}, []AppModuleField{site, path, {"auto_restore", "自动恢复已备份文件", "boolean"}}},
		{"load-balance", "负载均衡", []string{"run", "save", "probe", "check-http", "remove", "recover"}, []AppModuleField{{"domain", "小写域名", "text"}, {"port", "回环入口端口", "number"}, {"nodes", "上游节点", "json"}, {"sticky", "IP 会话粘滞", "boolean"}, {"backend_tls", "HTTPS 后端业务转发（显式启用）", "backend-tls"}, {"health_check", "HTTP 应用检查与可选自动流量", "http-health"}, {"confirm", "启用自动流量精确确认：ENABLE HEALTH ROUTING 入口域名（其余情况留空）", "text"}, {"expected_revision", "入口修订号（选择记录自动填写）", "identity"}}},
		{"mobile-pwa", "云栈移动端", []string{"run"}, nil},
		{"apache-waf", "Apache 请求防火墙", []string{"run"}, nil},
		{"php-code-security", "PHP 代码安全", []string{"run"}, []AppModuleField{site}},
		{"task-manager", "任务管理器", []string{"run", "terminate"}, []AppModuleField{{"pid", "原进程 PID（从当前列表选择）", "identity"}, {"start_time", "原进程启动序号", "identity"}}},
		{"website-tamper-proof", "网站防篡改", []string{"baseline", "check", "restore"}, []AppModuleField{site, path}},
		{"user-manager", "面板用户管理", []string{"run", "create", "update", "revoke", "delete"}, []AppModuleField{{"username", "用户名", "text"}, {"password", "新密码", "password"}, {"role", "角色", "text"}, {"site_ids", "授权网站", "site-scope"}, {"menu_ids", "菜单授权", "menus"}, {"expected_revision", "账户授权修订号", "identity"}}},
		{"file-monitor", "文件监控", []string{"baseline", "check"}, []AppModuleField{site, {"excludes", "排除路径前缀", "json"}}},
		{"disk-analysis", "磁盘分析", []string{"run"}, []AppModuleField{site}},
		{"platform-ops", "多主机运维", []string{"run", "add", "remove", "token-list", "issue-token", "revoke-token"}, []AppModuleField{{"resource_id", "主机标识", "text"}, {"url", "主机 HTTPS API 地址", "text"}, {"token", "只读访问令牌", "password"}, {"token_id", "授权标识（从清单选择，非访问令牌）", "text"}, {"expected_sha", "原主机配置摘要（选择记录自动填写）", "identity"}}},
		{"nfs-manager", "NFS 管理", []string{"run", "mount", "unmount"}, []AppModuleField{{"resource_id", "挂载名称", "text"}, {"source", "服务端:/绝对导出路径", "text"}, {"read_only", "只读挂载", "boolean"}}},
		{"pm2-manager", "PM2 进程管理", []string{"run", "create", "start", "stop", "restart", "logs", "delete"}, []AppModuleField{site, {"resource_id", "应用标识", "text"}, {"entry", "网站内 JS 入口", "text"}, {"port", "应用回环端口", "number"}}},
		{"pure-ftpd", "Pure-FTPd", []string{"run", "create", "delete"}, []AppModuleField{site, {"username", "FTP 用户名", "text"}, {"password", "FTP 密码", "password"}}},
	}
	for i := range definitions {
		switch definitions[i].ID {
		case "load-balance":
			definitions[i].Actions = append(definitions[i].Actions, "transactions", "archive-transaction")
			definitions[i].Fields = append(definitions[i].Fields, AppModuleField{"resource_id", "事务标识（选择记录自动填写）", "identity"}, AppModuleField{"expected_sha", "所选事务完整文件摘要（自动填写）", "identity"}, AppModuleField{"limit", "事务每页条数（最多 32）", "number"}, AppModuleField{"offset", "事务分页起点（最多 2560）", "number"})
		case "files-sync":
			definitions[i].Actions = append(definitions[i].Actions, "run", "schedule", "preview-plan", "run-plan", "pause-plan", "resume-plan", "remove-plan", "history")
			definitions[i].Actions = append(definitions[i].Actions, "remote-targets", "save-remote", "probe-remote", "remote-preview", "queue-remote", "remote-jobs", "remote-job", "cancel-remote", "recover-remote")
			definitions[i].Actions = append(definitions[i].Actions, "remote-archive", "archive-remote-job")
			definitions[i].Actions = append(definitions[i].Actions, "remote-backups")
			definitions[i].Actions = append(definitions[i].Actions, "remote-backup-preview", "remote-backup-archive", "archive-remote-backup", "recover-remote-backup")
			definitions[i].Actions = append(definitions[i].Actions, "remote-copy-preview", "remote-copies", "copy-remote-backup", "recover-remote-copy", "verify-remote-copy", "retain-remote-copy", "remote-copy-fragments", "retain-remote-copy-fragments")
			definitions[i].Actions = append(definitions[i].Actions, "remote-plans", "schedule-remote-plan", "pause-remote-plan", "resume-remote-plan", "remove-remote-plan")
			definitions[i].Fields = append(definitions[i].Fields, AppModuleField{"remote_target_revision", "所选连接修订号（与计划修订号独立）", "identity"})
			definitions[i].Fields = append(definitions[i].Fields, AppModuleField{"expected_sha", "所选远端任务完整记录摘要（自动填写）", "identity"}, AppModuleField{"confirm", "归档精确确认：ARCHIVE REMOTE 任务标识", "text"}, AppModuleField{"limit", "远端归档每页条数（最多 32）", "number"}, AppModuleField{"offset", "远端归档分页起点（最多 2048）", "number"})
			definitions[i].Fields = append(definitions[i].Fields, AppModuleField{"remote_target_id", "远端连接标识（小写字母数字或短横线）", "text"}, AppModuleField{"remote_target", "固定 IP、端口、用户名、主机公钥和远端路径", "remote-sync"}, AppModuleField{"password", "SFTP 密码（与私钥二选一，仅写入）", "password"}, AppModuleField{"remote_private_key", "SFTP 私钥（无口令，仅写入）", "secret-text"}, AppModuleField{"remote_request_id", "远端任务标识（提交自动生成，重试保留）", "identity"})
			definitions[i].Fields = append(definitions[i].Fields, AppModuleField{"excludes", "排除路径前缀", "json"}, AppModuleField{"resource_id", "同步计划标识（小写字母数字）", "text"}, AppModuleField{"interval", "同步补查间隔（秒，60–86400）", "number"}, AppModuleField{"realtime", "启用 Linux 实时增量同步", "boolean"}, AppModuleField{"enabled", "启用同步计划", "boolean"}, AppModuleField{"expected_revision", "计划配置版本（选中计划自动填写）", "identity"})
		case "network-threat-detection":
			definitions[i].Actions = append(definitions[i].Actions, "ids-report", "ids-prepare", "ids-config", "ids-rules", "ids-start", "ids-stop", "ids-boot", "ids-recover", "ids-rotate")
			definitions[i].Fields = append(definitions[i].Fields, AppModuleField{"network_interface", "真实网络接口", "text"}, AppModuleField{"home_networks", "本机 IPv4 / IPv6 CIDR（JSON 数组）", "json"}, AppModuleField{"prepare_ids", "显式准备或升级引擎（不启用采集）", "boolean"}, AppModuleField{"expected_revision", "IDS 配置修订号（刷新自动填写）", "identity"}, AppModuleField{"enabled", "开机启用（不改变当前运行状态）", "boolean"})
			definitions[i].Fields = append(definitions[i].Fields, AppModuleField{"from_time", "告警开始时间", "datetime"}, AppModuleField{"to_time", "告警结束时间", "datetime"}, AppModuleField{"search", "规则、类别或 IP 筛选", "text"}, AppModuleField{"severity", "IDS 风险等级（1–4，留空全部）", "text"}, AppModuleField{"limit", "告警每页数量（最多 200）", "number"}, AppModuleField{"offset", "告警起点（最多 20000）", "number"})
		case "file-monitor", "website-tamper-proof", "enterprise-tamper-proof":
			definitions[i].Actions = append(definitions[i].Actions, "policies", "pause", "resume", "watch-mode", "history")
			definitions[i].Fields = append(definitions[i].Fields, AppModuleField{"interval", "后台补查间隔（秒，60–86400）", "number"}, AppModuleField{"realtime", "启用 Linux 实时文件事件", "boolean"}, AppModuleField{"expected_revision", "策略修订号（选择策略自动填写）", "identity"})
			if definitions[i].ID == "file-monitor" {
				definitions[i].Fields = append(definitions[i].Fields, AppModuleField{"monitor_php_changes", "自动检测变更 PHP 文件", "boolean"}, AppModuleField{"monitor_event_mask", "实时记录类型", "number"})
			} else {
				definitions[i].Fields = append(definitions[i].Fields, AppModuleField{"excludes", "排除路径前缀", "json"}, AppModuleField{"expected_sha", "所选变更的当前摘要（自动填写）", "identity"})
			}
			if definitions[i].ID == "enterprise-tamper-proof" {
				definitions[i].Fields = append(definitions[i].Fields, AppModuleField{"exclude_suffixes", "按扩展名排除现有文件", "suffixes"})
			}
		case "website-analytics", "website-statistics-v2":
			definitions[i].Fields = append(definitions[i].Fields,
				AppModuleField{"from_time", "开始时间（可选）", "datetime"}, AppModuleField{"to_time", "结束时间（可选）", "datetime"},
				AppModuleField{"search", "路径或 IP 筛选", "text"}, AppModuleField{"status_code", "HTTP 状态码（0 为全部）", "number"},
				AppModuleField{"min_seconds", "慢请求阈值（秒，0 默认 1 秒）", "decimal"}, AppModuleField{"only_bots", "仅查看爬虫请求", "boolean"})
			if definitions[i].ID == "website-statistics-v2" {
				definitions[i].Fields = append(definitions[i].Fields, AppModuleField{"http_method", "HTTP 方法", "http-method"})
			}
		case "disk-analysis":
			definitions[i].Fields = append(definitions[i].Fields, AppModuleField{"path", "网站内子目录（留空扫描全部）", "text"})
		case "php-code-security":
			definitions[i].Actions = append(definitions[i].Actions, "quarantine-list", "quarantine", "restore-quarantine", "recover-quarantine", "scan-exceptions", "save-scan-exception", "remove-scan-exception")
			definitions[i].Fields = append(definitions[i].Fields, AppModuleField{"excludes", "排除路径前缀", "json"}, AppModuleField{"search", "路径或规则筛选", "text"}, AppModuleField{"severity", "风险级别", "severity"})
			definitions[i].Fields = append(definitions[i].Fields, path, AppModuleField{"resource_id", "隔离记录标识（选择记录自动填写）", "identity"}, AppModuleField{"expected_sha", "已审查文件摘要（自动填写）", "identity"}, AppModuleField{"expected_revision", "隔离记录修订号（自动填写）", "identity"}, AppModuleField{"confirm", "隔离 / 恢复的精确确认", "text"}, AppModuleField{"limit", "隔离清单每页条数（最多 200）", "number"}, AppModuleField{"offset", "隔离清单分页起点", "number"})
		case "daily-report":
			definitions[i].Actions = append(definitions[i].Actions, "archive", "report", "report-detail")
			definitions[i].Fields = append(definitions[i].Fields, AppModuleField{"resource_id", "报告日期（YYYY-MM-DD）", "text"}, AppModuleField{"limit", "目录每页条数（最多 100）", "number"}, AppModuleField{"offset", "目录起点（最多 100000）", "number"})
		case "pure-ftpd":
			definitions[i].Actions = append(definitions[i].Actions, "password", "service-config", "recover-service", "start", "stop", "probe", "account-limits", "recount-quota")
			definitions[i].Fields = append(definitions[i].Fields, AppModuleField{"quota_mb", "FTP 容量限制（MiB，0 不限制）", "number"}, AppModuleField{"quota_files", "FTP 文件与目录数量（0 不限制）", "number"}, AppModuleField{"upload_kb", "上传限速（KiB/s，0 不限制）", "number"}, AppModuleField{"download_kb", "下载限速（KiB/s，0 不限制）", "number"}, AppModuleField{"max_sessions", "账户并发会话（0 不限制）", "number"}, AppModuleField{"client_allow", "允许客户端 IPv4/CIDR（JSON 数组，空为全部）", "json"}, AppModuleField{"client_deny", "拒绝客户端 IPv4/CIDR（JSON 数组）", "json"}, AppModuleField{"expected_sha", "所选账户当前摘要（自动填写）", "identity"})
			definitions[i].Fields = append(definitions[i].Fields, AppModuleField{"bind_address", "本机监听 IPv4（0.0.0.0 为全部接口）", "text"}, AppModuleField{"port", "FTPS 控制端口", "number"}, AppModuleField{"passive_start", "被动端口起始", "number"}, AppModuleField{"passive_end", "被动端口结束", "number"}, AppModuleField{"passive_address", "被动模式通告 IPv4（NAT 使用公网 IP）", "text"}, AppModuleField{"certificate_id", "域名 TLS 证书", "certificate"}, AppModuleField{"domain", "FTPS 证书域名", "text"}, AppModuleField{"max_clients", "最大并发连接数", "number"}, AppModuleField{"max_per_ip", "单 IP 最大连接数", "number"}, AppModuleField{"idle_minutes", "空闲超时（分钟）", "number"}, AppModuleField{"expected_revision", "服务配置修订号（刷新自动填写）", "identity"}, AppModuleField{"confirm", "非回环监听确认（EXPOSE FTPS IP:端口）", "text"})
		case "nfs-manager":
			definitions[i].Actions = append(definitions[i].Actions, "server-report", "server-start", "server-stop", "server-probe", "server-recover", "server-config", "export-save", "export-remove")
			definitions[i].Fields = append(definitions[i].Fields, site, path, AppModuleField{"bind_address", "NFS 本机监听 IPv4/IPv6", "text"}, AppModuleField{"port", "NFSv4 监听端口", "number"}, AppModuleField{"client_allow", "允许客户端 IP/CIDR（JSON 数组，必须明确指定）", "json"}, AppModuleField{"expected_revision", "共享服务修订号（刷新自动填写）", "identity"}, AppModuleField{"confirm", "网络暴露 / 可写导出确认", "text"})
		case "pm2-manager":
			definitions[i].Actions = append(definitions[i].Actions, "update", "dependencies", "deployment", "cancel-deployment", "recover-deployment", "archive-deployments", "configuration", "recover-configuration", "cancel-configuration-request", "archive-configurations", "recover-configuration-archive", "restore-configuration-archive")
			definitions[i].Fields = append(definitions[i].Fields, AppModuleField{"pm2_operation_id", "原配置事务标识（选择事务自动填写）", "identity"}, AppModuleField{"expected_sha", "原配置事务摘要（自动填写）", "identity"}, AppModuleField{"confirm", "恢复确认：RECOVER PM2 原事务标识", "text"}, AppModuleField{"limit", "事务每页条数（最多 128）", "number"}, AppModuleField{"offset", "事务分页起点", "number"})
			definitions[i].Fields = append(definitions[i].Fields, AppModuleField{"instances", "PM2 进程数（1–8）", "number"}, AppModuleField{"memory_mb", "单进程内存重启阈值（MiB）", "number"}, AppModuleField{"expected_revision", "项目配置修订号（选择项目自动填写）", "identity"})
			definitions[i].Fields = append(definitions[i].Fields, AppModuleField{"environment_patch", "环境变量增量（JSON，仅写入）", "secret-json"})
			definitions[i].Fields = append(definitions[i].Fields, AppModuleField{"allow_install_scripts", "允许安装脚本（网站用户，不是 root）", "boolean"})
		}
	}
	return definitions
}
func FindAppModule(id string) (AppModuleDefinition, bool) {
	for _, d := range AppModules() {
		if d.ID == id {
			return d, true
		}
	}
	return AppModuleDefinition{}, false
}
func ValidAppModuleAction(id, action string) bool {
	d, ok := FindAppModule(id)
	if !ok {
		return false
	}
	for _, a := range d.Actions {
		if a == action {
			return true
		}
	}
	return false
}

func (a *Server) appModuleRoutes(m *http.ServeMux) {
	a.fileMonitorHistoryDetailRoutes(m)
	a.fileMonitorKernelRoutes(m)
	a.fileMonitorPolicyRoutes(m)
	a.fileMonitorRestoreRoutes(m)
	a.taskInventoryRoutes(m)
	a.remoteIndependentDownloadRoutes(m)
	a.integrityKernelRoutes(m)
	a.pm2ConfigurationArchiveRoutes(m)
	a.pm2ConfigurationRoutes(m)
	a.pm2ProjectsRoutes(m)
	a.loadBalanceReportExportRoutes(m)
	a.balanceMonitorRoutes(m)
	a.systemCleanupRoutes(m)
	a.dailyReportScheduleRoutes(m)
	a.siteDiagnosisHistoryRoutes(m)
	a.ftpTransferHistoryRoutes(m)
	a.networkIDSOperationRoutes(m)
	a.networkIDSRuleFeedRoutes(m)
	a.idsIntelligenceRoutes(m)
	a.idsSyncRoutes(m)
	a.statisticsGeoRoutes(m)
	a.wafCountryRoutes(m)
	a.diskHostObservationRoutes(m)
	a.diskHostTaskRoutes(m)
	a.diskHostRecoveryRoutes(m)
	m.HandleFunc("GET /api/app-modules/{id}", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		if _, ok := FindAppModule(r.PathValue("id")); !ok {
			fail(w, 404, "应用模块不存在")
			return
		}
		var out map[string]any
		if e := a.Executor.Call(r.Context(), "GET", "/v1/app-modules/"+r.PathValue("id"), nil, &out); e != nil {
			fail(w, 409, e.Error())
			return
		}
		if r.PathValue("id") == "daily-report" {
			out["daily_worker"] = a.dailyWorkerSnapshot(time.Now())
			out["report"] = nil
			_, report, err := readDailyReportRecord(r.Context(), a.Store.DB, "")
			if err == nil {
				out["report"] = report
				out["report_state_unknown"] = false
			} else {
				out["report_state_unknown"] = !errors.Is(err, sql.ErrNoRows)
			}
		}
		if r.PathValue("id") == "network-threat-detection" {
			a.annotateIDS(r.Context(), u.ID, out["report"])
		}
		out["workspace"] = ModuleWorkspace(r.PathValue("id"))
		if r.PathValue("id") == "load-balance" {
			if report, ok := out["report"].(map[string]any); ok {
				if action, ok := report["action"].(string); ok {
					report["result"] = a.withLoadBalanceReportExport(u, action, report["result"], time.Now())
				}
			}
		}
		send(w, 200, out)
	}))
	m.HandleFunc("GET /api/app-modules/{id}/history", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		id := r.PathValue("id")
		if _, ok := FindAppModule(id); !ok {
			fail(w, 404, "应用模块不存在")
			return
		}
		var out any
		var err error
		filter, err := ParseModuleHistoryQuery(r.URL.Query())
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		if id == "daily-report" || id == "user-manager" || id == "platform-ops" {
			out, err = a.Store.appModuleHistory(id, filter)
		} else {
			err = a.Executor.Call(r.Context(), "GET", "/v1/app-modules/"+id+"/history?"+r.URL.Query().Encode(), nil, &out)
		}
		if err != nil {
			fail(w, 409, err.Error())
			return
		}
		if id == "load-balance" {
			out = a.withLoadBalanceReportExport(u, "history", out, time.Now())
		}
		send(w, 200, out)
	}))
	m.HandleFunc("POST /api/app-modules/{id}/{action}", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		id, action := r.PathValue("id"), r.PathValue("action")
		if !ValidAppModuleAction(id, action) {
			fail(w, 400, "应用操作不被支持")
			return
		}
		phpException := id == "php-code-security" && PHPScanExceptionAction(action)
		var phpExceptionAccess UserAccess
		if phpException {
			access, err := a.Store.UserAccess(u.ID)
			if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
				fail(w, http.StatusForbidden, "PHP 静态扫描例外仅完整主机管理员可管理")
				return
			}
			phpExceptionAccess = access
		}
		if id == "pm2-manager" && PM2ConfigurationArchiveAction(action) {
			access, err := a.Store.UserAccess(u.ID)
			if err != nil || !fullAdministrator(access) {
				fail(w, 403, "完整配置归档仅完整管理员可操作")
				return
			}
		}
		if id == "files-sync" && RemoteIndependentBackupAction(action) {
			access, err := a.Store.UserAccess(u.ID)
			if err != nil || !fullAdministrator(access) {
				fail(w, 403, "独立备份及私有库存仅完整管理员可操作")
				return
			}
		}
		if id == "network-threat-detection" && NetworkIDSBackgroundAction(action) {
			a.submitNetworkIDSOperation(w, r, u, action)
			return
		}
		var in AppModuleInput
		var historyRaw json.RawMessage
		if id == "files-sync" && RemoteIndependentBackupAction(action) {
			if !decode(w, r, &historyRaw) {
				return
			}
			var inputErr error
			in, inputErr = DecodeRemoteIndependentInput(action, historyRaw)
			if inputErr != nil {
				fail(w, 400, inputErr.Error())
				return
			}
		} else if id == "load-balance" && LoadBalanceHistoryAction(action) {
			if !decode(w, r, &historyRaw) {
				return
			}
			var inputErr error
			in, inputErr = DecodeLoadBalanceHistoryInput(action, historyRaw)
			if inputErr != nil {
				fail(w, 400, inputErr.Error())
				return
			}
		} else if id == "pm2-manager" && PM2ConfigurationArchiveAction(action) {
			if !decode(w, r, &historyRaw) {
				return
			}
			var inputErr error
			in, inputErr = DecodePM2ConfigurationArchiveInput(action, historyRaw)
			if inputErr != nil {
				fail(w, 400, inputErr.Error())
				return
			}
		} else if !decode(w, r, &in) {
			return
		}
		if !ValidIntegritySuffixExcludes(id, action, in.ExcludeSuffixes) {
			fail(w, http.StatusBadRequest, "扩展名例外仅用于企业防篡改建立基线，最多 16 项")
			return
		}
		var out any
		var err error
		ctx, cancel := context.WithTimeout(r.Context(), 75*time.Second)
		defer cancel()
		var module struct {
			Status SoftwareAppStatus `json:"status"`
		}
		if err = a.Executor.Call(ctx, "GET", "/v1/app-modules/"+id, nil, &module); err != nil || !knownInstalledAppModule(id, module.Status) {
			fail(w, 409, "应用安装身份或状态待核对；请安装应用或核对原记录，未执行业务")
			return
		}
		if id == "pm2-manager" && PM2ConfigurationArchiveAction(action) && (module.Status.Version != PM2ConfigurationArchiveAppVersion || !ValidID(module.Status.InstallationID) || module.Status.InstallationID != in.PM2InstallationID) {
			fail(w, 409, "配置归档须先签名更新至固定 compat12；旧安装不借用新能力")
			return
		}
		if id == "site-diagnosis" {
			// Only Core's saved site settings can supply Apache and TLS authority.
			in.DiagnosisApacheSites = nil
			in.DiagnosisRedirects = nil
			if appcatalog.SiteDiagnosisApacheSupported(module.Status.Version) {
				siteIDs := []string{in.SiteID}
				if action == "diagnosis-batch" {
					siteIDs = in.SiteIDs
					if len(siteIDs) < 1 || len(siteIDs) > 4 {
						fail(w, 400, "请选择 1 至 4 个站点")
						return
					}
				}
				in.DiagnosisApacheSites = make(map[string]string, len(siteIDs))
				readHTTPS := module.Status.Version == appcatalog.SiteDiagnosisHTTPSRedirectVersion
				if readHTTPS {
					in.DiagnosisRedirects = make(map[string]DiagnosisRedirect, len(siteIDs))
				}
				for _, siteID := range siteIDs {
					site, siteErr := a.Store.Site(siteID)
					if siteErr != nil {
						continue
					}
					if site.Settings.WebServer == "apache" {
						in.DiagnosisApacheSites[site.ID] = site.Domain
					}
					if tls := site.Settings.TLS; readHTTPS && site.Status == "running" && tls != nil &&
						tls.Redirect && ValidID(tls.CertificateID) {
						in.DiagnosisRedirects[site.ID] = DiagnosisRedirect{
							Domain: site.Domain, CertificateID: tls.CertificateID, PublicIngress: site.Settings.PublicIngress,
						}
					}
				}
			}
		}
		if id == "files-sync" && action == "preview-plan" && !appcatalog.FilesSyncPlanPreviewSupported(module.Status.Version) {
			fail(w, 409, "请先更新文件同步，再预览已保存的计划")
			return
		}
		if id == "files-sync" && RemoteIndependentBackupAction(action) && (!appcatalog.FilesSyncIndependentBackupSupported(module.Status.Version) || RemoteUnpublishedCopyAction(action) && !appcatalog.FilesSyncUnpublishedRetentionSupported(module.Status.Version)) {
			fail(w, 409, "独立备份须使用已审核的签名版本，未发布原片段核对须先更新至支持该功能的文件同步版本")
			return
		}
		if id == "task-manager" && action == "terminate" {
			out, err = a.terminateAppTask(ctx, u, in)
			if err != nil {
				fail(w, 409, err.Error())
				return
			}
			send(w, 200, out)
			return
		}
		if id == "daily-report" && action == "archive" && (in.FromDay != "" || in.ToDay != "") &&
			!appcatalog.DailyReportArchiveDateSupported(module.Status.Version) {
			fail(w, 409, "请更新每日运维报告后按日期筛选")
			return
		}
		if id == "daily-report" && action == "run" && (!module.Status.Enabled || !module.Status.Healthy) {
			fail(w, 409, "日报应用身份或运行状态待核对；未生成或覆盖日报")
			return
		}
		if id == "user-manager" {
			out, err = a.manageAppUserRequest(ctx, u, action, in, r.Header.Get("Idempotency-Key"))
		} else if id == "platform-ops" {
			out, err = a.platformOperation(ctx, u, action, in)
		} else if id == "daily-report" && action == "run" && appcatalog.DailyReportScheduleSupported(module.Status.Version) {
			out, err = a.configuredDailyReportNow(ctx, time.Now(), module.Status.Version == appcatalog.DailyReportHeadingVersion)
		} else if id == "daily-report" {
			out, err = a.dailyReportOperation(ctx, action, in)
		} else {
			if id == "pure-ftpd" && action == "service-config" && in.CertificateID != "" {
				material, certificateErr := a.Store.CertificateMaterial(in.CertificateID)
				if certificateErr != nil {
					fail(w, 409, "FTP 证书不可读取，请先在证书管理中添加有效证书")
					return
				}
				var installed Certificate
				if certificateErr = a.Executor.Call(ctx, "POST", "/v1/certificates/install", material, &installed); certificateErr != nil {
					fail(w, 409, certificateErr.Error())
					return
				}
			}
			var payload any = in
			if historyRaw != nil {
				payload = historyRaw
			}
			err = a.Executor.Call(ctx, "POST", "/v1/app-modules/"+id+"/"+action, payload, &out)
		}
		if id == "user-manager" && action != "run" || id == "platform-ops" && action != "run" && action != "token-list" {
			// Successful account mutations already include history and audit in
			// the account transaction. Never publish a duplicate after commit.
			if err != nil {
				if failureErr := a.Store.recordCoreModuleFailure(ctx, id, u.Username, action, err); failureErr != nil {
					message := "账户操作未确认共同提交；失败审计亦无法保存，请核对原账户及存储"
					if id == "platform-ops" {
						message = "多主机操作未确认共同提交；失败审计亦无法保存，请核对原记录及存储"
					}
					fail(w, 409, message)
					return
				}
				fail(w, 409, err.Error())
				return
			}
			send(w, 200, out)
			return
		}
		if id == "daily-report" || id == "user-manager" || id == "platform-ops" {
			if e := a.Store.recordAppModuleEvent(id, action, u.Username, err); e != nil && err == nil {
				err = errors.New("业务可能已执行，但执行摘要保存失败，请刷新核对")
			}
		}
		if err != nil {
			_ = a.Store.Audit(u.Username, "app-module."+action, id, "failed")
			fail(w, 409, err.Error())
			return
		}
		if id == "files-sync" && RemoteIndependentBackupAction(action) {
			current, accessErr := a.Store.UserAccess(u.ID)
			if accessErr != nil || !fullAdministrator(current) {
				fail(w, 403, "授权已改变；原操作结果请由完整管理员核对，未返回私有备份记录")
				return
			}
		}
		if id == "pm2-manager" && PM2ConfigurationArchiveAction(action) {
			access, accessErr := a.Store.UserAccess(u.ID)
			if accessErr != nil || !fullAdministrator(access) {
				fail(w, 403, "授权已改变，请由完整管理员只读核对原归档结果")
				return
			}
		}
		if !phpException || action != "scan-exceptions" {
			_ = a.Store.Audit(u.Username, "app-module."+action, id, "succeeded")
		}
		if phpException {
			current, accessErr := a.Store.UserAccess(u.ID)
			if accessErr != nil || current.Revision != phpExceptionAccess.Revision || !fullAdministrator(current) || len(current.SiteIDs) != 0 {
				fail(w, http.StatusForbidden, "PHP 扫描例外权限已变化，请由完整管理员核对")
				return
			}
		}
		if id == "load-balance" {
			out = a.withLoadBalanceReportExport(u, action, out, time.Now())
		} else if id == "network-threat-detection" && action == "ids-report" {
			a.annotateIDS(ctx, u.ID, out)
		}
		if id == "site-diagnosis" && appcatalog.SiteDiagnosisHistorySupported(module.Status.Version) {
			out = a.withSiteDiagnosisHistory(ctx, action, in, out)
		}
		send(w, 200, out)
	}))
}

func moduleSoftwareCatalog() []SoftwareAppCatalogItem {
	out := []SoftwareAppCatalogItem{}
	for _, d := range AppModules() {
		version := "1.2.0"
		switch d.ID {
		case "disk-analysis":
			version = DiskAnalysisAppVersion
		case "platform-ops":
			version = appcatalog.PlatformHostAlertLifecycleVersion
		case "task-manager":
			version = TaskOpenSSHInventoryAppVersion
		case "file-monitor":
			version = appcatalog.FileMonitorUndoVersion
		case "website-tamper-proof", "enterprise-tamper-proof":
			version = IntegrityKernelAppVersion
		case "files-sync":
			version = appcatalog.FilesSyncPlanPreviewVersion
		case "daily-report":
			version = appcatalog.DailyReportHeadingVersion
		case "mobile-pwa":
			version = MobileWebAppVersion
		case "php-code-security":
			version = appcatalog.PHPProcessPolicyVersion
		case "site-diagnosis":
			version = appcatalog.SiteDiagnosisHTTPSRedirectVersion
		case "load-balance":
			version = "1.8.5"
		case "user-manager":
			version = appcatalog.UserAccessOverviewVersion
		case "website-analytics":
			version = appcatalog.AnalyticsDashboardVersion
		case "pure-ftpd":
			version = appcatalog.FTPTransferWorkspaceVersion
		case "nfs-manager":
			version = NFSKernelMountModeAppVersion
		case "network-threat-detection":
			version = appcatalog.NetworkIDSIndependentArchiveVersion
		case "pm2-manager":
			version = PM2ConfigurationArchiveAppVersion
		case "website-statistics-v2":
			version = "2.6.0"
		case "apache-waf":
			version = ApacheWAFVersion
		}
		capabilities := []string{}
		for _, section := range ModuleWorkspace(d.ID) {
			if section.Label != "" {
				capabilities = append(capabilities, section.Label)
			}
		}
		out = append(out, SoftwareAppCatalogItem{ID: d.ID, Family: "module", Name: d.Name, Category: "professional", Version: version, Description: ModuleGuidance(d.ID).Description, Source: "面板本机固定处理器", Capabilities: capabilities, Defaults: map[string]any{}})
	}
	return out
}
func validateModuleSettings(raw map[string]any) (map[string]any, error) {
	if raw == nil {
		return map[string]any{}, nil
	}
	b, e := json.Marshal(raw)
	if e != nil || len(b) > 16384 {
		return nil, errors.New("配置过大")
	}
	var in AppModuleInput
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(&in) != nil {
		return nil, errors.New("模块配置字段无效")
	}
	if in.Password != "" || in.Token != "" || in.RemotePrivateKey != "" || in.RemoteTarget != nil || in.EnvironmentPatch != nil {
		return nil, errors.New("凭据和环境秘密只能通过对应业务操作写入，不能保存为安装配置")
	}
	return raw, nil
}
