package core

import (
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

type SoftwareAppStatus struct {
	ID              string                  `json:"id"`
	StateUnknown    bool                    `json:"state_unknown,omitempty"`
	Installed       bool                    `json:"installed"`
	Enabled         bool                    `json:"enabled"`
	Healthy         bool                    `json:"healthy"`
	Version         string                  `json:"version,omitempty"`
	Detail          string                  `json:"detail"`
	Settings        map[string]any          `json:"settings,omitempty"`
	Recovery        *SecurityRecoveryStatus `json:"recovery,omitempty"`
	HardeningChecks *HardeningChecks        `json:"hardening_checks,omitempty"`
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
	SiteID    string `json:"site_id,omitempty"`
	Path      string `json:"path,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Action    string `json:"action,omitempty"`
	Time      string `json:"time"`
	Site      string `json:"site"`
	IP        string `json:"ip"`
	Peer      string `json:"peer,omitempty"`
	Status    int    `json:"status"`
	Method    string `json:"method"`
	BadMethod string `json:"bad_method"`
	BadArgs   string `json:"bad_args"`
	BadURI    string `json:"bad_uri"`
	BadAgent  string `json:"bad_agent"`
	Rate      string `json:"rate"`
}

type WAFEventsPage struct {
	Events  []WAFEvent `json:"events"`
	HasMore bool       `json:"has_more"`
}

var softwareAppCatalog = []SoftwareAppCatalogItem{
	{ID: "nginx-waf", Family: "waf", Name: "Nginx 请求防火墙", Category: "security", Version: WAFVersion, Description: "站点策略、IP/URL/UA 名单、CC 和攻击日志；原生请求体防护按站点启用", Source: "云栈独立开源规则", Capabilities: []string{"分类防护规则", "IPv4/IPv6 名单", "站点独立策略", "单 URL CC", "攻击报表", "原生请求体防护", "日志轮转与保留", "Nginx 校验与回滚"}, Defaults: map[string]any{"profile": "balanced", "rate_per_second": 20}},
	{ID: "system-hardening", Family: "hardening", Name: "系统基线加固", Category: "security", Version: HardeningAppVersion, Description: "实际内核、配置与原值逐项核对；可逆基线切换、持久事务及显式恢复", Source: "面板内置固定 Linux sysctl 基线", Capabilities: []string{"15项参数核对", "真实原值与偏差", "可逆BPF禁用", "持久事务回执", "中断显式恢复", "卸载恢复原值"}, Defaults: map[string]any{"profile": "baseline"}},
	{ID: "intrusion-prevention", Family: "intrusion", Name: "SSH 防入侵", Category: "security", Version: IntrusionAppVersion, Description: "自动绑定实际 SSH 端口，核对 Debian Fail2ban 的封禁动作，支持端口偏差检测与旧配置迁移", Source: "Debian 签名仓库 Fail2ban", Capabilities: []string{"实际 SSH 端口核对", "尝试窗口与封禁时长", "配置偏差检测", "封禁 IP 查询与解封"}, Defaults: map[string]any{"max_retry": 5, "find_time_minutes": 10, "ban_time_minutes": 60}},
}

const HardeningAppVersion = "1.1.0"
const IntrusionAppVersion = "1.1.0"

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

// Module implementations ship in the signed panel executor, not arbitrary
// GitHub scripts. A newer catalog cannot claim code this executor lacks.
func SoftwareImplementationVersion(id string) string {
	app, _ := findSoftwareApp(id)
	return app.Version
}

func ValidateSoftwareUpdate(id, version string) error {
	if id == "intrusion-prevention" && version != IntrusionAppVersion {
		return errors.New("防入侵更新只允许当前精确完整版本")
	}
	if id == "nginx-waf" && version != WAFVersion {
		return errors.New("Nginx WAF 更新仅允许当前固定完整版本，拒绝未审核别名或历史版本")
	}
	if id == "system-hardening" {
		base, _, _ := strings.Cut(version, "-")
		if comparison, valid := appcatalog.CompareVersions(base, HardeningAppVersion); valid && comparison >= 0 && version != HardeningAppVersion {
			return errors.New("持久加固版本仅允许固定完整1.1.0，拒绝未审核别名")
		}
	}
	cmp, valid := appcatalog.CompareVersions(version, SoftwareImplementationVersion(id))
	if !valid || cmp > 0 {
		return errors.New("新版应用需要先升级面板，当前受限处理器尚未提供该版本")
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
	if _, ok := findSoftwareApp(id); !ok {
		return "", errors.New("软件不在受管目录中")
	}
	if action != "install" && action != "configure" && action != "uninstall" && action != "update" && !(id == "intrusion-prevention" && action == "migrate") && !((id == "system-hardening" || id == "intrusion-prevention") && action == "recover") {
		return "", errors.New("软件生命周期操作无效")
	}
	if (id == "system-hardening" || id == "intrusion-prevention") && action == "install" {
		compiled := HardeningAppVersion
		if id == "intrusion-prevention" {
			compiled = IntrusionAppVersion
		}
		if version == "" {
			version = compiled
		}
		if version != compiled {
			return "", errors.New("安全软件安装版本与当前固定处理器不一致")
		}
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
		settings, e = normalizeSoftwareSettings(id, settings)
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
		cfg, err := DecodeApacheWAFConfig(settings)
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
		return oldID, nil
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return "", e
	}
	job := ID()
	if intrusionJournalJob(id, kind) {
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
	if signed != nil {
		if e = trackRegistryJobAt(tx, signed.item(id, version), id, job); e != nil {
			return "", e
		}
	}
	if _, e = tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,?,?,'queued',?)`, actor, "software."+action, id, Now()); e != nil {
		return "", e
	}
	return job, tx.Commit()
}

func (a *Server) softwareAppRoutes(m *http.ServeMux) {
	a.intrusionRequirementsRoutes(m)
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
		job, e := a.Store.QueueSoftwareAction(id, action, in.Settings, r.Header.Get("Idempotency-Key"), u.Username)
		if e != nil {
			fail(w, 409, e.Error())
			return
		}
		send(w, 202, map[string]string{"job_id": job})
	}))
}
