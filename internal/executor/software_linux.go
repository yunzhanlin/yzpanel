//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/core"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

const wafEventReadBytes int64 = 1024 * 1024
const wafEventLimit = 100

func (s *Service) wafEvents() (core.WAFEventsPage, error) {
	return s.readWAFEvents(wafEventReadBytes, wafEventLimit)
}
func (s *Service) readWAFEvents(maxBytes int64, limit int) (core.WAFEventsPage, error) {
	page := core.WAFEventsPage{Events: []core.WAFEvent{}}
	path := s.systemPath("/var/log/nginx/panel-waf.log")
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return page, nil
	}
	if err != nil {
		return page, err
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() {
		return page, errors.New("WAF 事件日志不是普通文件")
	}
	start := max(0, stat.Size()-maxBytes)
	if _, err = f.Seek(start, io.SeekStart); err != nil {
		return page, err
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return page, err
	}
	lines := bytes.Split(data, []byte{'\n'})
	if start > 0 {
		lines = lines[1:]
		page.HasMore = true
	}
	for i := len(lines) - 1; i >= 0; i-- {
		line := bytes.TrimSpace(lines[i])
		if len(line) == 0 || len(line) > 4096 {
			continue
		}
		var event core.WAFEvent
		if json.Unmarshal(line, &event) != nil || event.Time == "" || event.Site == "" || event.IP == "" {
			continue
		}
		if len(page.Events) == limit {
			page.HasMore = true
			break
		}
		page.Events = append(page.Events, event)
	}
	return page, nil
}

type softwareManifest struct {
	ID          string            `json:"id"`
	Version     string            `json:"version"`
	Settings    map[string]any    `json:"settings"`
	Previous    map[string]string `json:"previous,omitempty"`
	InstalledAt string            `json:"installed_at"`
}

func (s *Service) systemPath(path string) string {
	if s.Config.SystemRoot == "/" {
		return path
	}
	return filepath.Join(s.Config.SystemRoot, strings.TrimPrefix(path, "/"))
}
func (s *Service) softwareManifestPath(id string) string {
	return filepath.Join(s.Config.SecurityDir, id+".json")
}

func (s *Service) writeSoftwareManifest(v softwareManifest) error {
	if e := os.MkdirAll(s.Config.SecurityDir, 0700); e != nil {
		return e
	}
	if e := ordinary(s.Config.SecurityDir, true); e != nil {
		return e
	}
	b, _ := json.MarshalIndent(v, "", "  ")
	return atomicWrite(s.softwareManifestPath(v.ID), append(b, '\n'), 0600)
}

func softwareInt(settings map[string]any, key string) int {
	switch n := settings[key].(type) {
	case float64:
		return int(n)
	case int:
		return n
	case json.Number:
		v, _ := n.Int64()
		return int(v)
	}
	return 0
}

func wafFiles(s *Service) (string, string) {
	base := s.systemPath("/etc/panel/waf")
	return filepath.Join(base, "http.d/10-panel-waf.conf"), filepath.Join(base, "server.d/10-panel-waf.conf")
}
func renderWAF(settings map[string]any) (string, string) {
	if _, advanced := settings["policy"]; advanced {
		cfg, err := core.DecodeWAFConfig(settings)
		if err == nil {
			return renderWAFPolicy(cfg)
		}
	}
	return renderLegacyWAF(settings)
}
func renderLegacyWAF(settings map[string]any) (string, string) {
	profile, _ := settings["profile"].(string)
	rate := softwareInt(settings, "rate_per_second")
	patterns := `(?:<|%3c)(?:script|iframe)|(?:union(?:%20|\\s)+select)|(?:/etc/passwd|\\.\\./)|(?:base64_decode|eval\\s*\\()`
	ua := `(?:sqlmap|nikto|masscan|nmap|acunetix|nessus|wpscan)`
	if profile == "strict" {
		patterns = `(?:<|%3c)(?:script|iframe|object)|(?:union(?:%20|\\s)+select)|(?:select(?:%20|\\s)+.+(?:%20|\\s)+from)|(?:/etc/passwd|\\.\\./|%2e%2e%2f)|(?:base64_decode|eval\\s*\\(|assert\\s*\\()`
		ua = `(?:sqlmap|nikto|masscan|nmap|acunetix|nessus|wpscan|zgrab|dirbuster|gobuster)`
	}
	httpConfig := fmt.Sprintf("# managed by panel nginx-waf 1.1\nlimit_req_zone $binary_remote_addr zone=panel_waf_per_ip:10m rate=%dr/s;\nmap $request_method $panel_waf_bad_method { default 0; TRACE 1; TRACK 1; }\nmap $args $panel_waf_bad_args { default 0; ~*%s 1; }\nmap $request_uri $panel_waf_bad_uri { default 0; ~*%s 1; }\nmap $http_user_agent $panel_waf_bad_agent { default 0; ~*%s 1; }\nmap \"$panel_waf_bad_method$panel_waf_bad_args$panel_waf_bad_uri$panel_waf_bad_agent\" $panel_waf_detected { \"0000\" 0; default 1; }\nmap \"$status:$panel_waf_detected:$limit_req_status\" $panel_waf_event { default 0; ~^403:1: 1; ~^405:1: 1; \"429:0:REJECTED\" 1; }\nlog_format panel_waf escape=json '{\"time\":\"$time_iso8601\",\"site\":\"$server_name\",\"ip\":\"$remote_addr\",\"status\":$status,\"method\":\"$request_method\",\"bad_method\":\"$panel_waf_bad_method\",\"bad_args\":\"$panel_waf_bad_args\",\"bad_uri\":\"$panel_waf_bad_uri\",\"bad_agent\":\"$panel_waf_bad_agent\",\"rate\":\"$limit_req_status\"}';\n", rate, patterns, patterns, ua)
	serverConfig := "# managed by panel nginx-waf 1.1\nif ($panel_waf_bad_method) { return 405; }\nif ($panel_waf_bad_args) { return 403; }\nif ($panel_waf_bad_uri) { return 403; }\nif ($panel_waf_bad_agent) { return 403; }\nlimit_req zone=panel_waf_per_ip burst=60 nodelay;\nlimit_req_status 429;\naccess_log /var/log/nginx/panel-waf.log panel_waf if=$panel_waf_event;\nadd_header X-Panel-WAF active always;\n"
	return httpConfig, serverConfig
}

type fileBackup struct {
	path    string
	data    []byte
	existed bool
	mode    os.FileMode
	owner   *fileOwner
}

func backupFile(path string) (fileBackup, error) {
	b := fileBackup{path: path, mode: 0644}
	st, e := os.Lstat(path)
	if errors.Is(e, os.ErrNotExist) {
		return b, nil
	}
	if e != nil {
		return b, e
	}
	if !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
		return b, errors.New("受管配置路径类型异常")
	}
	b.owner, e = fileOwnerForInfo(st)
	if e != nil {
		return b, e
	}
	b.data, e = os.ReadFile(path)
	b.existed = true
	b.mode = st.Mode().Perm()
	return b, e
}
func restoreFiles(backups []fileBackup) error {
	var out error
	for i := len(backups) - 1; i >= 0; i-- {
		b := backups[i]
		if b.existed {
			out = errors.Join(out, atomicWriteWithOwner(b.path, b.data, b.mode, b.owner))
		} else if e := os.Remove(b.path); e != nil && !errors.Is(e, os.ErrNotExist) {
			out = errors.Join(out, e)
		}
	}
	return out
}
func ensureLineAfter(content, marker, line string, all bool) (string, error) {
	if strings.Contains(content, line) {
		return content, nil
	}
	if !strings.Contains(content, marker) {
		return "", errors.New("无法在受管 Nginx 配置中定位安全插入点")
	}
	if all {
		return strings.ReplaceAll(content, marker, marker+line), nil
	}
	return strings.Replace(content, marker, marker+line, 1), nil
}
func (s *Service) ensureWAFIncludes() ([]fileBackup, error) {
	if err := s.sharedWebMutationGuard(); err != nil {
		return nil, err
	}
	paths := []string{s.Config.NginxConf}
	entries, e := os.ReadDir(s.Config.ConfDir)
	if e == nil {
		for _, entry := range entries {
			if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".conf") {
				paths = append(paths, filepath.Join(s.Config.ConfDir, entry.Name()))
			}
		}
	}
	backups := []fileBackup{}
	for _, path := range paths {
		backup, e := backupFile(path)
		if e != nil {
			return backups, e
		}
		content := string(backup.data)
		if path == s.Config.NginxConf {
			content, e = ensureLineAfter(content, "http {\n", "  include /etc/panel/waf/http.d/*.conf;\n", false)
		} else if strings.HasPrefix(content, "# managed by panel;") && strings.Contains(content, "server {\n") && !strings.Contains(strings.SplitN(content, "\n", 2)[0], "panel-waf-disabled") {
			id := strings.TrimSuffix(filepath.Base(path), ".conf")
			if !core.ValidID(id) || !strings.HasPrefix(content, "# managed by panel; site="+id) {
				continue
			}
			include := "  include /etc/panel/waf/server.d/*.conf;\n"
			line := "  set $panel_waf_site " + id + ";\n" + include
			if strings.Contains(content, include) && !strings.Contains(content, line) {
				content = strings.ReplaceAll(content, include, line)
			} else {
				content, e = ensureLineAfter(content, "server {\n", line, true)
			}
		} else {
			continue
		}
		if e != nil {
			return backups, e
		}
		if content != string(backup.data) {
			backups = append(backups, backup)
			if e = atomicWrite(path, []byte(content), backup.mode); e != nil {
				return backups, e
			}
		}
	}
	return backups, nil
}
func (s *Service) applyWAF(ctx context.Context, settings map[string]any, install bool, add func(string)) error {
	return s.applyWAFVersion(ctx, settings, install, core.WAFVersion, add)
}

func (s *Service) applyWAFVersion(ctx context.Context, settings map[string]any, install bool, version string, add func(string)) error {
	if err := s.sharedWebMutationGuard(); err != nil {
		return err
	}
	if _, err := s.readSoftwareManifest("nginx-waf"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("Nginx WAF 原安装身份无法核对；未执行安装或配置")
	}
	if !install {
		// Reject unsupported installed versions before opening write locks.
		// Do not validate a stale settings revision here: the exact committed
		// request must still reach wafReplayMatches under its original lock.
		manifest, err := s.readSoftwareManifest("nginx-waf")
		if err == nil && !wafSharedRulesVersion(manifest.Version) {
			return errors.New("请先通过应用商店或防火墙管理页更新 Nginx 防火墙；配置保存不能代替版本更新")
		}
	}
	nginx, err := s.nginxBinary()
	if err != nil {
		return err
	}
	lock, err := s.lockWAFConfiguration()
	if err != nil {
		return err
	}
	defer lock.Close()
	unlock, err := s.lockRuntimeUse()
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.recoverWAFBeforeMutation(ctx, nginx); err != nil {
		return err
	}
	manifest, readErr := s.readSoftwareManifest("nginx-waf")
	if install && readErr == nil {
		return errors.New("Nginx WAF 已安装，请使用配置操作")
	}
	if !install {
		if readErr != nil {
			return errors.New("请先安装 Nginx WAF")
		}
		version = manifest.Version
	}
	if !wafSharedRulesVersion(version) {
		return errors.New("Nginx WAF 未绑定当前兼容的完整版本")
	}
	if !install && s.wafReplayMatches(settings) {
		if _, err := s.validateNginxFile(ctx, nginx, s.Config.NginxConf); err != nil {
			return err
		}
		add("恢复已提交的同一修订配置任务：实际规则文件一致且 Nginx 校验通过")
		manifest, err := s.readSoftwareManifest("nginx-waf")
		if err != nil {
			return err
		}
		current, err := core.DecodeWAFConfig(manifest.Settings)
		if err != nil {
			return err
		}
		if err := s.verifyWAFTrustedProxy(ctx, current, nginx); err != nil {
			return err
		}
		if err := s.verifyWAFBodyEngine(current); err != nil {
			return err
		}
		if err = s.verifyWAFReloadVersion(ctx, current, nginx, version); err != nil {
			return err
		}
		return nil
	}
	cfg, e := s.prepareWAFSettings(settings, install)
	if e != nil {
		return e
	}
	cfg.Policy.Revision++
	return s.applyWAFTransactionChecked(ctx, cfg, false, nginx, version, add, nil)
}
func (s *Service) uninstallWAF(ctx context.Context, add func(string)) error {
	if err := s.sharedWebMutationGuard(); err != nil {
		return err
	}
	nginx, err := s.nginxBinary()
	if err != nil {
		return err
	}
	lock, err := s.lockWAFConfiguration()
	if err != nil {
		return err
	}
	defer lock.Close()
	unlock, err := s.lockRuntimeUse()
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.recoverWAFBeforeMutation(ctx, nginx); err != nil {
		return err
	}
	manifest, e := s.readSoftwareManifest("nginx-waf")
	if e != nil {
		return errors.New("Nginx WAF 未安装")
	}
	cfg, e := core.DecodeWAFConfig(manifest.Settings)
	if e != nil {
		return e
	}
	return s.applyWAFTransaction(ctx, cfg, true, nginx, add)
}

func (s *Service) softwareStatus(ctx context.Context, id string) core.SoftwareAppStatus {
	return s.softwareStatusWithWAFLock(ctx, id, nil)
}

func (s *Service) softwareInventoryStatus(ctx context.Context, id string) core.SoftwareAppStatus {
	if id == "load-balance" {
		if status, handled := s.readLoadBalanceStreamAppStatus(ctx, false); handled {
			return status
		}
	}
	return s.softwareStatus(ctx, id)
}

func wafHealthFailureDetail(stage string, err error) string {
	text := strings.Join(strings.Fields(err.Error()), " ")
	runes := []rune(text)
	if len(runes) > 2048 {
		text = string(runes[:2048]) + "…"
	}
	return "请核对：" + stage + "未通过：" + text
}

func (s *Service) softwareStatusWithWAFLock(ctx context.Context, id string, wafLock *os.File) core.SoftwareAppStatus {
	if id == "intrusion-prevention" {
		return s.intrusionCompatibleSoftwareStatus(ctx)
	}
	if _, ok := core.FindAppModule(id); ok {
		return s.appModuleStatus(ctx, id)
	}
	out := core.SoftwareAppStatus{ID: id, Detail: "未安装"}
	manifest, e := s.readSoftwareManifest(id)
	if e != nil {
		if (id == "nginx-waf" || securityApp(id)) && !errors.Is(e, os.ErrNotExist) {
			out.StateUnknown = true
			out.Detail = "安全软件原安装身份无法核对；未认定未安装或开放变更"
		}
		if securityApp(id) {
			if err := s.securityRecoveryPending(); err != nil {
				out.Detail = "安全软件恢复需要核对：" + err.Error()
			}
		}
		return out
	}
	out.Installed = true
	out.Version = manifest.Version
	out.Settings = manifest.Settings
	switch id {
	case "nginx-waf":
		httpPath, serverPath := wafFiles(s)
		_, h := os.Stat(httpPath)
		_, v := os.Stat(serverPath)
		out.Enabled = h == nil && v == nil
		cfg, configErr := core.DecodeWAFConfig(manifest.Settings)
		if configErr != nil {
			out.Detail = "防火墙清单不可解析，请核对；未确认规则生效"
			return out
		}
		if _, err := os.Lstat(s.wafPendingPath()); !errors.Is(err, os.ErrNotExist) {
			out.Detail = "存在未完成防火墙配置事务，需恢复后重新核对；未确认新规则生效"
			return out
		}
		// A panel program upgrade does not rewrite installed application state.
		// Accept only byte-identical 2.0.1 (no-body) and 2.1.0 implementations
		// as migratable old installs; all site files, manifest, syntax and the
		// real live old fingerprint must still pass. Never bypass health merely
		// because a newer catalog version exists.
		checkedVersion := wafConfigurationImplementationVersion(manifest.Version)
		legacy := manifest.Version != checkedVersion && wafHistoricalVersionValid(manifest.Version, cfg)
		if legacy {
			checkedVersion = manifest.Version
			if configErr := s.wafLegacyMigrationReferences(cfg); configErr != nil {
				out.Detail = configErr.Error()
				return out
			}
		}
		plan, configErr := s.planWAFConfigurationVersion(cfg, false, checkedVersion)
		if configErr != nil || len(plan) != 0 {
			out.Detail = "实际规则、网站配置或清单存在偏差；未确认已加载，请预览核对后安全应用"
			return out
		}
		if err := s.verifyWAFBodyEngine(cfg); err != nil {
			out.Detail = "原生请求体引擎核对失败：" + err.Error()
			return out
		}
		stage := "Nginx 入口版本核对"
		nginx, err := s.nginxBinary()
		if err == nil {
			stage = "Nginx 配置校验"
			_, err = s.validateNginxFile(ctx, nginx, s.Config.NginxConf)
		}
		if err == nil {
			stage = "Nginx 运行进程核对"
			err = s.wafNginxRunning(ctx, nginx)
		}
		if err == nil {
			stage = "规则生效指纹核对"
			err = s.verifyWAFReloadVersion(ctx, cfg, nginx, checkedVersion)
		}
		e = err
		out.Healthy = out.Enabled && e == nil
		if cfg.Policy.Mode == "off" {
			out.Enabled = false
		}
		if out.Healthy {
			out.Detail = "实际配置与清单一致、Nginx 校验及生效指纹通过；请求体防护仅作用于明确选中且未停用的网站"
			if legacy {
				out.Detail = "旧版 " + manifest.Version + " 规则、网站配置及实际生效指纹通过；可安全更新并保留原策略与请求体引擎选择"
			}
			if cfg.Body != nil {
				for _, site := range cfg.Body.Sites {
					if _, active := core.WAFEffectiveBodyPolicy(cfg, site.SiteID); !active {
						continue
					}
					var err error
					if wafLock == nil {
						err = s.wafBodyLogHealth(ctx)
					} else {
						err = s.wafBodyLogHealthUnderLock(ctx, wafLock)
					}
					if err != nil {
						out.Healthy = false
						out.Detail = "规则生效指纹已核实，但请求体日志需要核对：" + err.Error() + "；防护继续执行，原证据保留"
					}
					break
				}
			}
		} else {
			if e != nil {
				out.Detail = wafHealthFailureDetail(stage, e)
			} else {
				out.Detail = "请核对：WAF 配置缺失，未确认防护已加载"
			}
		}
	case "system-hardening":
		out.Enabled = true
		if manifest.Version == core.HardeningAppVersion {
			inspection, err := s.inspectHardeningWorkspace(ctx)
			if err != nil {
				out.StateUnknown = true
				out.Detail = "加固实际状态无法核对：" + err.Error()
				break
			}
			out.Healthy, out.Detail = inspection.Healthy, inspection.Detail
			checks := &core.HardeningChecks{Profile: inspection.Profile, CheckedAt: inspection.CheckedAt, Items: []core.HardeningCheck{}}
			for _, parameter := range inspection.Parameters {
				if !parameter.Managed {
					continue
				}
				row := core.HardeningCheck{Key: parameter.Key, Expected: parameter.Target, State: "read_error", Detail: parameter.Detail}
				if hardeningValueValid(parameter.Key, parameter.Actual) {
					actual := parameter.Actual
					row.Actual, row.State = &actual, "mismatch"
					if actual == parameter.Target {
						row.State = "match"
					}
				}
				checks.Items = append(checks.Items, row)
			}
			out.HardeningChecks = checks
			break
		}
		profile, _ := manifest.Settings["profile"].(string)
		out.HardeningChecks = s.inspectHardening(ctx, profile)
		out.Healthy = out.HardeningChecks.Detail == "" && len(out.HardeningChecks.Items) > 0
		unverified, mismatched := 0, 0
		for _, row := range out.HardeningChecks.Items {
			if row.State != "match" {
				out.Healthy = false
				if row.State == "mismatch" {
					mismatched++
				} else {
					unverified++
				}
			}
		}
		switch {
		case out.HardeningChecks.Detail != "":
			out.Detail = out.HardeningChecks.Detail
		case out.Healthy:
			out.Detail = "内核参数与已保存基线一致"
		case unverified > 0:
			out.Detail = fmt.Sprintf("有 %d 项内核参数未能核对，另有 %d 项偏差；请查看实际值明细", unverified, mismatched)
		default:
			out.Detail = "检测到内核参数偏差"
		}

	}
	if securityApp(id) {
		if err := s.securityRecoveryPending(); err != nil {
			out.Healthy = false
			out.Detail = "安全软件恢复需要核对：" + err.Error()
		}
	}
	return out
}

func (s *Service) softwareRoutes(m *http.ServeMux) {
	s.loadBalanceStreamInstallRoutes(m)
	s.loadBalanceStreamControlRoutes(m)
	s.intrusionRequirementsRoutes(m)
	s.intrusionInspectionRoutes(m)
	s.intrusionMutationRoutes(m)
	s.wafWorkspaceRoutes(m)
	s.hardeningInspectionRoutes(m)
	m.HandleFunc("GET /v1/software/nginx-waf/events", func(w http.ResponseWriter, r *http.Request) {
		if _, err := s.readSoftwareManifest("nginx-waf"); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				respond(w, 409, map[string]any{"error": "Nginx WAF 原安装身份无法核对", "state_unknown": true})
			} else {
				respond(w, 409, map[string]string{"error": "Nginx WAF 未安装"})
			}
			return
		}
		page, err := s.wafEvents()
		if err != nil {
			respond(w, 503, map[string]string{"error": "WAF 事件日志读取失败"})
			return
		}
		respond(w, 200, page)
	})
	m.HandleFunc("GET "+core.LoadBalanceInventoryPath, func(w http.ResponseWriter, r *http.Request) {
		// Native installation verification holds its own receipt and journal
		// readers. It must remain available while WAF parses live configuration.
		rows := collectSoftwareStatus(r.Context(), []string{"load-balance"}, 15*time.Second, softwareStatusBudget, softwareStatusSlots, s.softwareInventoryStatus)
		respond(w, 200, rows[0])
	})
	m.HandleFunc("GET /v1/software", func(w http.ResponseWriter, r *http.Request) {
		// WAF status parses the complete native configuration. Share the
		// workspace's admission mutex: concurrent list/workspace refreshes
		// must not each allocate a full parser before memory admission sees it.
		if err := lockWebMutex(r.Context(), &s.mu); err != nil {
			respond(w, 503, map[string]string{"error": "软件状态核对已取消或超时：" + err.Error()})
			return
		}
		defer s.mu.Unlock()
		recovery := s.securityRecoveryPage()
		ids := []string{"nginx-waf", "system-hardening", "intrusion-prevention"}
		for _, d := range core.AppModules() {
			ids = append(ids, d.ID)
		}
		probe := s.softwareStatus
		if r.URL.Query().Get("inventory") == "1" {
			probe = s.softwareInventoryStatus
			if r.URL.Query().Get("exclude_load_balance") == "1" {
				ids = slices.DeleteFunc(ids, func(id string) bool { return id == "load-balance" })
			}
		}
		out := collectSoftwareStatus(r.Context(), ids, 15*time.Second, softwareStatusBudget, softwareStatusSlots, probe)
		for i := range out {
			applySecurityRecoveryStatus(&out[i], recovery)
		}
		respond(w, 200, out)
	})
	m.HandleFunc("GET /v1/software/security-recovery", func(w http.ResponseWriter, r *http.Request) { respond(w, 200, s.securityRecoveryPage()) })
	m.HandleFunc("GET /v1/software/nginx-waf/upgrades/{job}/{attempt}", s.wafUpgradeReceiptRoute)
	m.HandleFunc("GET /v1/software/nginx-waf/web-admission", func(w http.ResponseWriter, r *http.Request) {
		if err := s.requireSharedWAFForHotMutation(); err != nil {
			respond(w, 409, map[string]string{"error": err.Error()})
			return
		}
		respond(w, 200, map[string]any{"ready": true, "implementation_version": core.WAFVersion})
	})
	m.HandleFunc("POST /v1/software/{id}/{action}", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Settings   map[string]any `json:"settings"`
			Version    string         `json:"version"`
			JobID      string         `json:"job_id"`
			AttemptID  string         `json:"attempt_id"`
			Retry      bool           `json:"retry"`
			VerifyOnly bool           `json:"verify_only"`
			Sites      []core.Site    `json:"sites"`
		}
		if r.PathValue("id") == "intrusion-prevention" {
			raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
			if err != nil || decodeProgramQueueJSON(raw, &in) != nil {
				respond(w, 400, map[string]string{"error": "防入侵原任务请求缺失、重复、未知或超过固定边界"})
				return
			}
		} else if !readJSON(w, r, &in) {
			return
		}
		id, action := r.PathValue("id"), r.PathValue("action")
		sharedUpdate := id == "nginx-waf" && action == "update" && wafSharedRulesVersion(in.Version)
		if (id == "system-hardening" || id == "intrusion-prevention" || sharedUpdate) && !core.ValidID(in.JobID) || id != "system-hardening" && id != "intrusion-prevention" && !sharedUpdate && in.JobID != "" || !sharedUpdate && (in.AttemptID != "" || in.Retry || in.VerifyOnly || in.Sites != nil) {
			respond(w, 400, map[string]string{"error": "软件原队列任务身份无效"})
			return
		}
		if id == "nginx-waf" && action == "install" && core.ValidateSoftwareUpdate(id, in.Version) != nil {
			respond(w, 409, map[string]string{"error": "WAF 安装必须明确绑定当前固定完整签名版本"})
			return
		}
		_, moduleOK := core.FindAppModule(id)
		if !moduleOK && id != "nginx-waf" && id != "system-hardening" && id != "intrusion-prevention" {
			respond(w, 404, map[string]string{"error": "软件不在受管目录中"})
			return
		}
		if action != "install" && action != "configure" && action != "uninstall" && action != "update" && !((id == "system-hardening" || id == "intrusion-prevention") && action == "recover") {
			respond(w, 400, map[string]string{"error": "软件操作无效"})
			return
		}
		if !moduleOK {
			if _, err := s.readSoftwareManifest(id); err != nil && !errors.Is(err, os.ErrNotExist) {
				respond(w, 409, map[string]any{"error": "软件安装记录无法核对；未执行安装、配置、卸载或更新", "state_unknown": true})
				return
			}
		}
		if sharedUpdate {
			if err := core.ValidateSoftwareUpdate(id, in.Version); err != nil || in.Settings != nil || !core.ValidID(in.AttemptID) || in.AttemptID == in.JobID || in.Sites == nil {
				respond(w, 409, map[string]string{"error": "共享 WAF 更新尚未发布或原任务参数不完整"})
				return
			}
			ctx, cancel, err := nginxSwitchRequestContext(w, r)
			if err != nil {
				respond(w, 503, map[string]string{"error": "WAF 更新响应期限设置失败，未开始更新"})
				return
			}
			defer cancel()
			result, err := s.upgradeWAFSoftware(ctx, core.WAFUpgradeRequest{JobID: in.JobID, AttemptID: in.AttemptID, Version: in.Version, Retry: in.Retry, VerifyOnly: in.VerifyOnly, Sites: in.Sites})
			if err != nil {
				respond(w, 409, map[string]any{"error": err.Error(), "steps": result.Steps, "waf": result.WAF, "status": result.Status, "restored": result.Restored})
				return
			}
			respond(w, 200, result)
			return
		}
		result := core.ApplyResult{Steps: []core.Step{}}
		add := func(message string) {
			result.Steps = append(result.Steps, core.Step{Time: core.Now(), Message: message})
		}
		unlock, lockErr := s.lockWebMutationContext(r.Context(), softwareWritesSharedWeb(id))
		if lockErr != nil {
			respond(w, 409, map[string]string{"error": lockErr.Error()})
			return
		}
		defer unlock()
		if !moduleOK {
			if _, err := s.readSoftwareManifest(id); err != nil && !errors.Is(err, os.ErrNotExist) {
				respond(w, 409, map[string]any{"error": "软件安装记录无法核对；未执行安装、配置、卸载或更新", "state_unknown": true})
				return
			}
		}
		var e error
		install := action == "install"
		ctx := r.Context()
		if id == "system-hardening" {
			ctx = context.WithValue(ctx, hardeningJobContextKey{}, in.JobID)
			if install && in.Version != core.HardeningAppVersion {
				respond(w, 409, map[string]string{"error": "加固安装未绑定当前固定完整版本"})
				return
			}
		}
		if id == "intrusion-prevention" {
			ctx = context.WithValue(ctx, intrusionJobContextKey{}, in.JobID)
			if _, err := intrusionOriginalJob(ctx); err != nil {
				respond(w, 400, map[string]string{"error": err.Error()})
				return
			}
			if install && !core.IntrusionSignedVersion(in.Version) {
				respond(w, 409, map[string]string{"error": "防入侵须通过匹配版本的签名应用安装"})
				return
			}
			if install {
				ctx = context.WithValue(ctx, intrusionVersionContextKey{}, in.Version)
			}
			if !install && action != "update" && in.Version != "" || (action == "update" || action == "uninstall") && len(in.Settings) != 0 {
				respond(w, 400, map[string]string{"error": "防入侵请求附带未知版本或限额；未忽略额外意图"})
				return
			}
		}
		if action == "recover" {
			if id == "intrusion-prevention" {
				e = s.recoverIntrusionOperation(ctx, in.Settings, add)
			} else {
				e = s.recoverHardeningOperation(ctx, in.Settings, add)
			}
		} else if action == "update" {
			e = s.updateSoftware(ctx, id, in.Version, add)
		} else if moduleOK {
			e = s.appModuleLifecycleVersion(ctx, id, action, in.Settings, in.Version, add)
		} else if action == "uninstall" {
			switch id {
			case "nginx-waf":
				e = s.uninstallWAF(r.Context(), add)
			case "system-hardening":
				e = s.uninstallHardeningTransition(ctx, add)
			case "intrusion-prevention":
				e = s.uninstallIntrusion(ctx, add)
			}
		} else {
			switch id {
			case "nginx-waf":
				e = s.applyWAFVersion(r.Context(), in.Settings, install, in.Version, add)
			case "system-hardening":
				e = s.applyHardeningTransition(ctx, in.Settings, install, add)
			case "intrusion-prevention":
				e = s.applyIntrusion(ctx, in.Settings, install, add)
			}
		}
		if e != nil {
			respond(w, 409, map[string]any{"error": e.Error(), "steps": result.Steps})
			return
		}
		result.Status = map[bool]string{true: "installed", false: "configured"}[install]
		if action == "uninstall" {
			result.Status = "uninstalled"
		}
		if action == "update" {
			result.Status = "updated"
		}
		if action == "recover" {
			result.Status = "recovered"
		}
		respond(w, 200, result)
	})
}
