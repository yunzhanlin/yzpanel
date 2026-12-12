package core

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"golang.org/x/crypto/bcrypt"
	"io"
	"local/panel/internal/appcatalog"
	"local/panel/internal/runtimecatalog"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Config struct {
	DataDir, WebDir, Origin, Socket, Listen string
	WebhookLoopbackAllowlist                string
}

// Derive the API version from the running binary, including while the
// current symlink is being switched to a new release.
var panelBuildVersion = func() string {
	executable, err := os.Executable()
	if err == nil {
		release := filepath.Dir(filepath.Dir(executable))
		if filepath.Dir(release) == "/opt/panel/releases" && panelReleaseVersion.MatchString(filepath.Base(release)) {
			return filepath.Base(release)
		}
	}
	return "0.1.0-dev"
}()

type Server struct {
	Store              *Store
	Executor           *ExecutorClient
	AppCatalog         *appcatalog.Client
	Config             Config
	mux                *http.ServeMux
	mu                 sync.Mutex
	panelAccessMu      sync.Mutex
	attempts           map[string][]time.Time
	loginAdmissions    []time.Time
	loginProofs        chan struct{}
	terminalMu         sync.Mutex
	securityScanMu     sync.Mutex
	terminalGrants     map[string]terminalGrant
	terminalSessions   map[string]terminalSessionOwner
	accountSecretKey   []byte
	bootstrap          string
	phpMyAdminPortal   phpMyAdminPortalSessions
	analyticsRateMu    sync.Mutex
	analyticsRates     map[string]analyticsRate
	analyticsGlobal    analyticsRate
	analyticsMinute    analyticsRate
	outboundMu         sync.Mutex
	outboundCollectMu  sync.Mutex
	outboundDispatchMu sync.Mutex
	outboundCancels    map[string]context.CancelFunc
	reportExportMu     sync.Mutex
	reportExports      map[string]loadBalanceReportExport
	reportExportBytes  int
	reportExportSeq    uint64
	dailyWorkerMu      sync.Mutex
	dailyWorkerStarted bool
	dailyWorkerStatus  DailyWorkerStatus
}
type identity struct{ ID, Username, CSRF string }

func NewServer(s *Store, c Config) (*Server, error) {
	localWebhooks, err := parseWebhookLoopbackAllowlist(c.WebhookLoopbackAllowlist)
	if err != nil {
		return nil, err
	}
	a := &Server{Store: s, Executor: NewExecutorClient(c.Socket), AppCatalog: appcatalog.NewRegistryClient(), Config: c, attempts: map[string][]time.Time{}, loginProofs: make(chan struct{}, 4), terminalGrants: map[string]terminalGrant{}, terminalSessions: map[string]terminalSessionOwner{}}
	key, err := s.accountKey(c.DataDir)
	if err != nil {
		return nil, err
	}
	a.accountSecretKey = key
	s.encryptionKey = append([]byte{}, key...)
	s.webhookLoopback = localWebhooks
	if s.UserCount() == 0 {
		p := filepath.Join(c.DataDir, "bootstrap-token")
		b, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			b = []byte(Token())
			err = os.WriteFile(p, b, 0600)
		}
		if err != nil {
			return nil, err
		}
		a.bootstrap = strings.TrimSpace(string(b))
	}
	m := http.NewServeMux()
	a.recoveryProgressRoutes(m)
	a.themeRoutes(m)
	m.HandleFunc("GET /api/ready", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		var result map[string]string
		if e := a.Executor.Call(ctx, "GET", "/v1/health", nil, &result); e != nil || result["status"] != "ok" {
			fail(w, 503, "执行器尚未就绪")
			return
		}
		send(w, 200, map[string]string{"status": "ok", "executor": "ready"})
	})
	a.mux = m
	a.databaseRoutes(m)
	a.databaseMetricRoutes(m)
	a.databaseConnectionRoutes(m)
	a.fileRoutes(m)
	a.smtpRoutes(m)
	a.systemFileRoutes(m)
	a.siteSettingsRoutes(m)
	a.siteTrafficRoutes(m)
	a.runtimeReferenceRoutes(m)
	a.siteArchiveInventoryRoutes(m)
	a.runtimeLifecycleRoutes(m)
	a.phpExtensionRoutes(m)
	m.HandleFunc("GET /api/php/runtime/{id}/information", a.authorize(a.phpRuntimeInformation))
	m.HandleFunc("GET /api/php/runtime/{id}/configuration", a.authorize(a.phpRuntimeConfiguration))
	m.HandleFunc("GET /api/php/runtime/{id}/ini-settings", a.authorize(a.phpRuntimeINISettings))
	m.HandleFunc("PUT /api/php/runtime/{id}/ini-settings", a.authorize(a.phpRuntimeINISettings))
	m.HandleFunc("GET /api/php/runtime/{id}/session-policy", a.authorize(a.phpSessionPolicy))
	m.HandleFunc("PUT /api/php/runtime/{id}/session-policy", a.authorize(a.phpSessionPolicy))
	m.HandleFunc("GET /api/php/runtime/{id}/request-defaults", a.authorize(a.phpRequestDefaults))
	m.HandleFunc("PUT /api/php/runtime/{id}/request-defaults", a.authorize(a.phpRequestDefaults))
	a.accountRoutes(m)
	a.certificateRoutes(m)
	a.acmeRoutes(m)
	a.monitoringRoutes(m)
	a.monitorProcessRoutes(m)
	a.scheduleRoutes(m)
	a.backupRoutes(m)
	a.systemBackupRoutes(m)
	a.recoveryExportRoutes(m)
	a.recoveryImportRoutes(m)
	a.remoteBackupRoutes(m)
	a.panelAccessRoutes(m)
	a.panelUpdateRoutes(m)
	a.securityRoutes(m)
	a.loginEventRoutes(m)
	a.siteSecurityScanRoutes(m)
	a.fail2banRoutes(m)
	a.terminalRoutes(m)
	a.sftpRoutes(m)
	a.dockerRoutes(m)
	a.redisRoutes(m)
	a.mariadbRoutes(m)
	a.nodeRoutes(m)
	a.phpWorkerRoutes(m)
	a.notificationRoutes(m)
	a.outboundNotificationRoutes(m)
	a.platformMaintenanceRoutes(m)
	a.platformResourceRoutes(m)
	a.platformMaintenanceRemoteRoutes(m)
	a.sessionPolicyRoutes(m)
	a.softwareAppRoutes(m)
	a.appRegistryRoutes(m)
	a.appModuleRoutes(m)
	a.filesSyncReceiversRoutes(m)
	a.analyticsRoutes(m)
	m.HandleFunc("GET /api/platform/agent", a.platformAgent)
	m.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) {
		send(w, 200, map[string]any{"status": "ok", "version": panelBuildVersion, "environment": "debian-vm-development"})
	})
	m.HandleFunc("GET /api/bootstrap", func(w http.ResponseWriter, r *http.Request) {
		send(w, 200, map[string]bool{"initialized": s.UserCount() > 0})
	})
	m.HandleFunc("POST /api/bootstrap", a.initialize)
	m.HandleFunc("POST /api/login", a.login)
	m.HandleFunc("GET /api/me", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		access, err := s.UserAccess(u.ID)
		if err != nil {
			fail(w, 403, "账户授权不可用")
			return
		}
		send(w, 200, map[string]any{"user_id": u.ID, "username": u.Username, "csrf": u.CSRF, "version": panelBuildVersion, "role": access.Role, "menu_ids": access.MenuIDs, "menu_catalog": MenuPermissionCatalog(), "permission_revision": access.Revision, "host_admin": fullAdministrator(access) && len(access.SiteIDs) == 0})
	}))
	m.HandleFunc("POST /api/logout", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		c, _, err := a.sessionCookie(r)
		if err != nil {
			fail(w, http.StatusUnauthorized, "会话已失效，请重新登录")
			return
		}
		if _, err = s.DB.ExecContext(r.Context(), `DELETE FROM sessions WHERE token_hash=?`, Hash(c.Value)); err != nil {
			fail(w, http.StatusServiceUnavailable, "注销未完成，请重试")
			return
		}
		_ = s.Audit(u.Username, "auth.logout", "session", "success")
		a.cookie(w, r, "", -1)
		send(w, 200, map[string]bool{"ok": true})
	}))
	m.HandleFunc("GET /api/overview", a.authorize(a.overview))
	m.HandleFunc("GET /api/sites", a.authorize(a.sites))
	m.HandleFunc("POST /api/sites", a.authorize(a.createSite))
	m.HandleFunc("DELETE /api/sites/{id}", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var in struct {
			ConfirmDomain string `json:"confirm_domain"`
		}
		if !decode(w, r, &in) {
			return
		}
		job, e := a.Store.QueueSiteArchive(r.PathValue("id"), in.ConfirmDomain, r.Header.Get("Idempotency-Key"), u.Username)
		if e != nil {
			fail(w, 409, e.Error())
			return
		}
		send(w, 202, map[string]string{"job_id": job})
	}))
	m.HandleFunc("POST /api/sites/{id}/{action}", a.authorize(a.siteAction))
	m.HandleFunc("GET /api/sites/{id}/config", a.authorize(a.siteConfig))
	m.HandleFunc("GET /api/jobs", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		xs, err := s.Jobs()
		if err != nil {
			fail(w, 500, "读取任务失败")
			return
		}
		send(w, 200, xs)
	}))
	m.HandleFunc("GET /api/jobs/{id}", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		j, e := a.Store.Job(r.PathValue("id"))
		if e != nil {
			fail(w, 404, "任务不存在")
			return
		}
		if j.Kind == "switch_apache" && j.State == "needs_attention" {
			result, detail, certain := s.observeApacheRuntimeCompletion(r.Context(), a.Executor, j)
			if certain {
				raw, _ := json.Marshal(result.Steps)
				state := "succeeded"
				if detail != "" {
					state = "failed"
				}
				_, updateErr := s.DB.ExecContext(r.Context(), `UPDATE runtime_jobs SET state=?,error=?,steps=?,updated_at=? WHERE id=? AND kind='switch_apache' AND payload=? AND state IN ('running','needs_attention')`, state, detail, string(raw), Now(), j.ID, j.Payload)
				if updateErr == nil {
					if fresh, readErr := s.Job(j.ID); readErr == nil {
						j = fresh
					}
				}
			}
		}
		if s.reconcilePHPInstallReceipt(r.Context(), a.Executor, j) {
			if fresh, readErr := s.Job(j.ID); readErr == nil {
				j = fresh
			}
		}
		send(w, 200, j)
	}))
	m.HandleFunc("GET /api/jobs/{id}/log", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var n int
		_ = s.DB.QueryRow(`SELECT count(*) FROM runtime_jobs WHERE id=?`, r.PathValue("id")).Scan(&n)
		if n != 1 {
			fail(w, 404, "安装任务不存在")
			return
		}
		var out map[string]string
		attempt := r.URL.Query().Get("attempt")
		if attempt != "" && attempt != "legacy" && !ValidID(attempt) {
			fail(w, 400, "无效历史尝试编号")
			return
		}
		endpoint := "/v1/runtimes/jobs/" + r.PathValue("id") + "/log"
		if attempt != "" {
			endpoint += "?attempt=" + attempt
		}
		if e := a.Executor.Call(r.Context(), "GET", endpoint, nil, &out); e != nil {
			fail(w, 503, e.Error())
			return
		}
		send(w, 200, out)
	}))

	m.HandleFunc("GET /api/jobs/{id}/attempts", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var n int
		if e := s.DB.QueryRow(`SELECT count(*) FROM runtime_jobs WHERE id=? AND kind IN ('install_runtime','install_php_extension')`, r.PathValue("id")).Scan(&n); e != nil || n != 1 {
			fail(w, 404, "原生安装任务不存在")
			return
		}
		var out []map[string]any
		if e := a.Executor.Call(r.Context(), "GET", "/v1/runtimes/jobs/"+r.PathValue("id")+"/attempts", nil, &out); e != nil {
			fail(w, 503, e.Error())
			return
		}
		send(w, 200, out)
	}))

	a.siteRecoveryRoutes(m)
	m.HandleFunc("POST /api/jobs/{id}/retry", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var n int
		_ = s.DB.QueryRow(`SELECT count(*) FROM mysql_jobs WHERE id=?`, r.PathValue("id")).Scan(&n)
		var retryErr error
		var acmeCount int
		_ = s.DB.QueryRow(`SELECT count(*) FROM acme_orders WHERE id=?`, r.PathValue("id")).Scan(&acmeCount)
		if acmeCount == 1 {
			retryErr = s.RetryACME(r.PathValue("id"), u.Username)
		} else if n == 1 {
			var kind string
			if err := s.DB.QueryRow(`SELECT kind FROM mysql_jobs WHERE id=?`, r.PathValue("id")).Scan(&kind); err != nil {
				fail(w, 404, "数据库任务不存在")
				return
			}
			if kind == MySQLPortChangeAction || kind == MySQLStorageMoveAction {
				access, err := s.UserAccess(u.ID)
				if err != nil || !fullAdministrator(access) || len(access.SiteIDs) != 0 {
					fail(w, http.StatusForbidden, "仅完整主机管理员可重试 MySQL 端口修改或数据迁移")
					return
				}
			}
			retryErr = s.RetryDatabase(r.PathValue("id"), u.Username)
		} else {
			var j Job
			j, retryErr = s.Job(r.PathValue("id"))
			if retryErr == nil && intrusionRecoveryJob(j.TargetID, j.Kind) {
				access, err := s.UserAccess(u.ID)
				if err != nil || access.Role != "admin" || !containsMenu(access.MenuIDs, "runtimes") || !containsMenu(access.MenuIDs, "security") {
					fail(w, 403, "当前角色不允许重试防入侵恢复")
					return
				}
			}
			if retryErr == nil {
				var recovery SiteRecoveryStatus
				recovery, retryErr = a.siteRecoveryStatus(r.Context(), j)
				if retryErr == nil && recovery.Required {
					retryErr = errors.New("请先核对并恢复原网站任务，再明确重试")
				}
			}
			if retryErr == nil {
				retryErr = s.retryForActor(r.PathValue("id"), u.Username, u.ID)
			}
		}
		if errors.Is(retryErr, errSiteProxyAdminRequired) {
			fail(w, http.StatusForbidden, retryErr.Error())
			return
		}
		if err := retryErr; err != nil {
			fail(w, 409, err.Error())
			return
		}
		send(w, 202, map[string]bool{"ok": true})
	}))
	m.HandleFunc("GET /api/audit", a.authorize(a.audit))
	m.HandleFunc("GET /api/runtimes", a.authorize(a.runtimes))
	m.HandleFunc("GET /api/runtimes/nginx/inspection", a.authorize(a.nginxRuntimeInspection))
	m.HandleFunc("POST /api/runtimes/nginx/reload", a.authorize(a.nginxReload))
	m.HandleFunc("GET /api/runtimes/nginx/tuning", a.authorize(a.nginxTuning))
	m.HandleFunc("POST /api/runtimes/nginx/tuning", a.authorize(a.nginxTuning))
	m.HandleFunc("POST /api/runtimes/nginx/tuning/recover", a.authorize(a.nginxTuning))
	m.HandleFunc("POST /api/runtimes/nginx/service", a.authorize(a.queueNginxControl))
	m.HandleFunc("GET /api/runtimes/nginx/diagnostics", a.authorize(a.nginxRuntimeDiagnostics))
	m.HandleFunc("POST /api/runtimes/install", a.authorize(a.installRuntime))
	a.apacheRuntimeRoutes(m)
	m.HandleFunc("POST /api/runtimes/install-bundle", a.authorize(a.installRuntimeBundle))
	m.HandleFunc("POST /api/runtimes/nginx/switch", a.authorize(func(w http.ResponseWriter, r *http.Request, u identity) {
		var in struct {
			ReleaseID string `json:"release_id"`
		}
		if !decode(w, r, &in) {
			return
		}
		id, e := a.Store.QueueNginx(in.ReleaseID, r.Header.Get("Idempotency-Key"), u.Username)
		if e != nil {
			fail(w, 409, e.Error())
			return
		}
		send(w, 202, map[string]string{"job_id": id})
	}))

	m.HandleFunc("GET /api/sites/{id}/php/diagnostics", a.authorize(a.phpPoolDiagnostics))
	m.HandleFunc("POST /api/sites/{id}/php/restart", a.authorize(a.phpPoolRestart))
	m.HandleFunc("POST /api/sites/{id}/php/preview", a.authorize(a.previewPHP))
	m.HandleFunc("POST /api/sites/{id}/php", a.authorize(a.switchPHP))
	m.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { fail(w, 404, "接口不存在") })
	files := panelStaticHandler(c.WebDir)
	m.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" && r.Method != "HEAD" {
			fail(w, 405, "请求方法不被允许")
			return
		}
		files.ServeHTTP(w, r)
	})
	return a, nil
}
func (a *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
	if r.Header.Get(PhpMyAdminPanelHeader) != "" {
		a.servePhpMyAdminPortal(w, r)
		return
	}
	if r.Header.Get("X-Panel-Connection") == "public-http" {
		w.Header().Set("Cache-Control", "no-store")
		access, ok := a.publicHTTPAccess(r)
		if !ok {
			fail(w, http.StatusForbidden, "公网 HTTP 管理入口不可用")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if r.URL.Path == "/api/bootstrap" || r.Header.Get("Origin") != access.origin {
				fail(w, http.StatusForbidden, "公网 HTTP 请求未通过来源或初始化校验")
				return
			}
		}
		r = r.WithContext(context.WithValue(r.Context(), publicHTTPKey{}, access))
	}
	// Only the two explicit public telemetry endpoints have their own origin and
	// payload policy. This does not relax the admin API or its CSRF checks.
	if r.URL.Path == "/collect/analytics/tracker.js" || r.URL.Path == "/collect/analytics/event" {
		a.mux.ServeHTTP(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/") {
		w.Header().Set("Cache-Control", "no-store")
	}
	if r.Method != "GET" && r.Method != "HEAD" {
		origin := r.Header.Get("Origin")
		if origin != "" && !a.originAllowed(r, origin) {
			fail(w, 403, "请求来源不被允许")
			return
		}
		importID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/backups/recovery-imports/"), "/upload")
		isRecoveryUpload := r.URL.Path == "/api/backups/recovery-imports/"+importID+"/upload" && ValidID(importID)
		isUpload := r.Method == "POST" && (isRecoveryUpload || (strings.HasPrefix(r.URL.Path, "/api/sites/") && strings.HasSuffix(r.URL.Path, "/files/upload")) || (strings.HasPrefix(r.URL.Path, "/api/databases/imports/") && strings.HasSuffix(r.URL.Path, "/upload")) || (strings.HasPrefix(r.URL.Path, "/api/mariadb/databases/") && strings.HasSuffix(r.URL.Path, "/import"))) && strings.HasPrefix(r.Header.Get("Content-Type"), "application/octet-stream")
		if !isUpload && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			fail(w, 415, "请使用 JSON 请求")
			return
		}
	}
	a.mux.ServeHTTP(w, r)
}
func send(w http.ResponseWriter, status int, x any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(x)
}
func fail(w http.ResponseWriter, status int, message string) {
	send(w, status, map[string]string{"error": message})
}
func decode(w http.ResponseWriter, r *http.Request, x any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(x); err != nil {
		fail(w, 400, "请求格式错误或字段不被支持")
		return false
	}
	if err := d.Decode(&struct{}{}); err != io.EOF {
		fail(w, 400, "请求必须只包含一个 JSON 对象")
		return false
	}
	return true
}
func (a *Server) originAllowed(r *http.Request, origin string) bool {
	if access := publicHTTPFromRequest(r); access.origin != "" {
		return access.origin == origin
	}
	for _, allowed := range strings.Split(a.Config.Origin, ",") {
		if strings.TrimSpace(allowed) == origin {
			return true
		}
	}
	u, e := url.Parse(origin)
	if e != nil || u.Host != r.Host {
		return false
	}
	if u.Scheme == "https" {
		return r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
	}
	if u.Scheme != "http" || r.Header.Get("X-Panel-Connection") != "" ||
		r.Header.Get("Forwarded") != "" || r.Header.Get("X-Forwarded-For") != "" ||
		r.Header.Get("X-Forwarded-Host") != "" || r.Header.Get("X-Forwarded-Proto") != "" {
		return false
	}
	// SSH forwarding can use a different local port than the backend listener.
	peer, peerErr := netip.ParseAddrPort(r.RemoteAddr)
	host, hostErr := netip.ParseAddr(u.Hostname())
	return peerErr == nil && peer.Addr().Unmap().IsLoopback() &&
		hostErr == nil && host.Unmap().IsLoopback()
}
func (a *Server) cookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	secure := r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
	name, path := a.sessionCookieName(), "/"
	if access := publicHTTPFromRequest(r); access.origin != "" {
		name, path = name+"_http", access.path
	}
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: path, HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode, MaxAge: maxAge})
}
func (a *Server) allowed(r *http.Request) bool {
	return a.allowedScope(r, "login")
}
func (a *Server) allowedScope(r *http.Request, scope string) bool {
	ip := scope + ":" + clientRemoteIP(r)
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-time.Minute)
	if scope == "login" {
		first := 0
		for first < len(a.loginAdmissions) && !a.loginAdmissions[first].After(cutoff) {
			first++
		}
		a.loginAdmissions = a.loginAdmissions[:copy(a.loginAdmissions, a.loginAdmissions[first:])]
		if len(a.loginAdmissions) >= 120 {
			return false
		}
	}
	for k, ts := range a.attempts {
		if len(ts) == 0 || !ts[len(ts)-1].After(cutoff) {
			delete(a.attempts, k)
		}
	}
	if _, known := a.attempts[ip]; !known && len(a.attempts) >= 1024 {
		return false
	}
	recent := a.attempts[ip][:0]
	for _, t := range a.attempts[ip] {
		if t.After(cutoff) {
			recent = append(recent, t)
		}
	}
	if len(recent) >= 8 {
		return false
	}
	a.attempts[ip] = append(recent, now)
	if scope == "login" {
		a.loginAdmissions = append(a.loginAdmissions, now)
	}
	return true
}
func (a *Server) initialize(w http.ResponseWriter, r *http.Request) {
	if !a.allowed(r) {
		fail(w, 429, "请求过于频繁，请稍后再试")
		return
	}
	var v struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Token    string `json:"token"`
	}
	if !decode(w, r, &v) {
		return
	}
	if a.Store.UserCount() > 0 {
		fail(w, 409, "面板已初始化")
		return
	}
	if a.bootstrap == "" || subtle.ConstantTimeCompare([]byte(v.Token), []byte(a.bootstrap)) != 1 {
		fail(w, 403, "初始化令牌无效")
		return
	}
	if !regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]{2,31}$`).MatchString(v.Username) || len(v.Password) < 12 || len(v.Password) > 72 {
		fail(w, 400, "用户名需为 3–32 位字母/数字；密码需为 12–72 字节")
		return
	}
	h, err := bcrypt.GenerateFromPassword([]byte(v.Password), 12)
	if err != nil {
		fail(w, 500, "初始化失败")
		return
	}
	tx, err := a.Store.DB.Begin()
	if err != nil {
		fail(w, 500, "数据库暂不可用")
		return
	}
	defer tx.Rollback()
	var count int
	if err = tx.QueryRow(`SELECT count(*) FROM users`).Scan(&count); err != nil || count > 0 {
		fail(w, 409, "面板已初始化")
		return
	}
	if _, err = tx.Exec(`INSERT INTO users(id,username,password_hash,created_at) VALUES(?,?,?,?)`, ID(), v.Username, h, Now()); err != nil {
		fail(w, 500, "保存管理员失败")
		return
	}
	if _, err = tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,'auth.initialize','panel','success',?)`, v.Username, Now()); err != nil {
		fail(w, 500, "保存审计失败")
		return
	}
	if err = tx.Commit(); err != nil {
		fail(w, 500, "初始化失败")
		return
	}
	_ = os.Remove(filepath.Join(a.Config.DataDir, "bootstrap-token"))
	send(w, 201, map[string]bool{"ok": true})
}
func (a *Server) login(w http.ResponseWriter, r *http.Request) {
	if !a.allowed(r) {
		w.Header().Set("Retry-After", "60")
		fail(w, http.StatusTooManyRequests, "登录过于频繁，请稍后再试")
		return
	}
	var v struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if !decode(w, r, &v) {
		return
	}
	select {
	case a.loginProofs <- struct{}{}:
		defer func() { <-a.loginProofs }()
	default:
		w.Header().Set("Retry-After", "1")
		fail(w, http.StatusTooManyRequests, "登录验证繁忙，请稍后再试")
		return
	}
	session, e := a.Store.authenticateAccount(v.Username, v.Password, v.Code, a.accountSecretKey, time.Now(), publicHTTPFromRequest(r).tokenPrefix)
	if e != nil {
		if errors.Is(e, errCredentials) {
			_ = a.Store.RecordLoginEvent(v.Username, clientRemoteIP(r), "denied")
			fail(w, 401, e.Error())
		} else {
			fail(w, 500, "登录暂不可用")
		}
		return
	}
	_ = a.Store.RecordLoginEvent(session.Username, clientRemoteIP(r), "success")
	a.cookie(w, r, session.Token, 43200)
	send(w, 200, session)
}
func (a *Server) authorize(next func(http.ResponseWriter, *http.Request, identity)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, legacy, err := a.sessionCookie(r)
		if err != nil {
			fail(w, 401, "请先登录")
			return
		}
		var u identity
		now := time.Now()
		tokenHash := Hash(c.Value)
		u, err = a.Store.sessionIdentity(tokenHash, now)
		if err != nil {
			fail(w, 401, "会话已失效，请重新登录")
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(u.CSRF)) != 1 {
			fail(w, 403, "安全校验失败，请刷新页面")
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			if err = a.Store.touchSession(tokenHash, now); err != nil {
				fail(w, 401, "会话已失效，请重新登录")
				return
			}
		}
		if !a.appRoleAllowed(u, r) {
			fail(w, 403, "当前角色不允许访问该资源")
			return
		}
		if legacy && !(r.Method == http.MethodPost && r.URL.Path == "/api/logout") {
			a.migrateSessionCookie(w, r, c)
		}
		next(w, r, u)
	}
}
func (a *Server) createSite(w http.ResponseWriter, r *http.Request, u identity) {
	var v struct {
		Name         string       `json:"name"`
		Slug         string       `json:"slug"`
		Domain       string       `json:"domain"`
		PHPVersionID string       `json:"php_version_id"`
		PHPSettings  *PHPSettings `json:"php_settings"`
	}
	if !decode(w, r, &v) {
		return
	}
	key := r.Header.Get("Idempotency-Key")
	if !a.checkPHPSlowLogChange(w, u, nil, v.PHPSettings) {
		return
	}
	if len(key) > 128 {
		fail(w, 400, "幂等键过长")
		return
	}
	if id, err := a.Store.registeredSiteCreation(strings.TrimSpace(v.Name), v.Slug, v.Domain, key, u.Username, v.PHPVersionID, v.PHPSettings); err != nil {
		fail(w, 409, err.Error())
		return
	} else if id != "" {
		send(w, 202, map[string]string{"job_id": id})
		return
	}
	if err := a.checkWAFWebCreation(r.Context()); err != nil {
		fail(w, 409, err.Error())
		return
	}
	id, err := a.Store.CreateSiteAtDomainWithPHPSettings(strings.TrimSpace(v.Name), v.Slug, v.Domain, key, u.Username, v.PHPVersionID, v.PHPSettings)
	if err != nil {
		fail(w, 409, err.Error())
		return
	}
	send(w, 202, map[string]string{"job_id": id})
}
func (a *Server) siteAction(w http.ResponseWriter, r *http.Request, u identity) {
	act := r.PathValue("action")
	if act != "enable" && act != "disable" {
		fail(w, 404, "操作不存在")
		return
	}
	id, err := a.Store.queueSiteAction(r.PathValue("id"), act+"_site", u.Username, u.ID)
	if errors.Is(err, errSiteProxyAdminRequired) {
		fail(w, http.StatusForbidden, err.Error())
		return
	}
	if err != nil {
		fail(w, 409, err.Error())
		return
	}
	send(w, 202, map[string]string{"job_id": id})
}
func (a *Server) siteConfig(w http.ResponseWriter, r *http.Request, u identity) {
	site, err := a.Store.Site(r.PathValue("id"))
	if err != nil {
		fail(w, 404, "站点不存在")
		return
	}
	var result map[string]any
	if err = a.Executor.Call(r.Context(), "POST", "/v1/sites/config", map[string]string{"id": site.ID}, &result); err != nil {
		fail(w, 503, err.Error())
		return
	}
	send(w, 200, result)
}
func (a *Server) overview(w http.ResponseWriter, r *http.Request, u identity) {
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	var result map[string]any
	if err := a.Executor.Call(ctx, "GET", "/v1/overview", nil, &result); err != nil {
		fail(w, 503, err.Error())
		return
	}
	sites, err := a.Store.Sites()
	if err != nil {
		fail(w, 500, "读取站点失败")
		return
	}
	counts := siteRuntimeCounts(a.siteRuntimeViews(r.Context(), a.scopeSites(u, sites)))
	for key, q := range map[string]string{"pending_jobs": "SELECT count(*) FROM jobs WHERE state IN ('queued','running')", "attention_jobs": "SELECT count(*) FROM jobs WHERE state IN ('failed','needs_attention')"} {
		var n int
		_ = a.Store.DB.QueryRow(q).Scan(&n)
		counts[key] = n
	}
	var runtimePending, runtimeAttention int
	_ = a.Store.DB.QueryRow(`SELECT count(*) FROM runtime_jobs WHERE state IN ('queued','running')`).Scan(&runtimePending)
	_ = a.Store.DB.QueryRow(`SELECT count(*) FROM runtime_jobs WHERE state IN ('failed','needs_attention')`).Scan(&runtimeAttention)
	var databasePending, databaseAttention int
	_ = a.Store.DB.QueryRow(`SELECT count(*) FROM mysql_jobs WHERE state IN ('queued','running')`).Scan(&databasePending)
	_ = a.Store.DB.QueryRow(`SELECT count(*) FROM mysql_jobs WHERE state IN ('failed','needs_attention')`).Scan(&databaseAttention)
	counts["pending_jobs"] += databasePending
	counts["attention_jobs"] += databaseAttention
	counts["pending_jobs"] += runtimePending
	counts["attention_jobs"] += runtimeAttention
	result["counts"] = counts
	send(w, 200, result)
}

var auditActorName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{2,31}$`)

func (a *Server) audit(w http.ResponseWriter, r *http.Request, u identity) {
	const pageSize = 50
	query := `SELECT id,actor,action,target,result,created_at FROM audit_logs`
	args := []any{}
	actor := ""
	if r.URL.RawQuery != "" {
		filters, err := url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(filters["actor"]) != 1 || !auditActorName.MatchString(filters.Get("actor")) ||
			len(filters["before_id"]) > 1 || len(filters) != 1 && !(len(filters) == 2 && filters.Has("before_id")) {
			fail(w, 400, "审计账户筛选无效")
			return
		}
		actor = filters.Get("actor")
		query += " WHERE actor=?"
		args = append(args, actor)
		if filters.Has("before_id") {
			value := filters.Get("before_id")
			before, err := strconv.ParseInt(value, 10, 64)
			if err != nil || before <= 0 || value != strconv.FormatInt(before, 10) {
				fail(w, 400, "审计分页位置无效")
				return
			}
			query += " AND id<?"
			args = append(args, before)
		}
	}
	limit := 200
	if actor != "" {
		limit = pageSize + 1
		w.Header().Set("Cache-Control", "no-store")
	}
	rows, err := a.Store.DB.QueryContext(r.Context(), query+" ORDER BY id DESC LIMIT ?", append(args, limit)...)
	if err != nil {
		fail(w, 500, "读取审计失败")
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	var nextBeforeID int64
	for rows.Next() {
		var id int64
		var actorName, action, target, result, created string
		if err = rows.Scan(&id, &actorName, &action, &target, &result, &created); err != nil {
			fail(w, 500, "读取审计失败")
			return
		}
		if actor != "" && len(out) == pageSize {
			nextBeforeID = out[len(out)-1]["id"].(int64)
			break
		}
		out = append(out, map[string]any{"id": id, "actor": actorName, "action": action, "target": target, "result": result, "created_at": created})
	}
	if rows.Err() != nil {
		fail(w, 500, "读取审计失败")
		return
	}
	if actor != "" {
		var next string
		if nextBeforeID > 0 {
			next = strconv.FormatInt(nextBeforeID, 10)
		}
		send(w, 200, map[string]any{"actor": actor, "entries": out, "next_before_id": next})
		return
	}
	send(w, 200, out)
}
func (a *Server) runtimes(w http.ResponseWriter, r *http.Request, u identity) {
	var actual map[string]any
	if err := a.Executor.Call(r.Context(), "GET", "/v1/runtimes", nil, &actual); err != nil {
		fail(w, 503, err.Error())
		return
	}
	if installed, ok := actual["installed"].([]any); ok {
		for _, item := range installed {
			if rt, ok := item.(map[string]any); ok && rt["id"] != "nginx-system" && rt["status"] == "installed" {
				id, _ := rt["id"].(string)
				arch, _ := rt["architecture"].(string)
				if r, ok := runtimecatalog.Find(id); ok {
					if er := a.Store.RecordObservedInstallation(r, arch); er != nil {
						fail(w, 500, "保存运行时版本清单失败")
						return
					}
				}
			}
			if rt, ok := item.(map[string]any); ok && rt["id"] == "nginx-system" {
				v, _ := rt["package_version"].(string)
				arch, _ := rt["architecture"].(string)
				if err := a.Store.RecordNginxInventory(v, arch); err != nil {
					fail(w, 500, "保存运行环境清单失败")
					return
				}
			}
		}
	}
	if id, ok := actual["active_nginx"].(string); ok {
		if er := a.Store.reconcileNginxInventory(id); er != nil {
			fail(w, 500, er.Error())
			return
		}
	}
	catalog := []map[string]any{
		{"family": "nginx", "name": "Nginx", "versions": []string{"Stable", "Mainline"}, "description": "全局网站入口 · 切换前校验全部站点与模块", "state": "available", "releases": runtimecatalog.Nginx},
		{"family": "apache", "name": "Apache", "versions": []string{"2.4 Stable"}, "description": "兼容型 Web 服务 · 独立目录安装，不占用 Nginx 全局入口", "state": "available", "releases": runtimecatalog.ApacheReleaseChoices()},
		{"family": "mysql", "name": "MySQL", "versions": []string{"8.0", "8.4"}, "description": "独立实例与数据目录 · 8.4 LTS 优先，8.0 用于兼容迁移", "state": "available", "releases": runtimecatalog.MySQL()},
	}
	if releases := runtimecatalog.MariaDB(); len(releases) > 0 {
		catalog = append(catalog, map[string]any{"family": "mariadb", "name": "MariaDB", "versions": []string{"11.4 LTS", "11.8 LTS"}, "description": "MySQL 兼容数据库 · 两个 LTS 精确版本独立安装", "state": "available", "releases": releases})
	}
	catalog = append(catalog,
		map[string]any{"family": "redis", "name": "Redis", "versions": []string{"7.4", "8.2"}, "description": "多版本缓存服务 · 独立目录安装并启用 TLS 构建", "state": "available", "releases": runtimecatalog.Redis},
		map[string]any{"family": "docker", "name": "Docker", "versions": []string{"26", "29"}, "description": "容器、镜像与 Compose 项目 · 使用当前 Debian 的固定签名软件包", "state": func() string {
			if runtimecatalog.DockerAvailableOn(runtimecatalog.HostPlatform()) {
				return "available"
			}
			return "unavailable"
		}(), "releases": runtimecatalog.DockerReleaseOn(runtimecatalog.HostPlatform())},
		map[string]any{"family": "php", "name": "PHP", "versions": []string{"8.2", "8.3", "8.4", "8.5"}, "description": "多个 PHP-FPM 版本共存 · 每站独立绑定版本与扩展", "state": "available", "releases": runtimecatalog.PHPReleaseChoices()},
		map[string]any{"family": "node", "name": "Node.js", "versions": []string{"22 LTS", "24 LTS"}, "description": "官方 LTS 二进制 · node 与 npm 随版本共存", "state": "available", "releases": runtimecatalog.Node()},
	)
	actual["catalog"] = catalog
	send(w, 200, actual)
}

func (a *Server) installRuntime(w http.ResponseWriter, r *http.Request, u identity) {
	var in struct {
		ReleaseID string `json:"release_id"`
	}
	if !decode(w, r, &in) {
		return
	}
	id, e := a.Store.QueueInstall(in.ReleaseID, r.Header.Get("Idempotency-Key"), u.Username)
	if e != nil {
		fail(w, 409, e.Error())
		return
	}
	send(w, 202, map[string]string{"job_id": id})
}
func (a *Server) installRuntimeBundle(w http.ResponseWriter, r *http.Request, u identity) {
	var in struct {
		ReleaseIDs []string `json:"release_ids"`
	}
	if !decode(w, r, &in) {
		return
	}
	result, e := a.Store.QueueInstallBundle(in.ReleaseIDs, r.Header.Get("Idempotency-Key"), u.Username)
	if e != nil {
		fail(w, 409, e.Error())
		return
	}
	send(w, 202, result)
}
func (a *Server) switchPHP(w http.ResponseWriter, r *http.Request, u identity) {
	var in struct {
		ReleaseID                *string `json:"release_id"`
		ExpectedReleaseID        *string `json:"expected_release_id"`
		ExpectedSettingsRevision *int64  `json:"expected_settings_revision"`
		ExpectedConfigSHA        string  `json:"expected_config_sha"`
	}
	if !decode(w, r, &in) {
		return
	}
	release := ""
	if in.ReleaseID != nil {
		release = *in.ReleaseID
	}
	var expected *sitePHPBinding
	if in.ExpectedReleaseID != nil || in.ExpectedSettingsRevision != nil {
		if in.ReleaseID == nil || in.ExpectedReleaseID == nil || in.ExpectedSettingsRevision == nil || *in.ExpectedSettingsRevision < 0 {
			fail(w, 400, "请提供目标 PHP 版本和完整的站点环境")
			return
		}
		expected = &sitePHPBinding{ReleaseID: *in.ExpectedReleaseID, SettingsRevision: *in.ExpectedSettingsRevision}
	}
	id, e := a.Store.queuePHPRequest(r.PathValue("id"), release, u.Username, r.Header.Get("Idempotency-Key"), expected, in.ExpectedConfigSHA)
	if e != nil {
		fail(w, 409, e.Error())
		return
	}
	send(w, 202, map[string]string{"job_id": id})
}
