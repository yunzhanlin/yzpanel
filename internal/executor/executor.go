package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

type Command func(context.Context, string, ...string) (string, error)
type InputCommand func(context.Context, []byte, string, ...string) (string, error)
type TimedCommand func(context.Context, time.Duration, string, ...string) (string, error)
type phpBindingRecoveryError struct{ error }
type Config struct {
	SitesDir, ConfDir, StateDir, NginxBin, TerminalSocket, RootTerminalSocket, ApacheSiteConfig string
	SecurityDir, NginxConf, SystemRoot                                                          string
	Run                                                                                         Command
	Inspect                                                                                     Command
	RunWait                                                                                     TimedCommand
	RunInput                                                                                    InputCommand
}
type Service struct {
	recoveryAccessVerifier      func(context.Context, core.PanelAccess) error // Set only by the independently owned root recovery worker.
	fileTransactionApplication  string                                        // Fixed internal file transaction adapter; never populated from requests.
	wafMaintenanceStarted       bool
	Config                      Config
	mu                          sync.Mutex
	sshPreviewMu                sync.Mutex
	siteMutationAdmissionMu     sync.Mutex
	monitorProcessSampleMu      sync.Mutex
	monitorProcessInFlight      *monitorProcessFlight
	terminal                    *terminalManager
	phpWorkerQueueMu            sync.Mutex
	phpWorkerQueueStarted       bool
	phpWorkerQueueWake          chan struct{}
	phpAcceptWakeMu             sync.Mutex
	phpAcceptWakeStarted        bool
	phpAcceptWakePolicyMu       sync.Mutex // Serializes wake evidence across idle scans and locked readiness.
	phpAcceptWakePolicies       map[string]*phpAcceptWakePolicy
	siteApplyQueueMu            sync.Mutex
	siteApplyQueueStarted       bool
	siteApplyQueueWake          chan struct{}
	moduleAutoBlocked           map[string]bool // Guarded by mu; persistence failures stop automatic writes.
	fileMonitorScheduleCursor   string          // Guarded by mu; next scheduled batch advances past this path.
	statisticsArchiveScanCursor map[string]int  // Guarded by mu; bounded scheduling only, never history authority.
	moduleWorkers               workerLifecycle
	integrityKernelRunning      sync.Map
	integrityKernelWake         chan struct{}
	moduleWatchWake             chan struct{}
	moduleWatchStatus           map[string]moduleRealtimeStatus // Guarded by mu; runtime status is never a persisted promise.
	idsOperationMu              sync.Mutex
	idsOperationStarted         bool
	idsOperationWake            chan struct{}
	idsOperationError           error
	diskHostMu                  sync.Mutex
	balanceStats balanceCollector
 lbHealthStatusMu            sync.Mutex
	lbHealthWorkerError         string
	lbHealthWorkerCheckedAt     string
	geoCache                    statisticsGeoCache
}

type moduleRealtimeStatus struct {
	State       string `json:"state"`
	Directories int    `json:"directories"`
	Overflows   uint64 `json:"overflows"`
	Error       string `json:"error,omitempty"`
	UpdatedAt   string `json:"updated_at"`
}

func New(c Config) *Service {
	// Custom command fixtures never silently fall through to a host mutation.
	if c.RunInput == nil {
		if c.Run == nil {
			c.RunInput = runIntrusionNftInput
		} else {
			c.RunInput = func(context.Context, []byte, string, ...string) (string, error) {
				return "", errors.New("custom command runner has no explicit input adapter")
			}
		}
	}

	if c.Inspect == nil {
		if c.Run == nil {
			c.Inspect = RunInspectionCommand
		} else {
			c.Inspect = c.Run
		}
	}
	if c.ApacheSiteConfig == "" {
		c.ApacheSiteConfig = "/etc/panel/apache/httpd.conf"
	}
	if c.RunWait == nil {
		if c.Run == nil {
			c.RunWait = RunCommandWithTimeout
		} else {
			command := c.Run
			c.RunWait = func(ctx context.Context, wait time.Duration, name string, args ...string) (string, error) {
				bounded, cancel := context.WithTimeout(ctx, wait)
				defer cancel()
				return command(bounded, name, args...)
			}
		}
	}
	if c.Run == nil {
		c.Run = RunCommand
	}
	if c.SecurityDir == "" {
		c.SecurityDir = "/etc/panel/security-apps"
	}
	if c.NginxConf == "" {
		c.NginxConf = "/etc/nginx/nginx.conf"
	}
	if c.SystemRoot == "" {
		c.SystemRoot = "/"
	}
	return &Service{Config: c, terminal: newTerminalManager("panel-task")}
}

// Protection inspection must fail on truncation. A 100-rule nft JSON document
// can exceed the ordinary command buffer even though the configuration is valid.
func RunInspectionCommand(ctx context.Context, name string, args ...string) (string, error) {
	bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(bounded, name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	out := &boundedBuffer{max: 256 * 1024}
	cmd.Stdout = out
	cmd.Stderr = out
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	if out.truncated {
		return "", errors.New("保护状态输出超过完整核对上限")
	}
	if err != nil {
		return out.String(), fmt.Errorf("%s: %w: %s", filepath.Base(name), err, out.String())
	}
	return out.String(), nil
}

type boundedBuffer struct {
	bytes.Buffer
	max       int
	truncated bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if n > b.max-b.Len() {
		b.truncated = true
	}
	if b.Len() < b.max {
		keep := b.max - b.Len()
		if keep > n {
			keep = n
		}
		_, _ = b.Buffer.Write(p[:keep])
	}
	return n, nil
}

// os/exec copies pipes with io.Copy, which otherwise selects the promoted
// bytes.Buffer.ReadFrom and bypasses Write's bound. Expose only io.Writer to
// that copy so excess data is drained without retaining it in memory.
func (b *boundedBuffer) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(struct{ io.Writer }{b}, r)
}

func (b *boundedBuffer) WriteString(s string) (int, error) {
	return b.Write([]byte(s))
}
func RunCommand(ctx context.Context, name string, args ...string) (string, error) {
	return RunCommandWithTimeout(ctx, 20*time.Second, name, args...)
}
func RunCommandWithTimeout(ctx context.Context, wait time.Duration, name string, args ...string) (string, error) {
	c, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	cmd := exec.CommandContext(c, name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	out := &boundedBuffer{max: 32 * 1024}
	cmd.Stdout = out
	cmd.Stderr = out
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	if err != nil {
		return out.String(), fmt.Errorf("%s: %w: %s", filepath.Base(name), err, out.String())
	}
	return out.String(), nil
}
func runCommandInput(ctx context.Context, input []byte, name string, args ...string) (string, error) {
	c, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(input)
	out := &boundedBuffer{max: 32 * 1024}
	cmd.Stdout = out
	cmd.Stderr = out
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%s: %w: %s", filepath.Base(name), err, out.String())
	}
	if out.truncated {
		return "", errors.New("命令输出超出限制")
	}
	return out.String(), nil
}
func atomicWrite(path string, b []byte, mode os.FileMode) error {
	owner, err := existingFileOwner(path)
	if err != nil {
		return err
	}
	return atomicWriteWithOwner(path, b, mode, owner)
}
func ordinary(path string, dir bool) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 || st.IsDir() != dir || (!dir && !st.Mode().IsRegular()) {
		return fmt.Errorf("受管路径类型异常: %s", path)
	}
	return nil
}
func (s *Service) Apply(ctx context.Context, in core.ApplyRequest) (result core.ApplyResult, retErr error) {
	return s.applySite(ctx, in, false)
}

// Offline recovery has already published authenticated public data. Do not
// manufacture a welcome page or upgrade a file from that backup during apply.
func (s *Service) applySite(ctx context.Context, in core.ApplyRequest, preservePublic bool) (result core.ApplyResult, retErr error) {
	if in.Operation != "" {
		return core.ApplyResult{Restored: true}, errors.New("操作类型不能通过网站应用入口执行")
	}
	// Observe an existing Apache transaction before reading candidate site
	// metadata; unrelated or malformed candidate data cannot hide this owner.
	if err := s.apacheNativeBodyNoPending(); err != nil {
		return core.ApplyResult{Restored: true}, err
	}
	if e := s.siteApplyGuard(in.Site.ID, in.AttemptID); e != nil {
		return core.ApplyResult{}, e
	}
	// A long PHP stop holds the lifecycle lock. Reject a new site mutation
	// before HTTP deadlines expire, and never start writing after cancellation.
	if e := s.phpWorkerMutationBusy(); e != nil {
		return core.ApplyResult{Restored: true}, e
	}
	unlockWeb, e := s.lockSiteWebMutation(ctx)
	if e != nil {
		return core.ApplyResult{Restored: true}, e
	}
	defer unlockWeb()
	finishWAF, wafErr := s.lockWAFSiteMutationContext(ctx)
	if wafErr != nil {
		return core.ApplyResult{Restored: true}, wafErr
	}
	defer finishWAF()
	for !s.mu.TryLock() {
		select {
		case <-ctx.Done():
			return core.ApplyResult{Restored: true}, ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
	defer s.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return core.ApplyResult{Restored: true}, e
	}
	unlock, lockErr := s.lockRuntimeUse()
	if lockErr != nil {
		return core.ApplyResult{}, lockErr
	}
	defer unlock()
	result = core.ApplyResult{Steps: []core.Step{}, Restored: true}
	add := func(m string) { result.Steps = append(result.Steps, core.Step{Time: core.Now(), Message: m}) }
	if !core.ValidID(in.Site.ID) || !core.ValidID(in.JobID) || core.ValidateSite(in.Site.Name, in.Site.Slug) != nil || !core.ValidDomain(in.Site.Domain) {
		return result, errors.New("站点标识或主域名无效")
	}
	for _, p := range []string{s.Config.SitesDir, s.Config.ConfDir, s.Config.StateDir} {
		if err := ordinary(p, true); err != nil {
			return result, err
		}
	}
	in.Site.Settings = core.DefaultSiteSettings(in.Site.Settings)
	if err := core.ValidateSiteSettings(in.Site.Settings, in.Site.Domain, in.Site.PHPVersionID); err != nil {
		return result, err
	}
	if in.Enabled && in.Site.Settings.Mode == "proxy" && in.Site.Settings.LoadBalanceDomain == "" {
		if err := core.ValidateSiteProxyUpstream(in.Site.Settings.ProxyURL); err != nil {
			return result, err
		}
	}
	if err := s.checkPHPWorkerSiteChange(in); err != nil {
		return result, err
	}
	siteFilesUnlock := s.lockSiteWorkerFiles(in.Site.ID)
	defer siteFilesUnlock()
	if in.Enabled && in.Site.Settings.TLS != nil {
		cert, e := LoadCertificate(in.Site.Settings.TLS.CertificateID)
		if e != nil {
			return result, e
		}
		if e = cert.ValidateDomains(in.Site.Domain, in.Site.Settings.Domains, time.Now()); e != nil {
			return result, e
		}
	}
	upstream, balanceErr := s.siteLoadBalanceUpstream(ctx, in.Site, in.Enabled)
	if balanceErr != nil {
		return result, balanceErr
	}
	if err := s.checkDomainOwners(in.Site); err != nil {
		return result, err
	}
	var bindingConfig string
	if in.PreviousBindingSite != nil && (in.ExpectedConfigSHA == "" || in.ExpectedCandidateSHA == "") {
		return result, errors.New("网站分流变更需要当前和候选配置摘要")
	}
	if in.ExpectedConfigSHA != "" {
		cfg := filepath.Join(s.Config.ConfDir, in.Site.ID+".conf")
		old, err := readPHPSwitchConfig(cfg)
		if err != nil {
			return result, err
		}
		if core.Hash(string(old)) != in.ExpectedConfigSHA {
			return result, errors.New("实际 Nginx 配置已发生变化，请重新预览")
		}
		if in.PreviousBindingSite != nil {
			bindingConfig, err = s.siteBindingCandidate(in, string(old), upstream)
			if err != nil {
				return result, err
			}
			if core.Hash(bindingConfig+"\x00"+upstream) != in.ExpectedCandidateSHA {
				return result, errors.New("候选分流配置已变化，请重新预览")
			}
		}
	}
	if in.PhpMyAdminMove != nil {
		if err := verifyPhpMyAdminPortalMove(ctx, in); err != nil {
			return result, err
		}
		add("已核对目标 phpMyAdmin 的 PHP 环境、登录页和数据库连接")
	}
	add("校验站点标识、目录归属与期望状态")
	transition, transitionErr := s.beginSiteWorkerTransition(ctx, in, add)
	if transition != nil {
		defer func() {
			if e := transition.finish(retErr == nil, &result); e != nil {
				retErr = errors.Join(retErr, e)
				if !result.Restored {
					result.Status = "needs_attention"
				}
			}
		}()
	}
	if transitionErr != nil {
		return result, transitionErr
	}
	phpPlan, planErr := s.phpSwitchPreservationPlan(in)
	if planErr != nil {
		return result, planErr
	}
	dir := filepath.Join(s.Config.SitesDir, in.Site.ID)
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		if !in.Enabled {
			return result, errors.New("站点目录不存在，无法停用")
		}
		if err = os.Mkdir(dir, 0755); err != nil {
			return result, err
		}
	} else if err != nil {
		return result, err
	}
	if err := ordinary(dir, true); err != nil {
		return result, err
	}
	marker := filepath.Join(dir, ".panel-site.json")
	expected := map[string]string{"id": in.Site.ID, "domain": in.Site.Domain}
	if old, err := os.ReadFile(marker); err == nil {
		var found map[string]string
		if json.Unmarshal(old, &found) != nil || found["id"] != in.Site.ID || found["domain"] != in.Site.Domain {
			return result, errors.New("站点目录归属不匹配")
		}
	} else if errors.Is(err, os.ErrNotExist) {
		entries, er := os.ReadDir(dir)
		if er != nil || len(entries) > 0 {
			return result, errors.New("拒绝接管非空未知目录")
		}
		b, _ := json.Marshal(expected)
		if err = atomicWrite(marker, b, 0600); err != nil {
			return result, err
		}
	} else {
		return result, err
	}
	// Public static content must remain traversable despite the service umask.
	if err := os.Chmod(dir, 0755); err != nil {
		return result, err
	}
	public := filepath.Join(dir, "public")
	if _, er := os.Lstat(public); errors.Is(er, os.ErrNotExist) {
		if preservePublic {
			return result, errors.New("恢复的网站 public 目录尚未发布")
		}
		if er = os.Mkdir(public, 0755); er != nil {
			return result, er
		}
		if er = os.Chmod(public, 0755); er != nil {
			return result, er
		}
	}
	if err := ordinary(public, true); err != nil {
		return result, err
	}
	index := filepath.Join(public, "index.html")
	if _, err := os.Lstat(index); errors.Is(err, os.ErrNotExist) && !preservePublic {
		var body bytes.Buffer
		// Preserve the previous static homepage when adopting the public subdirectory.
		if old, er := os.ReadFile(filepath.Join(dir, "index.html")); er == nil {
			body.Write(old)
		} else if err = welcome.Execute(&body, in.Site); err != nil {
			return result, err
		}
		if err = atomicWrite(index, body.Bytes(), 0644); err != nil {
			return result, err
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return result, err
	} else if err == nil {
		if err = ordinary(index, false); err != nil {
			return result, err
		}
	}
	if in.Site.PHPVersionID != "" && !preservePublic {
		phpIndex := filepath.Join(public, "index.php")
		var body bytes.Buffer
		if er := welcome.Execute(&body, in.Site); er != nil {
			return result, er
		}
		existing, er := os.ReadFile(phpIndex)
		// Upgrade only our exact original welcome template; never replace app code.
		if (errors.Is(er, os.ErrNotExist) && in.Site.Status == "provisioning") || (er == nil && string(existing) == body.String()) {
			content := strings.Replace(body.String(), "</main>", `<p data-php-runtime="<?php echo PHP_VERSION; ?>">实际运行 PHP <?php echo PHP_VERSION; ?></p></main>`, 1)
			if er = atomicWrite(phpIndex, []byte(content), 0644); er != nil {
				return result, er
			}
		}
	}

	documentRoot, rootErr := websiteRoot(in.Site, public)
	if rootErr != nil {
		return result, rootErr
	}
	add("核对并准备站点目录与默认首页")
	finishPHP, socket, phpErr := s.preparePHP(ctx, in.Site, dir, add)
	if phpErr != nil {
		var recovery phpBindingRecoveryError
		if errors.As(phpErr, &recovery) {
			result.Restored = false
			result.Status = "needs_attention"
		}
		return result, phpErr
	}
	committed := false
	defer func() {
		if !committed {
			if e := finishPHP(false); e != nil {
				result.Restored = false
				result.Status = "needs_attention"
				retErr = errors.Join(retErr, fmt.Errorf("PHP 池或绑定回退未完成: %w", e))
			}
		}
	}()
	probeID := core.ID()
	if core.ValidID(in.AttemptID) {
		probeID = in.AttemptID
	}
	probeName := "panel-check-" + probeID + ".php"
	probe := filepath.Join(documentRoot, probeName)
	if in.Site.PHPVersionID != "" {
		probeRoot, err := os.OpenRoot(public)
		if err != nil {
			return result, err
		}
		defer probeRoot.Close()
		rel := filepath.Join(in.Site.Settings.DocumentRoot, probeName)
		file, err := probeRoot.OpenFile(rel, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
		if err != nil {
			return result, err
		}
		defer probeRoot.Remove(rel)
		_, err = file.WriteString(phpProbeScript(in.Site))
		if err == nil {
			err = file.Chmod(0644)
		}
		ce := file.Close()
		if err != nil {
			return result, err
		}
		if ce != nil {
			return result, ce
		}
		if err := fastCGIProbe(ctx, socket, probe, phpProbeExpected(in.Site)); err != nil {
			return result, fmt.Errorf("候选 PHP 进程验证失败，原站点配置未切换: %w", err)
		}
		add("通过候选 FPM Socket 执行 PHP，确认版本 " + phpVersion(in.Site.PHPVersionID))
	}
	configPath := filepath.Join(s.Config.ConfDir, in.Site.ID+".conf")
	old, readErr := os.ReadFile(configPath)
	hadOld := readErr == nil
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return result, readErr
	}
	if hadOld {
		if err := ordinary(configPath, false); err != nil {
			return result, err
		}
	}
	if in.ExpectedConfigSHA != "" && core.Hash(string(old)) != in.ExpectedConfigSHA {
		return result, errors.New("保存期间实际 Nginx 配置已变化，请重新预览")
	}
	content, renderErr := renderSiteConfigWithUpstream(in.Site, public, upstream)
	if phpPlan != nil {
		if !hadOld || string(old) != phpPlan.original {
			return result, errors.New("PHP 切换期间实际 Nginx 配置已变化，未覆盖原配置")
		}
		content, renderErr = phpPlan.candidate, nil
	}
	if !in.Enabled {
		content, renderErr = disabledSiteConfig(in.Site), nil
	}
	if renderErr != nil {
		return result, renderErr
	}
	if bindingConfig != "" {
		content = bindingConfig
	} else if in.Enabled && phpPlan == nil {
		content, renderErr = s.preserveWAFBodySiteConfig(content, in.Site.ID)
		if renderErr != nil {
			return result, renderErr
		}
	}
	backupDir := filepath.Join(s.Config.StateDir, "backups")
	if err := os.MkdirAll(backupDir, 0700); err != nil {
		return result, err
	}
	if hadOld {
		if err := atomicWrite(filepath.Join(backupDir, in.JobID+".conf"), old, 0600); err != nil {
			return result, err
		}
	}
	rollback := func() error {
		if hadOld {
			return atomicWrite(configPath, old, 0644)
		}
		err := os.Remove(configPath)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if err := atomicWrite(configPath, []byte(content), 0644); err != nil {
		return result, err
	}
	result.Restored = false
	apacheSites := in.Sites
	if len(apacheSites) == 0 {
		candidate := in.Site
		if !in.Enabled {
			candidate.Status = "stopped"
		} else {
			candidate.Status = "running"
		}
		apacheSites = []core.Site{candidate}
	}
	apacheRollback, err := s.applyApacheSites(ctx, apacheSites, add)
	if err != nil {
		if re := rollback(); re == nil && !strings.Contains(err.Error(), "恢复失败") {
			result.Restored = true
		}
		return result, err
	}
	apacheCommitted := false
	restoreAttempted := false
	defer func() {
		if !apacheCommitted && !restoreAttempted && apacheRollback != nil {
			_ = apacheRollback()
		}
	}()
	restoreApplied := func(reload bool) (error, error) {
		restoreAttempted = true
		nginxRestore := rollback()
		var reloadErr error
		if reload {
			_, reloadErr = s.Config.Run(context.Background(), "/usr/bin/systemctl", "reload", "nginx")
		}
		apacheRestore := apacheRollback()
		result.Restored = nginxRestore == nil && reloadErr == nil && apacheRestore == nil
		return errors.Join(nginxRestore, apacheRestore), reloadErr
	}
	nginxBin, err := s.nginxBinary()
	if err != nil {
		_, _ = restoreApplied(false)
		return result, err
	}
	if _, err := s.Config.Run(ctx, nginxBin, "-t"); err != nil {
		if re, _ := restoreApplied(false); re != nil {
			return result, fmt.Errorf("配置校验失败且恢复失败: %v / %w", err, re)
		}
		return result, fmt.Errorf("配置校验失败，原配置已恢复: %w", err)
	}
	add("生成配置并通过 nginx -t 语法校验")
	if _, err := s.Config.Run(ctx, "/usr/bin/systemctl", "reload", "nginx"); err != nil {
		re, rr := restoreApplied(true)
		return result, fmt.Errorf("重载失败；配置恢复=%v，服务重载=%v: %w", re, rr, err)
	}
	add("重载 Nginx，保留旧进程处理已有连接")
	expectedCode := 200
	if !in.Enabled {
		expectedCode = 404
	}
	var healthErr error
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if in.Enabled && in.Site.Settings.TLS != nil {
		var e error
		client, e = siteHTTPSClient(in.Site, in.Site.Domain)
		if e != nil {
			_, _ = restoreApplied(true)
			return result, e
		}
	}
	defer client.CloseIdleConnections()
	healthErr = awaitSiteConfiguration(ctx, func(probeCtx context.Context) error {
		checking := in.Site
		checking.Status = "running"
		if !in.Enabled {
			checking.Status = "stopped"
		}
		if err := verifySiteIngress(probeCtx, checking, false); err != nil {
			return err
		}
		probeURL := "http://127.0.0.1:19101" + siteHealthPath(in.Site)
		if in.Enabled && in.Site.PHPVersionID != "" {
			probeURL = siteURL(in.Site, "/"+probeName)
		}
		req, _ := http.NewRequestWithContext(probeCtx, "GET", probeURL, nil)
		req.Host = in.Site.Domain
		setSiteProbeReferer(req, in.Site)
		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		if err != nil {
			return err
		}
		if resp.StatusCode != expectedCode || (in.Enabled && in.Site.PHPVersionID != "" && strings.TrimSpace(string(body)) != phpProbeExpected(in.Site)) {
			return fmt.Errorf("网站 PHP 响应未就绪（HTTP %d，期望 %d）", resp.StatusCode, expectedCode)
		}
		if in.Enabled {
			code, err := verifySiteHomepage(probeCtx, client, in.Site, false)
			if err != nil {
				return err
			}
			add(fmt.Sprintf("网站首页实际返回 HTTP %d", code))
		}
		return nil
	})
	if healthErr == nil {
		checking := in.Site
		checking.Status = "running"
		if !in.Enabled {
			checking.Status = "stopped"
		}
		healthErr = verifySiteIngress(ctx, checking, false)
	}
	if healthErr != nil {
		re, rr := restoreApplied(true)
		return result, fmt.Errorf("HTTP 验证失败；配置恢复=%v，服务重载=%v: %w", re, rr, healthErr)
	}
	add(fmt.Sprintf("使用 %s 请求本机 Nginx，确认 HTTP %d", in.Site.Domain, expectedCode))
	if transition != nil {
		if err := transition.publish(ctx); err != nil {
			return result, err
		}
		add("按网站新 PHP/参数恢复启用进程，手动停止的进程保持停止")
	}
	if err := finishPHP(true); err != nil {
		re, rr := restoreApplied(true)
		return result, fmt.Errorf("保存 PHP 绑定失败；配置恢复=%v，重载=%v: %w", re, rr, err)
	}
	committed = true
	apacheCommitted = true
	if in.Site.PHPVersionID != "" {
		add("保存站点 PHP 与 CLI 绑定，其他网站保持原版本")
	}

	result.Status = "running"
	if !in.Enabled {
		result.Status = "stopped"
	}
	b, _ := json.Marshal(result)
	if err := atomicWrite(filepath.Join(s.Config.StateDir, in.JobID+".json"), b, 0600); err != nil {
		return result, fmt.Errorf("站点已应用，但执行记录写入失败，需要核对: %w", err)
	}
	return result, nil
}
func (s *Service) Handler() http.Handler {
	m := http.NewServeMux()
	s.phpSwitchPreviewRoutes(m)
	s.platformMaintenanceRoutes(m)
	m.HandleFunc("GET /v1/health", func(w http.ResponseWriter, r *http.Request) { respond(w, 200, map[string]string{"status": "ok"}) })
	runtimeRoutes(m)
	phpExtensionRoutes(m)
	phpRuntimeInfoRoutes(m)
	s.panelUpdateRoutes(m)
	s.certificateRoutes(m)
	mysqlRoutes(m)
	s.nginxRoutes(m)
	s.apacheRuntimeRoutes(m)
	s.fileRoutes(m)
	s.systemFileRoutes(m)
	s.siteSettingsRoutes(m)
	s.siteTrafficRoutes(m)
	s.databaseMetricRoutes(m)
	s.databaseConnectionRoutes(m)
	s.siteArchiveRoutes(m)
	runtimeReferenceRoutes(m)
	s.lifecycleRoutes(m)
	s.monitorServiceRoutes(m)
	s.phpPoolDiagnosticRoutes(m)
	s.monitorProcessRoutes(m)
	s.securityRoutes(m)
	s.siteSecurityScanRoutes(m)
	s.fail2banRoutes(m)
	s.systemBackupRoutes(m)
	s.recoveryExportRoutes(m)
	s.recoveryImportRoutes(m)
	s.recoveryProgressRoutes(m)
	s.terminalRoutes(m)
	s.sftpRoutes(m)
	s.dockerRoutes(m)
	s.redisRoutes(m)
	s.mariadbRoutes(m)
	s.nodeRoutes(m)
	s.phpWorkerRoutes(m)
	s.softwareRoutes(m)
	s.appModuleRoutes(m)
	s.siteApplyOperationRoutes(m)
	m.HandleFunc("POST /v1/sites/apply", func(w http.ResponseWriter, r *http.Request) {
		var in core.ApplyRequest
		if !readJSON(w, r, &in) {
			return
		}
		result, err := s.Apply(r.Context(), in)
		if err != nil {
			respond(w, 500, map[string]any{"error": err.Error(), "steps": result.Steps, "status": result.Status, "restored": result.Restored})
			return
		}
		respond(w, 200, result)
	})
	m.HandleFunc("POST /v1/sites/config", func(w http.ResponseWriter, r *http.Request) {
		var v struct {
			ID string `json:"id"`
		}
		if !readJSON(w, r, &v) {
			return
		}
		if !core.ValidID(v.ID) {
			respond(w, 400, map[string]string{"error": "无效标识"})
			return
		}
		path := filepath.Join(s.Config.ConfDir, v.ID+".conf")
		if err := ordinary(path, false); err != nil {
			respond(w, 404, map[string]string{"error": "站点配置尚不存在"})
			return
		}
		b, err := os.ReadFile(path)
		if err != nil {
			respond(w, 500, map[string]string{"error": "读取配置失败"})
			return
		}
		respond(w, 200, map[string]string{"path": path, "content": string(b)})
	})
	m.HandleFunc("GET /v1/runtimes", func(w http.ResponseWriter, r *http.Request) {
		finishInventory, pending, err := s.lockNginxInventory(r.Context())
		if err != nil {
			respond(w, 409, map[string]string{"error": err.Error()})
			return
		}
		defer finishInventory()
		unlock, e := s.lockRuntimeUse()
		if e != nil {
			respond(w, 409, map[string]string{"error": e.Error()})
			return
		}
		defer unlock()
		version, err := s.Config.Run(r.Context(), s.Config.NginxBin, "-v")
		if err != nil {
			respond(w, 503, map[string]string{"error": "无法读取 Nginx 版本"})
			return
		}
		pkg, pkgErr := s.Config.Run(r.Context(), "/usr/bin/dpkg-query", "-W", "-f=${Version}", "nginx")
		if pkgErr != nil {
			respond(w, 503, map[string]string{"error": "无法核对 Nginx 软件包版本"})
			return
		}
		major := runtimecatalog.HostPlatform()
		debianSource := "系统软件包"
		if major != "" {
			debianSource = major + " 系统软件包"
		}
		installed := []map[string]any{{"id": "nginx-system", "family": "nginx", "version": strings.TrimSpace(version), "source": debianSource, "binary": s.Config.NginxBin, "status": "verified_base", "package_version": strings.TrimSpace(pkg), "architecture": runtime.GOARCH}}
		managed, unverifiedPHP := runtimeInventory(r.Context())
		installed = append(installed, managed...)
		active := ""
		if !pending {
			var er error
			active, er = activeNginx()
			if er != nil {
				respond(w, 503, map[string]string{"error": er.Error()})
				return
			}
		}
		retired, er := retiredInventory()
		if er != nil {
			respond(w, 409, map[string]string{"error": er.Error()})
			return
		}
		out := map[string]any{"installed": installed, "retired": retired, "nginx_selection_state": "pending"}
		if len(unverifiedPHP) != 0 {
			out["unverified_php_releases"] = unverifiedPHP
		}
		if !pending {
			out["active_nginx"] = active
			out["nginx_selection_state"] = "committed"
		}
		respond(w, 200, out)
	})
	m.HandleFunc("GET /v1/overview", func(w http.ResponseWriter, r *http.Request) {
		metrics := Snapshot()
		active, err := s.Config.Run(r.Context(), "/usr/bin/systemctl", "is-active", "nginx")
		metrics["nginx_active"] = err == nil && strings.TrimSpace(active) == "active"
		metrics["sampled_at"] = core.Now()
		respond(w, 200, metrics)
	})
	return m
}
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil {
		respond(w, 400, map[string]string{"error": "无效请求"})
		return false
	}
	if d.Decode(&struct{}{}) != io.EOF {
		respond(w, 400, map[string]string{"error": "请求必须为单个对象"})
		return false
	}
	return true
}
func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

var welcome = template.Must(template.New("welcome").Parse(`<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{{.Name}}</title><style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f3f7f6;color:#182e2b;font:16px system-ui}main{max-width:600px;padding:60px}small{color:#087f6a;letter-spacing:3px}h1{font-size:44px;line-height:1.2}p{line-height:1.8;color:#61726d}code{background:#e2eeea;padding:8px 12px;border-radius:6px}.mark{font-size:60px;color:#0f766e}</style><main><div class="mark">✓</div><small>YOUR SERVER · YOUR SPACE</small><h1>{{.Name}}</h1><p>站点已经创建。这一页由开发虚拟机中的 Nginx 实际提供。</p><p><code>{{.Domain}}</code></p><p>下一步可以在面板中查看任务、检查配置，或停用和启用这个站点。</p></main></html>`))
