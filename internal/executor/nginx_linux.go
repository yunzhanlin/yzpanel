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
	"local/panel/internal/nginxcontrol"
	"local/panel/internal/runtimecatalog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const nginxActiveFile = "/etc/panel/nginx/active.json"
const nginxSwitchDir = "/var/lib/panel-executor/nginx-switches"

type nginxSelection struct {
	ID string `json:"id"`
}
type nginxGuard struct {
	JobID string         `json:"job_id"`
	OldID string         `json:"old_id"`
	NewID string         `json:"new_id"`
	State string         `json:"state"`
	WAF   *nginxWAFGuard `json:"waf,omitempty"`
}

func nginxReleaseBinary(id string) (string, error) {
	if id == "nginx-system" {
		return "/usr/sbin/nginx", nil
	}
	r, ok := runtimecatalog.Find(id)
	if !ok || r.Family != "nginx" {
		return "", errors.New("不支持的 Nginx 版本")
	}
	if _, e := LoadRuntime(id); e != nil {
		return "", errors.New("Nginx 目标版本未完整安装")
	}
	return r.CLI(), nil
}
func activeNginx() (string, error) {
	b, e := os.ReadFile(nginxActiveFile)
	if errors.Is(e, os.ErrNotExist) {
		return "nginx-system", nil
	}
	if e != nil {
		return "", e
	}
	var st nginxSelection
	if e = json.Unmarshal(b, &st); e != nil {
		return "", e
	}
	if _, e = nginxReleaseBinary(st.ID); e != nil {
		return "", e
	}
	return st.ID, nil
}
func writeNginx(id string) error {
	if _, e := nginxReleaseBinary(id); e != nil {
		return e
	}
	if e := os.MkdirAll(filepath.Dir(nginxActiveFile), 0755); e != nil {
		return e
	}
	b, _ := json.Marshal(nginxSelection{ID: id})
	return atomicWrite(nginxActiveFile, b, 0600)
}
func (s *Service) nginxBinary() (string, error) {
	if s.Config.SitesDir != "/srv/panel/sites" {
		return s.Config.NginxBin, nil
	}
	id, e := activeNginx()
	if e != nil {
		return "", e
	}
	return nginxReleaseBinary(id)
}

func (s *Service) checkNginxConfig(ctx context.Context) (string, error) {
	if err := s.rejectWebsiteGatewayInclude(); err != nil {
		return "", err
	}
	binary, err := s.nginxBinary()
	if err != nil {
		return "", err
	}
	return s.validateNginxFile(ctx, binary, s.Config.NginxConf)
}

// Shared by website/config writers and the independent rollback process.
// Always acquire this file lock before Service.mu; never take it in the Nginx
// start/reload subprocess, which runs while its parent holds the lock.
func nginxLockContext(ctx context.Context, stateDir string) (*os.File, error) {
	if e := ownedRuntimePath(stateDir, true); e != nil {
		return nil, e
	}
	f, e := os.OpenFile(filepath.Join(stateDir, "nginx-switch.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, errors.Join(e, errors.New("共享 Web 锁不是普通文件"))
	}
	info, ok := st.Sys().(*syscall.Stat_t)
	if !ok || info.Uid != uint32(os.Geteuid()) || info.Nlink != 1 || st.Mode().Perm()&0022 != 0 {
		f.Close()
		return nil, errors.New("共享 Web 锁归属或权限异常")
	}
	for {
		if e = ctx.Err(); e != nil {
			f.Close()
			return nil, e
		}
		e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if e == nil {
			if e = ctx.Err(); e == nil {
				return f, nil
			}
			f.Close()
			return nil, e
		}
		if !errors.Is(e, syscall.EWOULDBLOCK) && !errors.Is(e, syscall.EINTR) {
			f.Close()
			return nil, e
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
}
func guardPath(id string) string { return filepath.Join(nginxSwitchDir, id+".json") }
func saveGuard(g nginxGuard) error {
	if err := validateNginxGuard(nativeWAFService(), g); err != nil {
		return err
	}
	if e := os.MkdirAll(nginxSwitchDir, 0700); e != nil {
		return e
	}
	if e := ownedRuntimePath(nginxSwitchDir, true); e != nil {
		return e
	}
	b, _ := json.Marshal(g)
	return atomicWrite(guardPath(g.JobID), b, 0600)
}
func readGuard(id string) (nginxGuard, error) {
	return readNginxGuard(nginxSwitchDir, id)
}
func readNginxGuard(dir, id string) (nginxGuard, error) {
	return readNginxGuardWithService(nativeWAFService(), dir, id)
}
func readNginxGuardWithService(s *Service, dir, id string) (nginxGuard, error) {
	var g nginxGuard
	if !core.ValidID(id) {
		return g, errors.New("invalid guard ID")
	}
	if e := ownedRuntimePath(dir, true); e != nil {
		return g, e
	}
	path := filepath.Join(dir, id+".json")
	if e := ownedRuntimePath(path, false); e != nil {
		return g, e
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if e != nil {
		return g, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || st.Size() > 16<<20 {
		return g, errors.Join(e, errors.New("Nginx 恢复记录超出限制"))
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) || owner.Nlink != 1 {
		return g, errors.New("Nginx 恢复记录所有者或链接数异常")
	}
	b, e := io.ReadAll(io.LimitReader(f, (16<<20)+1))
	if e != nil {
		return g, e
	}
	after, e := f.Stat()
	current, pathErr := os.Lstat(path)
	if e != nil || pathErr != nil || !os.SameFile(st, current) || st.Size() != after.Size() || !st.ModTime().Equal(after.ModTime()) || st.Mode() != current.Mode() || current.Sys().(*syscall.Stat_t).Uid != owner.Uid || current.Sys().(*syscall.Stat_t).Gid != owner.Gid || current.Sys().(*syscall.Stat_t).Nlink != 1 || len(b) > 16<<20 {
		return g, errors.New("Nginx 恢复记录读取期间变化或超限")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e = d.Decode(&g); e != nil {
		return g, e
	}
	if d.Decode(new(any)) != io.EOF || g.JobID != id {
		return g, errors.New("guard ID mismatch")
	}
	if g.WAF == nil && len(b) > 4096 {
		return g, errors.New("旧 Nginx 恢复记录超出限制")
	}
	return g, validateNginxGuard(s, g)
}

func validateNginxGuard(s *Service, g nginxGuard) error {
	if !core.ValidID(g.JobID) {
		return errors.New("invalid guard ID")
	}
	for _, release := range []string{g.OldID, g.NewID} {
		r, found := runtimecatalog.Find(release)
		if release != "nginx-system" && (!found || r.Family != "nginx") {
			return errors.New("Nginx 恢复版本身份无效")
		}
	}
	switch g.State {
	case "pending", "committed", "rolled_back", "aborted":
		if g.WAF != nil {
			return s.validateNginxWAFGuard(g)
		}
		return nil
	default:
		return errors.New("Nginx 恢复记录状态无效")
	}
}

func (s *Service) nginxPendingGuard() error {
	if err := s.panelAccessPendingGuard(); err != nil {
		return err
	}
	if err := s.nginxPendingGuardWithoutPanelAccess(); err != nil {
		return err
	}
	return s.requireSharedWAFForHotMutation()
}
func (s *Service) nginxPendingGuardWithoutPanelAccess() error {
	if err := s.nginxTuningPendingGuard(); err != nil {
		return err
	}
	return s.nginxSwitchPendingGuard()
}

func (s *Service) nginxSwitchPendingGuard() error {
	if err := s.gatewayMigrationPendingGuard(); err != nil {
		return err
	}
	dir := filepath.Join(s.Config.StateDir, "nginx-switches")
	paths, err := nginxGuardPaths(dir)
	if err != nil {
		return fmt.Errorf("Nginx 恢复记录无法核验，保留共享 Web 配置：%w", err)
	}
	for _, path := range paths {
		g, err := readNginxGuard(dir, strings.TrimSuffix(filepath.Base(path), ".json"))
		if err != nil {
			return fmt.Errorf("Nginx 恢复记录无法核验，保留共享 Web 配置：%w", err)
		}
		if g.State == "pending" {
			return fmt.Errorf("Nginx 入口 %s 尚待恢复，暂不修改共享 Web 配置", g.JobID)
		}
	}
	return nil
}

func nginxGuardPaths(dir string) ([]string, error) {
	if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) {
		return []string{}, nil
	}
	if err := ownedRuntimePath(dir, true); err != nil {
		return nil, err
	}
	paths, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(paths) > 10000 {
		return nil, errors.Join(err, errors.New("Nginx 恢复记录无法完整核验"))
	}
	return paths, nil
}
func restoreGuard(ctx context.Context, g nginxGuard, restart bool) error {
	if g.State != "pending" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, nginxRecoveryTimeout)
	defer cancel()
	s := nativeWAFService()
	if g.WAF != nil {
		if e := s.validateNginxWAFGuard(g); e != nil {
			return e
		}
		// Verify the original engine and its fixed program before restoring any
		// byte. A package update cannot silently turn the saved ABI into a match.
		if wafGuardHasEngine(g) {
			if e := verifyWAFEngineProgramContext(ctx, g.WAF.OldEngine.JobID); e != nil {
				return e
			}
			actual, e := readWAFBuildRecord(g.WAF.OldEngine.JobID)
			if e != nil || !sameNginxWAFEngine(actual, g.WAF.OldEngine) {
				return errors.New("原 WAF 引擎身份与联合恢复记录不符")
			}
		} else if _, e := nginxReleaseBinary(g.OldID); e != nil {
			return e
		}
		if e := s.restoreNginxWAFGuardFiles(g); e != nil {
			return e
		}
		if !wafSoftwareGuard(g) || !restart {
			if _, e := s.validateNginxFile(ctx, nginxGuardReleaseBinary(g.OldID), s.Config.NginxConf); e != nil {
				return e
			}
		}
	} else if e := writeNginx(g.OldID); e != nil {
		return e
	}
	if restart {
		restartOperation := restartNginx
		if wafSoftwareGuard(g) {
			// The normal unit's fixed ExecStartPre validates the restored old
			// config after the old processes have released their memory.
			restartOperation = restartNginxCold
		}
		if e := restartOperation(ctx, RunCommand); e != nil {
			return e
		}
		if g.WAF != nil {
			if e := s.nginxRunningBinary(ctx, nginxGuardReleaseBinary(g.OldID)); e != nil {
				return e
			}
			manifest, e := s.readSoftwareManifest("nginx-waf")
			if e != nil {
				return e
			}
			cfg, e := core.DecodeWAFConfig(manifest.Settings)
			if e != nil {
				return e
			}
			if e = s.verifyWAFReloadVersion(ctx, cfg, nginxGuardReleaseBinary(g.OldID), manifest.Version); e != nil {
				return e
			}
		}
	}
	g.State = "rolled_back"
	return saveGuard(g)
}
func NginxRollback(id string) error {
	ctx, cancel := context.WithTimeout(context.Background(), nginxRollbackAttemptTimeout)
	defer cancel()
	lockCtx, cancelLock := context.WithTimeout(ctx, nginxcontrol.RollbackLockWait)
	lock, e := nginxLockContext(lockCtx, "/var/lib/panel-executor")
	cancelLock()
	if e != nil {
		return e
	}
	defer lock.Close()
	g, e := readGuard(id)
	if e != nil {
		if errors.Is(e, os.ErrNotExist) {
			return verifiedNginxGuardAbsence(nativeWAFService(), nginxSwitchDir, id)
		}
		return e
	}
	if g.State != "pending" {
		return nil
	}
	s := New(Config{StateDir: "/var/lib/panel-executor"})
	if e := s.sharedSiteMutationGuard(); e != nil {
		return e
	}
	if g.WAF != nil {
		finish, e := nativeWAFService().lockWAFSiteMutation()
		if e != nil {
			return e
		}
		defer finish()
	}
	return restoreGuard(ctx, g, true)
}
func RecoverNginx() error {
	ctx, cancel := context.WithTimeout(context.Background(), nginxcontrol.BootRecovery)
	defer cancel()
	lock, e := nginxLockContext(ctx, "/var/lib/panel-executor")
	if e != nil {
		return e
	}
	defer lock.Close()
	paths, e := nginxGuardPaths(nginxSwitchDir)
	if e != nil {
		return e
	}
	for _, p := range paths {
		id := strings.TrimSuffix(filepath.Base(p), ".json")
		g, e := readGuard(id)
		if e != nil {
			return e
		}
		if g.State != "pending" {
			continue
		}
		s := New(Config{StateDir: "/var/lib/panel-executor"})
		if guardErr := s.sharedSiteMutationGuard(); guardErr != nil {
			// At boot, do not block Nginx startup waiting for site recovery (which
			// itself needs Nginx). Keep the selection untouched and hand off to
			// the independent retrying service after this oneshot completes.
			if _, e = RunCommand(ctx, "/usr/bin/systemctl", "--no-block", "start", "panel-nginx-rollback@"+g.JobID+".service"); e != nil {
				return errors.Join(guardErr, e)
			}
			fmt.Fprintln(os.Stderr, "Nginx 恢复已交给独立恢复单元：", guardErr)
			continue
		}
		finish := func() {}
		if g.WAF != nil {
			finish, e = nativeWAFService().lockWAFSiteMutation()
			if e != nil {
				return e
			}
		}
		e = restoreGuard(ctx, g, false)
		finish()
		if e != nil {
			return e
		}
	}
	return nil
}
func NginxCommand(mode string) error {
	if err := gatewayRootService().rejectWebsiteGatewayInclude(); err != nil {
		return err
	}
	lock, lockErr := runtimeUseLock()
	if lockErr != nil {
		return lockErr
	}
	defer lock.Close()
	id, e := activeNginx()
	if e != nil {
		return e
	}
	binary, e := nginxReleaseBinary(id)
	if e != nil {
		return e
	}
	args := []string{binary, "-c", "/etc/nginx/nginx.conf"}
	switch mode {
	case "start":
		if e := clearStaleNginxHealthSockets(); e != nil {
			fmt.Fprintln(os.Stderr, "Nginx 历史健康套接字核对未完成：", e)
		}
		args = append(args, "-g", "daemon on; master_process on;")
	case "test":
		args = append(args, "-t")
	case "reload":
		args = append(args, "-s", "reload")
	default:
		return errors.New("invalid nginx operation")
	}
	return syscall.Exec(binary, args, []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"})
}

// The caller holds the web mutation admission locks, including mu. The idle
// PHP wake worker cannot take mu here, so readiness coordinates the same
// strictly checked observations without releasing lifecycle admission.
func (s *Service) checkSites(ctx context.Context, sites []core.Site) error {
	if err := validateNginxSites(sites); err != nil {
		return err
	}
	return s.awaitNginxSiteReadiness(ctx, func(probe context.Context) error {
		return checkNginxSiteResponses(probe, sites)
	})
}

// The callback must verify the exact site identity and response semantics.
// Neither an empty wake observation nor a successful connect makes it ready.
func (s *Service) awaitNginxSiteReadiness(ctx context.Context, verify func(context.Context) error) error {
	s.phpAcceptWakePolicyMu.Lock()
	defer s.phpAcceptWakePolicyMu.Unlock()
	// Evidence from before admission cannot serve as the first observation.
	// Keep any previous wake cooldown across both observers.
	expirePHPWakeObservations(s.phpAcceptWakePolicies, nil, time.Now())
	defer func() { expirePHPWakeObservations(s.phpAcceptWakePolicies, nil, time.Now()) }()
	return awaitSiteConfiguration(ctx, func(probe context.Context) error {
		scan, cancel := context.WithTimeout(probe, 3*time.Second)
		s.runPHPAcceptWakeScanLocked(scan)
		cancel()
		if err := probe.Err(); err != nil {
			return err
		}
		return verify(probe)
	})
}

func validateNginxSites(sites []core.Site) error {
	for _, site := range sites {
		if !core.ValidID(site.ID) || core.ValidateSite(site.Name, site.Slug) != nil || !core.ValidDomain(site.Domain) {
			return errors.New("无效站点清单")
		}
		if site.Status != "running" && site.Status != "stopped" {
			return fmt.Errorf("站点 %s 尚有异常或未完成任务", site.Domain)
		}
	}
	return nil
}

func checkNginxSiteResponses(ctx context.Context, sites []core.Site) error {
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	for _, site := range sites {
		if e := verifySiteIngress(ctx, site, true); e != nil {
			return e
		}
		req, _ := http.NewRequestWithContext(ctx, "GET", "http://127.0.0.1:19101/", nil)
		req.Host = site.Domain
		resp, e := client.Do(req)
		if e != nil {
			return fmt.Errorf("站点 %s: %w", site.Domain, e)
		}
		resp.Body.Close()
		if site.Status == "stopped" && resp.StatusCode != 404 {
			return fmt.Errorf("停用站点 %s HTTP %d，期望 404", site.Domain, resp.StatusCode)
		}
		if site.Status == "running" && (resp.StatusCode < 200 || resp.StatusCode >= 500) {
			return fmt.Errorf("站点 %s HTTP %d，首页不可用", site.Domain, resp.StatusCode)
		}
		if site.Status == "running" && site.Settings.TLS != nil {
			if site.Settings.TLS.Redirect && resp.StatusCode != 301 {
				return errors.New("HTTP 未跳转到 HTTPS")
			}
			secure, e := siteHTTPSClient(site, site.Domain)
			if e != nil {
				return e
			}
			_, e = verifySiteHomepage(ctx, secure, site, true)
			secure.CloseIdleConnections()
			if e != nil {
				return e
			}
		}
		if site.Status == "running" && site.Settings.Mode == "redirect" && (site.Settings.TLS == nil || !site.Settings.TLS.Redirect) && resp.StatusCode != site.Settings.RedirectCode {
			return fmt.Errorf("站点 %s 重定向状态不匹配", site.Domain)
		}
	}
	return nil
}
func (s *Service) switchNginx(ctx context.Context, id, release string, sites []core.Site) (result core.ApplyResult, ret error) {
	unlock, lockErr := s.lockWebMutationAdmission(ctx, true, true)
	if lockErr != nil {
		return result, lockErr
	}
	defer unlock()
	finishWAF, wafErr := s.lockWAFSiteMutation()
	if wafErr != nil {
		return result, wafErr
	}
	defer finishWAF()
	result.Steps = []core.Step{}
	add := func(m string) { result.Steps = append(result.Steps, core.Step{Time: core.Now(), Message: m}) }
	if !core.ValidID(id) {
		return result, errors.New("无效任务标识")
	}
	binary, e := nginxReleaseBinary(release)
	if e != nil {
		return result, e
	}
	unlockRuntime, e := s.lockRuntimeUse()
	if e != nil {
		return result, e
	}
	defer unlockRuntime()
	priorPaths, e := nginxGuardPaths(nginxSwitchDir)
	if e != nil {
		return result, e
	}
	var completed *nginxGuard
	for _, path := range priorPaths {
		priorID := strings.TrimSuffix(filepath.Base(path), ".json")
		prior, e := readGuard(priorID)
		if e != nil {
			return result, e
		}
		if wafSoftwareGuard(prior) && prior.WAF.SoftwareJobID == id {
			return result, errors.New("原软件任务不能复用为 Nginx 运行时切换")
		}
		if prior.JobID == id && prior.NewID != release {
			return result, errors.New("同一 Nginx 切换任务不能改绑目标")
		}
		if prior.JobID == id && wafSoftwareGuard(prior) {
			return result, errors.New("原任务属于 WAF 格式迁移，不能复用为运行时切换")
		}
		if prior.JobID == id && prior.State == "committed" {
			copy := prior
			completed = &copy
		}
		if prior.State == "pending" {
			if e = restoreGuard(context.Background(), prior, true); e != nil {
				return result, fmt.Errorf("恢复先前中断的入口失败: %w", e)
			}
			add("恢复先前未提交的 Nginx 入口变更")
		}
	}
	if completed != nil {
		receipt, err := s.observeNginxSwitch(ctx, *completed, sites)
		if err != nil {
			return result, err
		}
		result.Status = "running"
		result.Nginx = receipt
		add("原切换任务已经提交；实际入口、进程及防护重新核对通过，未重复发布配置")
		return result, nil
	}
	if e := s.requireSharedWAFForHotMutation(); e != nil {
		return result, e
	}

	old, e := activeNginx()
	if e != nil {
		return result, e
	}
	if e = s.checkSites(ctx, sites); e != nil {
		return result, fmt.Errorf("当前站点预检失败，未切换: %w", e)
	}
	add(fmt.Sprintf("当前 %d 个网站 HTTP 状态全部通过预检", len(sites)))
	g := nginxGuard{JobID: id, OldID: old, NewID: release, State: "pending"}
	if old == release {
		receipt, err := s.observeNginxSwitch(ctx, g, sites)
		if err != nil {
			return result, err
		}
		g.State = "committed"
		if err = saveGuard(g); err != nil {
			return result, err
		}
		result.Status = "running"
		result.Nginx = receipt
		add("目标已经是实际运行入口；核对当前配置和防护后提交，未重启服务")
		return result, nil
	}
	g, e = s.planNginxWAFSwitch(ctx, g)
	if e != nil {
		return result, e
	}
	if g.WAF != nil {
		e = s.preflightNginxWAFSwitch(ctx, g)
	} else {
		_, e = s.validateNginxFile(ctx, binary, s.Config.NginxConf)
	}
	if e != nil {
		return result, fmt.Errorf("目标 Nginx 配置或模块核验失败，未切换: %w", e)
	}
	add("目标版本通过全站配置与模块语法校验")
	timer := "panel-nginx-rollback@" + id + ".timer"
	actions := nginxSwitchActions{
		Save: saveGuard,
		Timer: func(actionCtx context.Context, start bool) error {
			action := "stop"
			if start {
				// An elapsed OnActiveSec timer remains active. Starting it again
				// does not arm a deadline for the same job's next attempt.
				action = "restart"
			}
			_, err := s.Config.Run(actionCtx, "/usr/bin/systemctl", action, timer)
			return err
		},
		Publish: func(actionCtx context.Context) error {
			if g.WAF != nil {
				return s.publishNginxWAFFiles(actionCtx, g)
			}
			return writeNginx(release)
		},
		Activate: func(actionCtx context.Context) error {
			err := restartNginx(actionCtx, s.Config.Run)
			if err != nil {
				return fmt.Errorf("Nginx 目标版本启动失败: %w", err)
			}
			return nil
		},
		Verify: func(actionCtx context.Context) error {
			if err := s.nginxRunningBinary(actionCtx, binary); err != nil {
				return err
			}
			if err := s.checkSites(actionCtx, sites); err != nil {
				return fmt.Errorf("切换后网站验证失败: %w", err)
			}
			if g.WAF != nil {
				return s.confirmNginxWAFSwitch(actionCtx, g)
			}
			return nil
		},
		Restore: func(actionCtx context.Context, pending nginxGuard) error {
			return restoreGuard(actionCtx, pending, true)
		},
	}
	return executeNginxSwitchTransaction(ctx, g, result, actions)
}
func (s *Service) nginxRoutes(m *http.ServeMux) {
	s.nginxInspectionRoutes(m)
	m.HandleFunc("POST /v1/nginx/switch", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			JobID     string      `json:"job_id"`
			ReleaseID string      `json:"release_id"`
			Sites     []core.Site `json:"sites"`
		}
		if !readJSON(w, r, &in) {
			return
		}
		// Only this fixed internal operation receives the long response window.
		// Ordinary Root routes retain their server's existing 90s limit.
		ctx, cancel, err := nginxSwitchRequestContext(w, r)
		if err != nil {
			respond(w, 503, map[string]string{"error": "Nginx 控制响应期限设置失败，未开始切换"})
			return
		}
		defer cancel()
		result, e := s.switchNginx(ctx, in.JobID, in.ReleaseID, in.Sites)
		if e != nil {
			respond(w, 409, map[string]any{"error": e.Error(), "steps": result.Steps, "restored": result.Restored, "status": result.Status})
			return
		}
		respond(w, 200, result)
	})
}

func nginxLock() (*os.File, error) {
	f, e := os.OpenFile("/var/lib/panel-executor/nginx-switch.lock", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX); e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}
func checkSites(ctx context.Context, sites []core.Site) error {
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: nil}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	for _, site := range sites {
		if !core.ValidID(site.ID) || core.ValidateSite(site.Name, site.Slug) != nil || !core.ValidDomain(site.Domain) {
			return errors.New("无效站点清单")
		}
		if site.Status != "running" && site.Status != "stopped" {
			return fmt.Errorf("站点 %s 尚有异常或未完成任务", site.Domain)
		}
		if e := verifySiteIngress(ctx, site, true); e != nil {
			return e
		}
		req, _ := http.NewRequestWithContext(ctx, "GET", "http://127.0.0.1:19101/", nil)
		req.Host = site.Domain
		resp, e := client.Do(req)
		if e != nil {
			return fmt.Errorf("站点 %s: %w", site.Domain, e)
		}
		resp.Body.Close()
		if site.Status == "stopped" && resp.StatusCode != 404 {
			return fmt.Errorf("停用站点 %s HTTP %d，期望 404", site.Domain, resp.StatusCode)
		}
		if site.Status == "running" && (resp.StatusCode < 200 || resp.StatusCode >= 500) {
			return fmt.Errorf("站点 %s HTTP %d，首页不可用", site.Domain, resp.StatusCode)
		}
		if site.Status == "running" && site.Settings.TLS != nil {
			if site.Settings.TLS.Redirect && resp.StatusCode != 301 {
				return errors.New("HTTP 未跳转到 HTTPS")
			}
			secure, e := siteHTTPSClient(site, site.Domain)
			if e != nil {
				return e
			}
			_, e = verifySiteHomepage(ctx, secure, site, true)
			secure.CloseIdleConnections()
			if e != nil {
				return e
			}
		}
		if site.Status == "running" && site.Settings.Mode == "redirect" && (site.Settings.TLS == nil || !site.Settings.TLS.Redirect) && resp.StatusCode != site.Settings.RedirectCode {
			return fmt.Errorf("站点 %s 重定向状态不匹配", site.Domain)
		}
	}
	return nil
}
