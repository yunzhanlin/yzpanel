//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
)

var moduleResourceID = regexp.MustCompile(`^[a-z][a-z0-9-]{2,31}$`)

const appNativeRoot = "/opt/panel/app-modules"

func (s *Service) moduleCommand(ctx context.Context, timeout time.Duration, name string, args ...string) (string, error) {
	return s.moduleCommandEnvironment(ctx, timeout, name, nil, args...)
}

// Callers supply only compiled/validated native environment, never API values.
func (s *Service) moduleCommandEnvironment(ctx context.Context, timeout time.Duration, name string, environment []string, args ...string) (string, error) {
	c, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return fixedAPTCommand(c, name, args, func(fixed []string) (string, error) {
		if s.Config.SystemRoot != "/" {
			return s.Config.Run(c, name, fixed...)
		}
		cmd := exec.CommandContext(c, name, fixed...)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "DEBIAN_FRONTEND=noninteractive"}
		cmd.Env = append(cmd.Env, environment...)
		if name == "/usr/bin/apt-get" {
			// Report pending restarts; dependency setup must not restart websites
			// or unrelated services behind the administrator's back.
			cmd.Env = append(cmd.Env, "NEEDRESTART_MODE=l")
		}
		out := &boundedBuffer{max: 128 << 10}
		cmd.Stdout = out
		cmd.Stderr = out
		cmd.WaitDelay = time.Second
		if e := cmd.Run(); e != nil {
			return "", fmt.Errorf("%s: %w: %s", filepath.Base(name), e, out.String())
		}
		return out.String(), nil
	})
}
func (s *Service) appDependencies(ctx context.Context, id string) error {
	if s.Config.SystemRoot != "/" {
		_, e := s.Config.Run(ctx, "/usr/bin/systemctl", "start", "panel-app-dependencies@"+id)
		return e
	}
	if _, e := s.Config.Run(ctx, "/usr/bin/systemctl", "start", "--no-block", "panel-app-dependencies@"+id); e != nil {
		return e
	}
	for {
		state, e := s.Config.Run(ctx, "/usr/bin/systemctl", "show", "--property=ActiveState", "--value", "panel-app-dependencies@"+id)
		if e != nil {
			return e
		}
		if strings.TrimSpace(state) == "failed" {
			return errors.New("应用依赖安装失败，请查看固定依赖服务日志")
		}
		if strings.TrimSpace(state) == "inactive" {
			var result struct {
				OK    bool
				Error string
			}
			if e = moduleRead(filepath.Join(s.moduleDir(id), "dependency-result.json"), &result); e != nil {
				return e
			}
			if !result.OK {
				return errors.New(result.Error)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// The dedicated WAF dependency process must use the same managed selection
// as the executor. New(Config{}) intentionally does not default NginxBin or
// SitesDir and therefore cannot prove the actual Nginx version.
func appDependencyService(id string) *Service {
	if id == "nginx-waf" || id == "website-analytics" || id == "apache-waf" {
		return nativeWAFService()
	}
	return New(Config{})
}

// Runs only in a dedicated root unit with a fixed package list, never a shell command from the API.
func InstallAppDependencies(id string) (err error) {
	if id != "pure-ftpd" && id != "nfs-manager" && id != "pm2-manager" && id != "nginx-waf" && id != "website-analytics" && id != "network-threat-detection" && id != "apache-waf" {
		return errors.New("依赖模块无效")
	}
	s := appDependencyService(id)
	if id == "pm2-manager" {
		if err := s.pm2RootVendorPreparationAllowed(); err != nil {
			return err // Before replacing even the dependency result record.
		}
	}
	if id == "apache-waf" {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		err := s.apacheBodyRuntimeReady(ctx)
		cancel()
		if err != nil {
			return err // Read-only prerequisite, before any dependency-result write.
		}
	}
	if id == "network-threat-detection" && !s.moduleInstalled(id) {
		return errors.New("IDS 应用未安装；不准备留存或不存在的应用")
	}
	if err = moduleWrite(filepath.Join(s.moduleDir(id), "dependency-result.json"), map[string]any{"ok": false, "state": "installing", "time": core.Now()}); err != nil {
		return err
	}
	defer func() {
		_ = moduleWrite(filepath.Join(s.moduleDir(id), "dependency-result.json"), map[string]any{"ok": err == nil, "error": fmt.Sprint(err), "time": core.Now(), "lock_sha256": core.Hash(string(pm2Lock))})
	}()
	budget := 8 * time.Minute
	if id == "network-threat-detection" {
		budget = 18 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	if id == "pm2-manager" {
		_, err = s.buildPM2RootVendor(ctx)
		return err
	}
	if id == "nfs-manager" {
		return installPrivateNFSRuntime(ctx)
	}
	if id == "network-threat-detection" {
		return preparePrivateThreatIDSService(ctx)
	}
	packages := map[string][]string{"pure-ftpd": {"build-essential", "pkg-config", "libssl-dev", "libsodium-dev", "patch"}, "pm2-manager": {"nodejs", "npm"}}[id]
	if id == "apache-waf" {
		packages = apacheBodyBuildDependencies()
		if s.wafBuildPackagesReady(packages) {
			return nil
		}
	}
	if id == "website-analytics" {
		nginx, selectionErr := s.nginxBinary()
		if selectionErr != nil {
			return selectionErr
		}
		version, selectionErr := s.moduleCommand(ctx, 5*time.Second, nginx, "-v")
		match := wafNginxVersionPattern.FindStringSubmatch(strings.TrimSpace(version))
		if selectionErr != nil || len(match) != 2 {
			return errors.New("无法核对 HTML 引擎实际 Nginx")
		}
		if _, ok := analyticsHTMLSources(match[1]); !ok {
			return errors.New("HTML 引擎实际 Nginx 未在固定构建清单中")
		}
		packages = append([]string{}, analyticsHTMLBuildDependencies...)
		if s.wafBuildPackagesReady(packages) {
			return nil
		}
	}
	if id == "nginx-waf" {
		var selectionErr error
		packages, selectionErr = s.wafCurrentBuildPackages(ctx)
		if selectionErr != nil {
			return selectionErr
		}
		if s.wafBuildPackagesReady(packages) {
			return nil
		}
	}
	privateNode := id == "pm2-manager" && runtimecatalog.HostPlatform() == "ubuntu-22.04"
	if privateNode {
		packages = nil
	}
	if len(packages) > 0 {
		if _, err = s.moduleCommand(ctx, 2*time.Minute, "/usr/bin/apt-get", "update"); err != nil {
			return err
		}
		args := []string{"install", "-y", "--no-install-recommends"}
		if id == "nginx-waf" || id == "website-analytics" || id == "apache-waf" {
			args = append(args, "--no-upgrade")
		}
		if _, err = s.moduleCommand(ctx, 5*time.Minute, "/usr/bin/apt-get", append(append(append([]string{}, args...), "--download-only"), packages...)...); err != nil {
			return err
		}
		if _, err = s.moduleCommand(ctx, 5*time.Minute, "/usr/bin/apt-get", append(append(append([]string{}, args...), "--no-download"), packages...)...); err != nil {
			return err
		}
	}
	if (id == "nginx-waf" || id == "website-analytics" || id == "apache-waf") && !s.wafBuildPackagesReady(packages) {
		return errors.New("WAF 固定构建依赖未通过实际包状态核对")
	}
	if id == "pure-ftpd" {
		return installPrivateFTPRuntime(ctx)
	}
	if id == "pm2-manager" {
		dir := filepath.Join(appNativeRoot, "pm2")
		if err = os.MkdirAll(dir, 0755); err != nil {
			return err
		}
		if err = atomicWrite(filepath.Join(dir, "package.json"), pm2Package, 0644); err != nil {
			return err
		}
		if err = atomicWrite(filepath.Join(dir, "package-lock.json"), pm2Lock, 0644); err != nil {
			return err
		}
		npmBinary := "/usr/bin/npm"
		npmArgs := []string{"ci", "--prefix", dir, "--cache", filepath.Join(dir, ".cache"), "--omit=dev", "--ignore-scripts", "--no-audit", "--no-fund"}
		if privateNode {
			if err = ensurePM2PrivateNode(ctx, dir); err != nil {
				return err
			}
			npmBinary = pm2NodeBinaryOn(runtimecatalog.HostPlatform())
			npmArgs = append([]string{filepath.Join(dir, "node/lib/node_modules/npm/bin/npm-cli.js")}, npmArgs...)
		}
		_, err = s.moduleCommand(ctx, 3*time.Minute, npmBinary, npmArgs...)
		if err == nil {
			err = makePM2Readable(dir)
		}
	}
	return err
}

func ensurePM2PrivateNode(ctx context.Context, dir string) error {
	r, ok := runtimecatalog.Find("node-24.21.0")
	if !ok {
		return errors.New("当前架构没有 PM2 的已审核 Node.js 安装源")
	}
	prefix := filepath.Join(dir, "node")
	if _, err := os.Stat(prefix); err == nil {
		version, err := RunCommand(ctx, filepath.Join(prefix, "bin/node"), "--version")
		if err != nil || strings.TrimSpace(version) != "v"+r.Version {
			return errors.New("现有 PM2 专用 Node.js 版本不匹配，拒绝覆盖")
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	// PM2 already has a separate Root-owned build directory. Keep the
	// verified Node distribution there, without handing it to panel-build.
	attempt, err := os.MkdirTemp(dir, ".node-source-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(attempt)
	archive := filepath.Join(attempt, "node.tar.gz")
	if err = downloadRuntimeSource(ctx, r, archive); err != nil {
		return err
	}
	work := filepath.Join(attempt, "extract")
	if err = os.Mkdir(work, 0700); err != nil {
		return err
	}
	if err = extractSource(archive, work); err != nil {
		return err
	}
	arch := "arm64"
	if strings.Contains(r.URL, "linux-x64") {
		arch = "x64"
	}
	source := filepath.Join(work, "node-v"+r.Version+"-linux-"+arch)
	version, err := RunCommand(ctx, filepath.Join(source, "bin/node"), "--version")
	if err != nil || strings.TrimSpace(version) != "v"+r.Version {
		return errors.New("PM2 专用 Node.js 精确版本核对失败")
	}
	stage := filepath.Join(attempt, "verified-node")
	if err = copyBuildTree(source, stage); err != nil {
		return err
	}
	if err = unix.Renameat2(unix.AT_FDCWD, stage, unix.AT_FDCWD, prefix, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	return syncRuntimeDirs(filepath.Dir(prefix))
}
func (s *Service) installPureFTP(ctx context.Context) error {
	if s.validateFTPRuntime() != nil {
		if e := s.appDependencies(ctx, "pure-ftpd"); e != nil {
			return e
		}
	}
	dir := s.moduleDir("pure-ftpd")
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	if !s.moduleInstalled("pure-ftpd") {
		if e := s.activateFTPRuntime(ctx); e != nil {
			return e
		}
	}
	db := filepath.Join(dir, "users.pdb")
	if !exists(db) {
		text := filepath.Join(dir, "users.passwd")
		if !exists(text) {
			if e := atomicWrite(text, nil, 0600); e != nil {
				return e
			}
		} else if _, e := ftpPrivateRead(text, 1<<20); e != nil {
			return e
		}
		binary, e := s.ftpBinary("pure-pw")
		if e != nil {
			return e
		}
		if _, e := s.moduleCommand(ctx, 20*time.Second, binary, "mkdb", db, "-f", text); e != nil {
			return e
		}
	}
	cert := filepath.Join(dir, "server.pem")
	if !exists(cert) {
		data, e := generateLocalFTPCertificate()
		if e != nil {
			return e
		}
		if e = atomicWrite(cert, data, 0600); e != nil {
			return e
		}
	}
	return nil
}
func (s *Service) moduleFTP(ctx context.Context, action string, in core.AppModuleInput) (any, error) {
	dir := s.moduleDir("pure-ftpd")
	text := filepath.Join(dir, "users.passwd")
	if action == "run" {
		passwd, e := ftpPrivateRead(text, 1<<20)
		if e != nil {
			return nil, e
		}
		users, e := ftpPublicUsers(passwd, s.Config.SitesDir)
		if e != nil {
			return nil, e
		}
		for _, row := range users {
			if siteID, ok := row["site_id"].(string); ok {
				if f, err := s.openFiles(siteID); err == nil {
					count, size, err := readFTPQuota(f)
					f.Close()
					if err == nil {
						row["quota_usage_files"], row["quota_usage_bytes"] = count, size
					} else {
						row["quota_usage_known"] = false
					}
				}
			}
		}
		config, e := s.ftpConfig()
		if e != nil {
			return nil, e
		}
		_, cert, certErr := s.ftpCertificate(config)
		state, _ := s.Config.Run(ctx, "/usr/bin/systemctl", "is-active", "panel-pure-ftpd.service")
		enabled, _ := s.Config.Run(ctx, "/usr/bin/systemctl", "is-enabled", "panel-pure-ftpd.service")
		runtimeBinary, runtimeErr := s.ftpBinary("pure-ftpd")
		report := map[string]any{"users": users, "config": config, "service_active": strings.TrimSpace(state) == "active", "boot_enabled": strings.TrimSpace(enabled) == "enabled", "tls_required": true, "data_tls_required": true, "certificate": cert, "firewall_changed": false, "soft_quota": true, "shared_home_counter": true, "recovery_pending": s.ftpRecoveryPending(), "runtime_binary": runtimeBinary, "account_limits_ready": runtimeErr == nil && s.ftpManagedDaemon(runtimeBinary)}
		if runtimeErr != nil {
			report["runtime_error"] = runtimeErr.Error()
		}
		if certErr != nil {
			report["certificate_error"] = certErr.Error()
		}
		return report, nil
	}
	if action == "service-config" {
		return s.configureFTP(ctx, in)
	}
	if action == "recover-service" {
		lock, e := s.lockFTP()
		if e != nil {
			return nil, e
		}
		defer lock.Close()
		active, e := s.recoverFTPTransaction()
		if e != nil {
			return nil, e
		}
		if e = s.recoverFTPAccounts(); e != nil {
			return nil, e
		}
		runtimeActive, e := s.recoverFTPRuntime()
		if e != nil {
			return nil, e
		}
		active = active || runtimeActive
		if active {
			if _, e = s.Config.Run(ctx, "/usr/bin/systemctl", "restart", "panel-pure-ftpd.service"); e != nil {
				return nil, e
			}
		}
		return map[string]any{"ok": true, "recovered": true, "was_active": active}, nil
	}
	if action == "start" || action == "stop" || action == "probe" {
		if action == "stop" {
			_, e := s.Config.Run(ctx, "/usr/bin/systemctl", "disable", "--now", "panel-pure-ftpd.service")
			return map[string]any{"ok": e == nil, "service_active": false, "accounts_retained": true}, e
		}
		if s.ftpRecoveryPending() {
			return nil, errors.New("FTP 有待恢复事务，请先恢复并刷新")
		}
		config, e := s.ftpConfig()
		if e != nil {
			return nil, e
		}
		data, _, e := s.ftpCertificate(config)
		if e != nil {
			return nil, e
		}
		if action == "start" {
			if _, e = s.Config.Run(ctx, "/usr/bin/systemctl", "enable", "--now", "panel-pure-ftpd.service"); e != nil {
				return nil, e
			}
		}
		e = s.ftpReady(ctx, config, data)
		return map[string]any{"ok": e == nil, "tls_verified": e == nil, "credentials_sent": false}, e
	}
	if !moduleResourceID.MatchString(in.Username) {
		return nil, errors.New("FTP 用户名需为 3–32 位小写标识")
	}
	return s.mutateFTPAccount(ctx, action, in)
}

// All account mutations are staged and committed by mutateFTPAccount. Kept as
// a focused fixed-argument operation; it never receives live database paths.
func (s *Service) ftpAccountCommand(ctx context.Context, action string, in core.AppModuleInput, text string) error {
	binary, e := s.ftpBinary("pure-pw")
	if e != nil {
		return e
	}
	if action == "create" {
		if len(in.Password) < 16 || len(in.Password) > 72 || strings.ContainsAny(in.Password, "\r\n\x00") {
			return errors.New("密码需为 16–72 字节，不能含换行")
		}
		if e := s.ensureModuleSiteIdentity(ctx, in.SiteID); e != nil {
			return e
		}
		f, e := s.openFiles(in.SiteID)
		if e != nil {
			return e
		}
		defer f.Close()
		if f.uid == 0 {
			return errors.New("拒绝 root 所有的网站")
		}
		home := filepath.Join(s.Config.SitesDir, in.SiteID, "public")
		_, e = runCommandInput(ctx, []byte(in.Password+"\n"+in.Password+"\n"), binary, "useradd", in.Username, "-f", text, "-u", strconv.Itoa(f.uid), "-g", strconv.Itoa(f.gid), "-d", home)
		if e != nil {
			return errors.New("FTP 用户创建失败，用户名可能已存在")
		}
	} else if action == "password" {
		if len(in.Password) < 16 || len(in.Password) > 72 || strings.ContainsAny(in.Password, "\r\n\x00") {
			return errors.New("密码需为 16–72 字节，不能含换行")
		}
		if _, e = runCommandInput(ctx, []byte(in.Password+"\n"+in.Password+"\n"), binary, "passwd", in.Username, "-f", text); e != nil {
			return errors.New("FTP 密码更新失败，请确认账户存在")
		}
	} else if action == "delete" {
		if _, e = s.moduleCommand(ctx, 20*time.Second, binary, "userdel", in.Username, "-f", text); e != nil {
			return errors.New("FTP 账户删除失败")
		}
	} else if action == "account-limits" {
		limits, err := validatedFTPLimits(in)
		if err != nil {
			return err
		}
		_, e = s.moduleCommand(ctx, 20*time.Second, binary, append([]string{"usermod", in.Username, "-f", text}, limits.arguments()...)...)
		if e != nil {
			return errors.New("FTP 账户限制更新失败")
		}
	} else {
		return errors.New("FTP 操作无效")
	}
	return nil
}
func (s *Service) installPM2(ctx context.Context) error {
	if !s.appDependencyReady("pm2-manager") {
		return s.appDependencies(ctx, "pm2-manager")
	}
	return nil
}

type pm2App struct {
	ID                string   `json:"id"`
	SiteID            string   `json:"site_id"`
	Entry             string   `json:"entry"`
	Port              int      `json:"port"`
	CreatedAt         string   `json:"created_at"`
	Instances         int      `json:"instances"`
	MemoryMB          int      `json:"memory_mb"`
	Revision          int64    `json:"revision"`
	EnvironmentCipher string   `json:"environment_cipher,omitempty"`
	EnvironmentKeys   []string `json:"environment_keys,omitempty"`
}

func pm2Limits(instances, memoryMB int) (int, int, error) {
	if instances == 0 {
		instances = 1
	}
	if memoryMB == 0 {
		memoryMB = 256
	}
	if instances < 1 || instances > 8 || memoryMB < 64 || memoryMB > 1024 || instances*memoryMB > 1024 {
		return 0, 0, errors.New("进程数 1–8，单进程阈值 64–1024 MiB，总重启阈值不超过 1 GiB；阈值不是内核硬内存限额")
	}
	return instances, memoryMB, nil
}

// A cold PM2 supervisor also loads its cluster and spawns the website worker.
// Allow that bounded startup within Core's 75-second action deadline, leaving
// room for the existing 12/15-second cleanup or rollback. This does not turn an
// active supervisor into success: the actual loopback port must become ready.
const pm2ReadinessTimeout = 45 * time.Second

// A successful systemd start and an unrelated TCP listener cannot prove this
// project is ready. Every production path uses the owned-listener inspection;
// the separate wait helper makes deadline behavior independently testable.
func (s *Service) pm2Ready(ctx context.Context, unit string, port int) error {
	return waitForPM2OwnedReadiness(ctx, func(probe context.Context) error {
		return s.verifyPM2OwnedLoopback(probe, unit, port)
	})
}

func waitForPM2OwnedReadiness(ctx context.Context, inspect func(context.Context) error) error {
	probeCtx, cancel := context.WithTimeout(ctx, pm2ReadinessTimeout)
	defer cancel()
	tick := time.NewTicker(200 * time.Millisecond)
	defer tick.Stop()
	for {
		if inspect(probeCtx) == nil && probeCtx.Err() == nil {
			return nil
		}
		select {
		case <-probeCtx.Done():
			return errors.New("PM2 应用的回环监听及进程归属未能就绪，请检查应用日志和 HOST / PORT 配置")
		case <-tick.C:
		}
	}
}

func (s *Service) modulePM2(ctx context.Context, action string, in core.AppModuleInput) (any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if action == "configuration" {
		return s.pm2ConfigurationReport(in)
	}
	if action == "archive-configurations" {
		return s.archivePM2Configurations(ctx, in)
	}
	if action == "recover-configuration-archive" {
		return s.recoverPM2ConfigurationArchive(ctx, in)
	}
	if action == "restore-configuration-archive" {
		return s.restorePM2ConfigurationArchive(ctx, in)
	}
	if action == "stop" {
		return s.stopPM2PreservingEvidence(ctx, in)
	}
	configuration, err := s.pm2ConfigRecords()
	if err != nil && action != "run" {
		return nil, err
	}
	configurationErr := err
	dir := filepath.Join(s.moduleDir("pm2-manager"), "apps")
	if action == "run" {
		paths, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		out := []any{}
		for _, p := range paths {
			var app pm2App
			if e := moduleRead(p, &app); e != nil {
				return nil, e
			}
			if app.ID != strings.TrimSuffix(filepath.Base(p), ".json") || !moduleResourceID.MatchString(app.ID) || !core.ValidID(app.SiteID) {
				return nil, errors.New("PM2 原项目与网站身份无法核对，未展示其他服务")
			}
			state, stateErr := s.readPM2UnitState(ctx, "panel-pm2@"+app.ID+".service")
			row := map[string]any{"app": publicPM2App(app), "state": state.ActiveState, "state_known": stateErr == nil, "boot_enabled": state.UnitFileState == "enabled"}
			if pm2ConfigPending(configuration, app.ID) {
				row["configuration_state"] = "needs_attention"
			}
			if configurationErr != nil {
				row["configuration_state"] = "unknown"
			}
			if stateErr != nil {
				row["state"] = "unknown"
				row["boot_enabled"] = nil
				row["error"] = stateErr.Error()
			}
			out = append(out, row)
		}
		var page map[string]any
		if configurationErr != nil {
			page = map[string]any{"configuration_inventory_complete": false, "configuration_transactions": []any{}, "configuration_error": configurationErr.Error(), "automatic_replay": false}
		} else {
			var pageErr error
			page, pageErr = publicPM2ConfigPage(configuration, core.AppModuleInput{Limit: 64})
			if pageErr != nil {
				return nil, pageErr
			}
		}
		page["apps"] = out
		page["pm2_version"] = "7.0.4"
		return page, nil
	}
	if !moduleResourceID.MatchString(in.ResourceID) {
		return nil, errors.New("PM2 标识无效")
	}
	path := filepath.Join(dir, in.ResourceID+".json")
	unit := "panel-pm2@" + in.ResourceID + ".service"
	var app pm2App
	if action == "create" {
		if err := s.pm2RootVendorReady(ctx); err != nil {
			return nil, err
		}
		if pm2ConfigPending(configuration, in.ResourceID) {
			return nil, errors.New("PM2 原配置事务尚未恢复，未创建项目")
		}
		instances, memoryMB, limitErr := pm2Limits(in.Instances, in.MemoryMB)
		if limitErr != nil {
			return nil, limitErr
		}
		if exists(path) {
			return nil, errors.New("项目已存在")
		}
		if in.Port < 1024 || in.Port > 65535 || !core.ValidFilePath(in.Entry, false) || !strings.HasSuffix(in.Entry, ".js") {
			return nil, errors.New("端口或 JS 入口无效")
		}
		if e := s.ensureModuleSiteIdentity(ctx, in.SiteID); e != nil {
			return nil, e
		}
		f, e := s.openFiles(in.SiteID)
		if e != nil {
			return nil, e
		}
		defer f.Close()
		file, e := regularFile(f.public, in.Entry)
		if e != nil {
			return nil, e
		}
		file.Close()
		if f.uid == 0 {
			return nil, errors.New("PM2 不允许 root 网站")
		}
		listener, e := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", in.Port))
		if e != nil {
			return nil, errors.New("端口已占用")
		}
		listener.Close()
		paths, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		if len(paths) >= 32 {
			return nil, errors.New("最多 32 个 PM2 项目")
		}
		for _, p := range paths {
			var other pm2App
			_ = moduleRead(p, &other)
			if other.Port == in.Port {
				return nil, errors.New("端口已分配")
			}
		}
		app = pm2App{ID: in.ResourceID, SiteID: in.SiteID, Entry: in.Entry, Port: in.Port, CreatedAt: core.Now(), Instances: instances, MemoryMB: memoryMB, Revision: 1}
		if e = s.patchPM2Environment(&app, in.EnvironmentPatch); e != nil {
			return nil, e
		}
		if e = moduleWrite(path, app); e != nil {
			return nil, e
		}
		if _, e = s.Config.Run(ctx, "/usr/bin/systemctl", "enable", "--now", unit); e == nil {
			e = s.pm2Ready(ctx, unit, app.Port)
		}
		if e != nil {
			rollbackCtx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			if _, rollbackErr := s.Config.Run(rollbackCtx, "/usr/bin/systemctl", "disable", "--now", unit); rollbackErr != nil {
				return nil, errors.New("PM2 启动失败且服务清理失败，保留项目清单供核对")
			}
			_ = os.Remove(path)
			return nil, e
		}
		return map[string]any{"app": publicPM2App(app), "ok": true}, nil
	}
	if e := moduleRead(path, &app); e != nil {
		return nil, errors.New("PM2 项目不存在")
	}
	if action == "deployment" {
		return s.pm2DeploymentStatus(ctx, app.ID)
	}
	if action == "cancel-deployment" {
		job, err := s.pm2LastDeployment(app.ID)
		if err != nil {
			return nil, err
		}
		if _, err = s.Config.Run(ctx, "/usr/bin/systemctl", "stop", "panel-pm2-deploy@"+job.ID); err != nil {
			return nil, err
		}
	}
	projectLock, err := s.lockPM2Project(app.ID)
	if err != nil {
		return nil, err
	}
	defer projectLock.Close()
	// A generation archive covers every project. Serialize journal mutations
	// as well as the per-project live manifest; read-only and stop stay independent.
	if action == "update" || action == "recover-configuration" || action == "cancel-configuration-request" {
		journalLease, leaseErr := s.lockPM2ConfigurationJournal()
		if leaseErr != nil {
			return nil, leaseErr
		}
		defer journalLease.Close()
		if err := s.pm2NoPendingConfigurationArchives(); err != nil {
			return nil, err
		}
	}
	// Re-read the live manifest after acquiring the interprocess project lock.
	if e := moduleRead(path, &app); e != nil {
		return nil, e
	}
	if app.ID != in.ResourceID || !core.ValidID(app.SiteID) {
		return nil, errors.New("PM2 项目清单身份不匹配")
	}
	configuration, err = s.pm2ConfigRecords()
	if err != nil {
		return nil, err
	}
	if action == "update" {
		before, e := s.pm2ConfigLiveBytes(app.ID)
		if e != nil {
			return nil, e
		}
		if out, known, e := s.pm2ConfigurationDuplicateIncludingArchives(in, before, configuration); known {
			return out, e
		}
	}
	if pm2ConfigPending(configuration, app.ID) && action != "logs" && action != "recover-configuration" && action != "cancel-configuration-request" {
		return nil, errors.New("PM2 配置事务未完成，请先查看并显式恢复；未重放原操作")
	}
	if action != "dependencies" && action != "logs" && action != "recover-deployment" && action != "cancel-deployment" && action != "archive-deployments" {
		if job, err := s.pm2LastDeployment(app.ID); err == nil {
			if job.State == "queued" || job.State == "running" || job.State == "switching" || job.State == "needs_attention" {
				return nil, errors.New("依赖部署尚未完成或需要恢复，请先查看部署记录")
			}
		} else if !os.IsNotExist(err) {
			return nil, err
		}
	}
	switch action {
	case "cancel-configuration-request":
		return s.cancelPM2ConfigurationRequest(ctx, in)
	case "recover-configuration":
		return s.recoverPM2Configuration(ctx, in, configuration)
	case "archive-deployments":
		return s.archivePM2Deployments(app.ID)
	case "recover-deployment", "cancel-deployment":
		return s.recoverPM2Deployment(ctx, app)
	case "dependencies":
		return s.queuePM2Dependencies(ctx, app, in.ExpectedRevision, in.AllowInstallScripts)
	case "update":
		if in.ExpectedRevision != app.Revision {
			return nil, errors.New("PM2 配置已变化，请重新选择项目后保存")
		}
		beforeState, e := s.readPM2UnitState(ctx, unit)
		if e != nil {
			return nil, e
		}
		if beforeState.ActiveState == "failed" {
			return nil, errors.New("PM2 原服务失败，请先显式停止或启动并核对，再保存配置")
		}
		previous, e := backupFile(path)
		if e != nil {
			return nil, e
		}
		if in.Entry != "" {
			app.Entry = in.Entry
		}
		if in.Port != 0 {
			app.Port = in.Port
		}
		if !core.ValidFilePath(app.Entry, false) || !strings.HasSuffix(app.Entry, ".js") || app.Port < 1024 || app.Port > 65535 {
			return nil, errors.New("PM2 入口或端口无效")
		}
		if in.Instances != 0 {
			app.Instances = in.Instances
		}
		if in.MemoryMB != 0 {
			app.MemoryMB = in.MemoryMB
		}
		app.Instances, app.MemoryMB, e = pm2Limits(app.Instances, app.MemoryMB)
		if e != nil {
			return nil, e
		}
		f, e := s.openFiles(app.SiteID)
		if e != nil {
			return nil, e
		}
		defer f.Close()
		entry, e := regularFile(f.public, app.Entry)
		if e != nil {
			return nil, e
		}
		entry.Close()
		var old pm2App
		if e = json.Unmarshal(previous.data, &old); e != nil {
			return nil, e
		}
		if app.Port != old.Port {
			listener, e := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", app.Port))
			if e != nil {
				return nil, errors.New("新端口已占用")
			}
			listener.Close()
			paths, _ := filepath.Glob(filepath.Join(dir, "*.json"))
			for _, p := range paths {
				var other pm2App
				if e = moduleRead(p, &other); e != nil {
					return nil, e
				}
				if other.ID != app.ID && other.Port == app.Port {
					return nil, errors.New("新端口已被其他受管项目分配")
				}
			}
		}
		currentState, e := s.readPM2UnitState(ctx, unit)
		if e != nil || currentState != beforeState {
			return nil, errors.New("PM2 运行状态在保存前已变化，未修改项目；请刷新后重试")
		}
		app.Revision++
		if e = s.patchPM2Environment(&app, in.EnvironmentPatch); e != nil {
			return nil, e
		}
		return s.applyPM2Configuration(ctx, in, previous.data, app, beforeState)
	case "start", "stop", "restart":
		return s.controlPM2(ctx, app, action, unit)
	case "logs":
		out, e := s.Config.Run(ctx, "/usr/bin/journalctl", "-u", unit, "-n", "100", "--no-pager", "-o", "cat")
		return map[string]any{"logs": out}, e
	case "delete":
		if _, e := s.Config.Run(ctx, "/usr/bin/systemctl", "disable", "--now", unit); e != nil {
			return nil, e
		}
		return map[string]any{"deleted": app.ID, "site_files_retained": true}, os.Remove(path)
	}
	return nil, errors.New("PM2 操作无效")
}

func (s *Service) ensureModuleSiteIdentity(ctx context.Context, id string) error {
	f, e := s.openFiles(id)
	if e != nil {
		return e
	}
	defer f.Close()
	if _, e = s.Config.Run(ctx, "/usr/bin/systemctl", "start", "panel-site-user@"+id+".service"); e != nil {
		return e
	}
	account, e := user.Lookup(siteUser(id))
	if e != nil {
		return e
	}
	uid, _ := strconv.Atoi(account.Uid)
	gid, _ := strconv.Atoi(account.Gid)
	if uid < 1 || f.uid != 0 && f.uid != uid {
		return errors.New("网站用户归属不匹配")
	}
	web, e := user.LookupGroup("www-data")
	if e != nil {
		return e
	}
	webgid, _ := strconv.Atoi(web.Gid)
	count := 0
	e = fs.WalkDir(f.public.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		count++
		if count > 10000 {
			return errors.New("网站文件数量超过身份准备上限")
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		file, err := f.public.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer file.Close()
		st, err := file.Stat()
		if err != nil {
			return err
		}
		if !st.Mode().IsRegular() && !st.IsDir() {
			return errors.New("网站中存在特殊文件")
		}
		stat := st.Sys().(*syscall.Stat_t)
		if st.Mode().IsRegular() && stat.Nlink > 1 {
			return errors.New("拒绝修改多重硬链接文件的归属")
		}
		return file.Chown(uid, webgid)
	})
	if e != nil {
		return e
	}
	if e = f.root.MkdirAll("private", 0700); e != nil {
		return e
	}
	private, e := f.root.OpenFile("private", os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return e
	}
	defer private.Close()
	return private.Chown(uid, gid)
}
func ServePM2(id string) error {
	if !moduleResourceID.MatchString(id) {
		return errors.New("PM2 标识无效")
	}
	s := New(Config{SitesDir: "/srv/panel/sites"})
	check, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := s.pm2RootVendorReady(check); err != nil {
		return err // Before decrypting credentials, changing identities or executing JavaScript.
	}
	if e := s.checkPM2ConfigurationStart(context.Background(), id); e != nil {
		return e
	}
	var app pm2App
	if e := moduleRead(filepath.Join(s.moduleDir("pm2-manager"), "apps", id+".json"), &app); e != nil {
		return e
	}
	if app.ID != id || !core.ValidID(app.SiteID) || !core.ValidFilePath(app.Entry, false) || app.Port < 1024 || app.Port > 65535 {
		return errors.New("PM2 清单无效")
	}
	instances, memoryMB, limitErr := pm2Limits(app.Instances, app.MemoryMB)
	if limitErr != nil {
		return limitErr
	}
	app.Instances, app.MemoryMB = instances, memoryMB
	environment, e := s.readPM2Environment(app)
	if e != nil {
		return e
	}
	f, e := s.openFiles(app.SiteID)
	if e != nil {
		return e
	}
	defer f.Close()
	entry, e := regularFile(f.public, app.Entry)
	if e != nil {
		return e
	}
	entry.Close()
	account, e := user.Lookup(siteUser(app.SiteID))
	if e != nil {
		return e
	}
	uid, _ := strconv.Atoi(account.Uid)
	gid, _ := strconv.Atoi(account.Gid)
	if uid < 1 {
		return errors.New("PM2 用户无效")
	}
	home := filepath.Join(s.Config.SitesDir, app.SiteID, "private", "pm2-"+id)
	if e = os.MkdirAll(home, 0700); e != nil {
		return e
	}
	if e = os.Chown(home, uid, gid); e != nil {
		return e
	}
	if e = syscall.Setgroups([]int{gid}); e != nil {
		return e
	}
	if e = syscall.Setgid(gid); e != nil {
		return e
	}
	if e = syscall.Setuid(uid); e != nil {
		return e
	}
	project := filepath.Join(s.Config.SitesDir, app.SiteID, "public")
	if e = os.Chdir(project); e != nil {
		return e
	}
	binary := pm2NodeBinaryOn(runtimecatalog.HostPlatform())
	return syscall.Exec(binary, []string{binary, appNativeRoot + "/pm2/node_modules/pm2/bin/pm2-runtime", "start", app.Entry, "--name", id, "--instances", strconv.Itoa(app.Instances), "--max-memory-restart", strconv.Itoa(app.MemoryMB) + "M"}, pm2Environment(binary, home, app.Port, environment))
}

type nfsMount struct {
	ID       string `json:"id"`
	Source   string `json:"source"`
	ReadOnly bool   `json:"read_only"`
	Port     int    `json:"port,omitempty"`
}

func validNFSSource(source string) bool {
	host, path, ok := strings.Cut(source, ":")
	if strings.HasPrefix(source, "[") {
		end := strings.Index(source, "]:")
		if end < 2 {
			return false
		}
		host, path, ok = source[1:end], source[end+2:], true
		ip := net.ParseIP(host)
		if ip == nil || ip.To4() != nil || ip.IsUnspecified() || ip.IsMulticast() {
			return false
		}
	} else {
		if ip := net.ParseIP(host); ip != nil {
			if ip.To4() == nil || ip.IsUnspecified() || ip.IsMulticast() {
				return false
			}
		} else if !core.ValidDomain(host) {
			return false
		}
	}
	return ok && strings.HasPrefix(path, "/") && !strings.Contains(path, "..") && !strings.ContainsAny(path, " \\\t\r\n\x00;:") && len(source) < 512
}
func nfsClientTransport(source string) string {
	if strings.HasPrefix(source, "[") {
		return "tcp6"
	}
	return "tcp"
}
func (s *Service) moduleNFS(ctx context.Context, action string, in core.AppModuleInput) (any, error) {
	if strings.HasPrefix(action, "server-") || strings.HasPrefix(action, "export-") {
		return s.moduleNFSServer(ctx, action, in)
	}
	lock, err := s.lockNFSFile("clients.lock")
	if err != nil {
		return nil, err
	}
	defer lock.Close()
	dir := filepath.Join(s.moduleDir("nfs-manager"), "mounts")
	if action == "run" {
		paths, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		var stats []byte
		if len(paths) > 0 {
			stats, _ = readModuleProcFile(s.systemPath("/proc/self/mountstats"), 2<<20)
		}
		out := []any{}
		for _, p := range paths {
			var m nfsMount
			if e := moduleRead(p, &m); e != nil {
				return nil, e
			}
			mounted, _ := s.Config.Run(ctx, "/usr/bin/systemctl", "is-active", "panel-nfs@"+m.ID)
			present, mountErr := s.nfsMountStatus(m)
			entry := map[string]any{"mount": m, "state": strings.TrimSpace(mounted), "path": "/srv/panel/nfs/" + m.ID, "actual_mounted": present && mountErr == nil}
			if present && mountErr == nil && len(stats) > 0 {
				if counters, ok := nfsMountIO(stats, "/srv/panel/nfs/"+m.ID, m.Source); ok {
					if stillMounted, check := s.nfsMountStatus(m); check == nil && stillMounted {
						entry["mount_io"] = counters
					}
				}
			}
			if mountErr != nil {
				entry["mount_error"] = mountErr.Error()
				if present {
					entry["kernel_mount_present"] = true
				}
			}
			out = append(out, entry)
		}
		return map[string]any{"mounts": out}, nil
	}
	if !moduleResourceID.MatchString(in.ResourceID) {
		return nil, errors.New("挂载标识无效")
	}
	path := filepath.Join(dir, in.ResourceID+".json")
	unit := "panel-nfs@" + in.ResourceID + ".service"
	if action == "mount" {
		if !validNFSSource(in.Source) || in.Port < 0 || in.Port > 65535 {
			return nil, errors.New("NFS 来源地址无效")
		}
		if exists(path) {
			return nil, errors.New("挂载已存在")
		}
		paths, err := filepath.Glob(filepath.Join(dir, "*.json"))
		if err != nil || len(paths) >= 64 {
			return nil, errors.New("NFS 客户端最多登记 64 个挂载")
		}
		candidate := nfsMount{ID: in.ResourceID, Source: in.Source, ReadOnly: in.ReadOnly, Port: in.Port}
		if present, err := s.nfsMountStatus(candidate); err != nil || present {
			return nil, errors.New("挂载目录已有外部或未登记挂载；不接管、不删除原挂载")
		}
		if e := moduleWrite(path, nfsMount{ID: in.ResourceID, Source: in.Source, ReadOnly: in.ReadOnly, Port: in.Port}); e != nil {
			return nil, e
		}
		if _, e := s.Config.Run(ctx, "/usr/bin/systemctl", "enable", "--now", unit); e != nil {
			// Keep the manifest if cleanup failed; never leave an enabled unit
			// with a deleted record after an incomplete mount.
			_, stopErr := s.Config.Run(context.WithoutCancel(ctx), "/usr/bin/systemctl", "disable", "--now", unit)
			var saved nfsMount
			readErr := moduleRead(path, &saved)
			present, mountErr := s.nfsMountStatus(saved)
			if stopErr == nil && readErr == nil && mountErr == nil && !present {
				_ = os.Remove(path)
			}
			return nil, e
		}
		var saved nfsMount
		if e := moduleRead(path, &saved); e != nil {
			return nil, e
		}
		if present, e := s.nfsMountStatus(saved); e != nil || !present {
			return nil, errors.New("NFS 单元已启动但真实受管挂载未验证；记录已保留")
		}
		return map[string]any{"mounted": in.ResourceID, "path": "/srv/panel/nfs/" + in.ResourceID}, nil
	}
	if action == "unmount" {
		var m nfsMount
		if e := moduleRead(path, &m); e != nil {
			return nil, errors.New("挂载不存在")
		}
		present, e := s.nfsMountStatus(m)
		if e != nil {
			return nil, e
		}
		if present {
			// Re-arm ExecStop after a prior busy-unmount failure. The fixed
			// mount helper accepts only the already matching kernel mount;
			// it does not stack or replace an existing mount.
			if _, e = s.Config.Run(ctx, "/usr/bin/systemctl", "start", unit); e != nil {
				return nil, e
			}
		}
		if _, e := s.Config.Run(ctx, "/usr/bin/systemctl", "disable", "--now", unit); e != nil {
			return nil, e
		}
		if present, e := s.nfsMountStatus(m); e != nil || present {
			return nil, errors.New("NFS 挂载仍存在或身份不可验证；未删除配置，不使用强制卸载")
		}
		return map[string]any{"unmounted": m.ID}, os.Remove(path)
	}
	return nil, errors.New("NFS 操作无效")
}
func NFSMountOperation(id string, unmount bool) error {
	if !moduleResourceID.MatchString(id) {
		return errors.New("挂载标识无效")
	}
	s := New(Config{})
	lock, err := s.lockNFSFile("client-helper.lock")
	if err != nil {
		return err
	}
	defer lock.Close()
	var m nfsMount
	if e := moduleRead(filepath.Join(s.moduleDir("nfs-manager"), "mounts", id+".json"), &m); e != nil {
		return e
	}
	if m.ID != id || !validNFSSource(m.Source) || m.Port < 0 || m.Port > 65535 {
		return errors.New("挂载清单无效")
	}
	target := filepath.Join("/srv/panel/nfs", id)
	if e := os.MkdirAll(target, 0700); e != nil {
		return e
	}
	if e := ordinary(target, true); e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if unmount {
		present, e := s.nfsMountStatus(m)
		if e != nil || !present {
			return e
		}
		_, e = s.moduleCommand(ctx, 25*time.Second, "/usr/bin/umount", target)
		return e
	}
	if present, e := s.nfsMountStatus(m); e != nil || present {
		return e
	}
	runtime, e := s.nfsRuntime()
	if e != nil {
		return e
	}
	command, args, e := nfsClientMountCommand(runtime, m)
	if e != nil {
		return e
	}
	_, e = s.moduleCommand(ctx, 25*time.Second, command, args...)
	if e != nil {
		return e
	}
	if present, e := s.nfsMountStatus(m); e != nil || !present {
		return errors.New("NFS mount 命令完成，但实际受管挂载未通过验证")
	}
	return nil
}

func (s *Service) apacheModuleWAF(ctx context.Context, install bool) error {
	if err := s.sharedWebMutationGuard(); err != nil {
		return err
	}
	release, e := apacheRelease()
	if e != nil {
		return e
	}
	path := filepath.Join(s.moduleDir("apache-waf"), "rules.conf")
	old, e := backupFile(path)
	if e != nil {
		return e
	}
	config, e := backupFile(s.Config.ApacheSiteConfig)
	if e != nil {
		return e
	}
	if !config.existed {
		return errors.New("请先创建一个 Apache 网站")
	}
	if install {
		rules := apacheWAFInitialRules
		if e = atomicWrite(path, []byte(rules), 0644); e != nil {
			return e
		}
		updated := regexp.MustCompile(`(?ms)^<VirtualHost[^>]+>.*?</VirtualHost>`).ReplaceAllStringFunc(string(config.data), func(block string) string {
			if strings.Contains(block, apacheWAFInclude) {
				return block
			}
			return strings.Replace(block, "\n", "\n  "+apacheWAFInclude, 1)
		})
		if e = atomicWrite(s.Config.ApacheSiteConfig, []byte(updated), 0644); e != nil {
			return e
		}
	} else {
		if e = os.Remove(path); e != nil && !errors.Is(e, os.ErrNotExist) {
			return e
		}
	}
	if _, e = s.Config.Run(ctx, release.CLI(), "-t", "-f", s.Config.ApacheSiteConfig); e == nil {
		_, e = s.Config.Run(ctx, "/usr/bin/systemctl", "restart", "panel-apache")
	}
	if e != nil {
		_ = restoreFiles([]fileBackup{old, config})
		_, _ = s.Config.Run(context.Background(), "/usr/bin/systemctl", "restart", "panel-apache")
	}
	return e
}
func (s *Service) apacheWAFReport(ctx context.Context) (any, error) {
	r, e := apacheRelease()
	if e != nil {
		return nil, e
	}
	out, e := s.Config.Run(ctx, r.CLI(), "-t", "-f", s.Config.ApacheSiteConfig)
	return map[string]any{"syntax_ok": e == nil, "output": out, "rules": filepath.Join(s.moduleDir("apache-waf"), "rules.conf")}, e
}

func (s *Service) enableAnalyticsLogs(ctx context.Context) error {
	if err := s.sharedWebMutationGuard(); err != nil {
		return err
	}
	nginx, e := s.nginxBinary()
	if e != nil {
		return e
	}
	previous, e := backupFile(s.Config.NginxConf)
	if e != nil {
		return e
	}
	source := string(previous.data)
	// Current request-ID statistics already owns this exact log format and
	// private loaded-worker probe. Observe it without rewriting its source,
	// installed receipt, nonce or historical request identity.
	if strings.Contains(source, statisticsNginxRequestFormat) {
		reader, err := s.statisticsLogReadLockContext(ctx)
		if err != nil {
			return err
		}
		defer reader.Close()
		stable, err := s.statisticsLogTransactionService().statisticsLogStableBackup(s.Config.NginxConf)
		if err != nil || !stable.existed || string(stable.data) != source {
			return errors.New("统计日志配置在核对前变化，原配置保留")
		}
		if _, changed, err := statisticsRequestIDNginxConfig(stable.data); err != nil || changed {
			return errors.New("已有请求标识日志格式不可核对，未降级或重写")
		}
		nonce, err := statisticsHealthConfigNonce(stable.data, s.statisticsHealthSocket())
		if err != nil || nonce == "" {
			return errors.New("请求标识日志缺少原生生效证据，未重写原配置")
		}
		return s.waitStatisticsHealth(ctx, stable.data)
	}
	pattern := regexp.MustCompile(`(?m)^\s*log_format panel_site escape=json '[^\n]*';`)
	if !pattern.MatchString(source) {
		return errors.New("找不到受管网站日志格式，拒绝改写自定义日志配置")
	}
	line := `  log_format panel_site escape=json '{"time":"$time_iso8601","remote":"$remote_addr","method":"$request_method","path":"$panel_log_path","status":$status,"bytes":$body_bytes_sent,"seconds":$request_time,"agent":"$http_user_agent","referer":"$panel_log_referer"}';`
	socket := s.systemPath("/run/panel-nginx/analytics-ready.sock")
	token := core.Hash(line)
	verification := fmt.Sprintf("\n  # panel analytics readiness begin\n  server { listen %s; server_name localhost; access_log off; location = %s { add_header X-Panel-Analytics-Ready %s always; return 204; } location / { return 404; } }\n  # panel analytics readiness end", strconv.Quote("unix:"+socket), analyticsReadyPath, token)
	if strings.TrimSpace(pattern.FindString(source)) == strings.TrimSpace(line) && strings.Contains(source, verification) {
		return waitAnalyticsApplied(ctx, socket, token)
	}
	if e = os.MkdirAll(filepath.Dir(socket), 0750); e != nil {
		return e
	}
	// Replace only our own readiness block; leave all custom configuration intact.
	readyBlock := regexp.MustCompile(`(?m)\n  # panel analytics readiness begin\n[^\n]*\n  # panel analytics readiness end`)
	source = readyBlock.ReplaceAllString(source, "")
	source = pattern.ReplaceAllStringFunc(source, func(string) string { return line })
	if !strings.Contains(source, "map $http_referer $panel_log_referer") {
		source = strings.Replace(source, line, line+"\n  map $http_referer $panel_log_referer { ~^(?<panel_referer_base>[^?]*) $panel_referer_base; default ''; }", 1)
	}
	source = strings.Replace(source, line, line+verification, 1)
	if e = atomicWrite(s.Config.NginxConf, []byte(source), previous.mode); e != nil {
		return e
	}
	if _, e = s.validateNginxFile(ctx, nginx, s.Config.NginxConf); e == nil {
		_, e = s.Config.Run(ctx, "/usr/bin/systemctl", "reload", "nginx")
	}
	if e == nil {
		e = waitAnalyticsApplied(ctx, socket, token)
	}
	if e != nil {
		_ = restoreFiles([]fileBackup{previous})
		_, _ = s.Config.Run(context.Background(), "/usr/bin/systemctl", "reload", "nginx")
	}
	return e
}

func (s *Service) appDependencyReady(id string) bool {
	switch id {
	case "apache-waf":
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return s.apacheBodyBuildReady(ctx) == nil
	case "network-threat-detection":
		runtime, err := s.threatIDSRuntime()
		if err != nil || threatIDSRequireSupported(runtime.Package.Version) != nil || s.threatIDSUpgradeNoPending() != nil {
			return false
		}
		_, err = s.threatIDSUnitRecord(runtime)
		return err == nil
	case "website-analytics":
		return s.wafBuildPackagesReady(analyticsHTMLBuildDependencies)
	case "nginx-waf":
		return s.wafCurrentBuildDependenciesReady()
	case "pure-ftpd":
		return s.validateFTPRuntime() == nil
	case "pm2-manager":
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return s.pm2RootVendorReady(ctx) == nil
	case "nfs-manager":
		v, err := s.nfsRuntime()
		return err == nil && (v.Format == 2 || exists(s.systemPath("/sbin/mount.nfs")) || exists(s.systemPath("/usr/sbin/mount.nfs")))
	}
	return false
}

func makePM2Readable(dir string) error {
	if e := os.Chmod(appNativeRoot, 0755); e != nil {
		return e
	}
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.IsDir() && d.Name() == ".cache" {
			return fs.SkipDir
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		st, e := d.Info()
		if e != nil {
			return e
		}
		mode := os.FileMode(0644)
		if d.IsDir() || st.Mode().Perm()&0111 != 0 {
			mode = 0755
		}
		return os.Chmod(path, mode)
	})
}
func (s *Service) appDependencyRoutes(m *http.ServeMux) {
	for _, method := range []string{"GET", "POST"} {
		m.HandleFunc(method+" /v1/app-dependencies/{id}", func(w http.ResponseWriter, r *http.Request) {
			id := r.PathValue("id")
			if id != "pure-ftpd" && id != "pm2-manager" && id != "nfs-manager" && id != "nginx-waf" && id != "website-analytics" && id != "network-threat-detection" && id != "apache-waf" {
				respond(w, 400, map[string]string{"error": "依赖标识无效"})
				return
			}
			unit := "panel-app-dependencies@" + id
			if id == "pm2-manager" && r.Method == "POST" {
				if err := s.pm2RootVendorPreparationAllowed(); err != nil {
					respond(w, 409, map[string]string{"error": err.Error()})
					return
				}
			}
			state, _ := s.Config.Run(r.Context(), "/usr/bin/systemctl", "show", "--property=ActiveState", "--value", unit)
			state = strings.TrimSpace(state)
			if state == "activating" || state == "active" {
				respond(w, 200, map[string]string{"state": "running"})
				return
			}
			ready := s.appDependencyReady(id)
			if id == "nfs-manager" {
				ready = s.nfsPrivateClientReady()
			}
			if ready {
				respond(w, 200, map[string]string{"state": "ready"})
				return
			}
			if r.Method == "POST" && state != "activating" && state != "active" {
				if _, e := s.Config.Run(r.Context(), "/usr/bin/systemctl", "start", "--no-block", unit); e != nil {
					respond(w, 409, map[string]string{"error": e.Error()})
					return
				}
				state = "activating"
			}
			if state == "failed" {
				respond(w, 200, map[string]string{"state": "failed", "error": "请查看 journalctl -u " + unit})
				return
			}
			respond(w, 200, map[string]string{"state": "running"})
		})
	}
}
