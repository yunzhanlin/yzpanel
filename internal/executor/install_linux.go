//go:build linux

package executor

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const installState = "/var/lib/panel-executor/installs"

type InstallStatus struct {
	PreviousAttemptID string                        `json:"previous_attempt_id,omitempty"`
	PreviousRecordSHA string                        `json:"previous_record_sha256,omitempty"`
	Verification      *runtimeCompletedVerification `json:"completion_verification,omitempty"`
	AttemptID         string                        `json:"attempt_id,omitempty"`
	ExtensionID       string                        `json:"extension_id,omitempty"`
	JobID             string                        `json:"job_id"`
	ReleaseID         string                        `json:"release_id"`
	State             string                        `json:"state"`
	Error             string                        `json:"error"`
	Steps             []core.Step                   `json:"steps"`
}
type RuntimeManifest struct {
	Release            runtimecatalog.Release  `json:"release"`
	Architecture       string                  `json:"architecture"`
	InstalledAt        string                  `json:"installed_at"`
	Extensions         []string                `json:"extensions"`
	Configure          []string                `json:"configure"`
	BuildTransforms    []RuntimeBuildTransform `json:"build_transforms,omitempty"`
	CompilerCollection string                  `json:"compiler_collection,omitempty"`

	CompilerPolicy *RuntimeCompilerPolicy `json:"compiler_policy,omitempty"`
	Publication    *RuntimePHPPublication `json:"publication,omitempty"`
}

func installPath(id string) string { return filepath.Join(installState, id+".json") }
func readInstall(id string) (InstallStatus, error) {
	var st InstallStatus
	if !core.ValidID(id) {
		return st, errors.New("无效任务标识")
	}
	b, e := readRuntimeInstallRecordBytes(id)
	if e == nil {
		e = json.Unmarshal(b, &st)
	}
	if e == nil {
		e = validateRuntimeInstallStatus(st, id)
	}
	return st, e
}
func writeInstall(st InstallStatus) error {
	if e := validateRuntimeInstallStatus(st, st.JobID); e != nil {
		return e
	}
	root, e := runtimeInstallRecordRoot()
	if e != nil {
		return e
	}
	defer root.Close()
	if _, e = readRuntimeInstallPrivateFile(root, st.JobID+".json"); e != nil && !errors.Is(e, os.ErrNotExist) {
		return e
	}
	b, e := json.Marshal(st)
	if e != nil {
		return e
	}
	if len(b) > runtimeInstallRecordLimit {
		return errors.New("安装记录超限，未覆盖原件")
	}
	return atomicWrite(installPath(st.JobID), b, 0600)
}
func LoadRuntime(id string) (RuntimeManifest, error) {
	var m RuntimeManifest
	r, ok := runtimecatalog.Find(id)
	if !ok {
		return m, errors.New("版本不在已审核目录中")
	}
	b, e := os.ReadFile(filepath.Join(r.Prefix(), ".panel-runtime.json"))
	if e != nil {
		return m, e
	}
	if e = json.Unmarshal(b, &m); e != nil {
		return m, e
	}
	legacy := reviewedLegacyPHPRelease(m.Release, r) && m.CompilerCollection == ""
	if (m.Release != r && !legacy) || m.Architecture != runtime.GOARCH {
		return m, errors.New("运行时清单与版本或架构不匹配")
	}
	if legacy {
		// Read the original Root publication, without upgrading its historical
		// compiler contract, rewriting metadata, or granting a new build receipt.
		if e = verifyLegacyPHPRuntime(r, m, b); e != nil {
			return m, e
		}
	} else {
		if e = validateRuntimePHPBuildTransforms(r, m.BuildTransforms); e != nil {
			return m, e
		}
		if e = validateRuntimeCompilerCollection(r, m.CompilerCollection); e != nil {
			return m, e
		}
	}
	binaries := []string{r.CLI()}
	if r.Family == "php" {
		binaries = append(binaries, r.FPM())
	}
	if r.Family == "mysql" {
		binaries = append(binaries, r.Prefix()+"/bin/mysqld", r.Prefix()+"/bin/mysqldump")
	}
	if r.Family == "mariadb" {
		binaries = append(binaries, r.Prefix()+"/bin/mariadbd", r.Prefix()+"/bin/mariadb-dump", r.Prefix()+"/scripts/mariadb-install-db")
	}
	if r.Family == "docker" {
		binaries = append(binaries, "/usr/libexec/docker/cli-plugins/docker-compose")
	}
	if r.Family == "redis" {
		binaries = append(binaries, r.Prefix()+"/bin/redis-cli")
	}
	if r.Family == "apache" {
		binaries = append(binaries, r.Prefix()+"/bin/apachectl")
	}
	for _, p := range binaries {
		if e = ordinary(p, false); e != nil {
			return m, e
		}
	}
	return m, nil
}
func startInstall(ctx context.Context, id, release string, retry bool) (InstallStatus, error) {
	return startInstallOperation(ctx, id, release, "", retry)
}
func startInstallOperation(ctx context.Context, id, release, extension string, retry bool) (InstallStatus, error) {
	return startInstallAttemptOperation(ctx, id, release, extension, "", retry)
}
func startInstallAttemptOperation(ctx context.Context, id, release, extension, attempt string, retry bool) (InstallStatus, error) {
	st := InstallStatus{JobID: id, ReleaseID: release, ExtensionID: extension, State: "queued", Steps: []core.Step{}}
	lock, lockErr := runtimeUseLock()
	if lockErr != nil {
		return st, lockErr
	}
	defer lock.Close()
	if !core.ValidID(id) || attempt != "" && !core.ValidID(attempt) {
		return st, errors.New("无效任务标识")
	}
	if _, ok := runtimecatalog.Find(release); !ok {
		return st, errors.New("版本尚未支持安装")
	}
	if extension != "" {
		r, ok := runtimecatalog.Find(release)
		if !ok || r.Family != "php" {
			return st, errors.New("无效 PHP 版本")
		}
		if _, ok := runtimecatalog.FindExtension(extension); !ok {
			return st, errors.New("扩展不在固定版本目录中")
		}
		if _, e := LoadRuntime(release); e != nil {
			return st, errors.New("请先安装目标 PHP 版本")
		}
	}
	if e := os.MkdirAll(installState, 0700); e != nil {
		return st, e
	}
	startLock, e := runtimeInstallStartLock(ctx)
	if e != nil {
		return st, e
	}
	defer startLock.Close()
	old, e := readInstall(id)
	if e == nil {
		if old.ReleaseID != release || old.ExtensionID != extension {
			return st, errors.New("任务与版本不匹配")
		}
		// A durable attempt is issued by an explicit Core request. Replaying
		// that identity, or resuming a legacy task, is observation only even
		// when an old worker sends retry=true after a transport failure.
		if attempt == "" || attempt == old.AttemptID {
			return readRuntimeInstallStatusUnlocked(ctx, id, RunCommand)
		}
		if !retry {
			return old, errors.New("新的安装尝试需要显式重试原任务")
		}
		used, usedErr := runtimeInstallAttemptAlreadyRetained(id, attempt)
		if usedErr != nil {
			return old, usedErr
		}
		if used {
			return old, errors.New("该安装尝试已结束并保留，未重放旧构建")
		}
		seen, observeErr := observeRuntimeInstallUnit(ctx, id, release, RunCommand)
		if observeErr != nil {
			return old, observeErr
		}
		if seen.Load != "loaded" || !seen.terminal() {
			return old, errors.New("原安装服务仍在运行、排队或状态不可核实，未重新启动")
		}
		if old.State == "succeeded" {
			return reconcileSuccessfulInstall(ctx, id, attempt, old)
		}
		if e = retainRuntimeInstallAttempt(id, old); e != nil {
			return old, e
		}
		st.PreviousAttemptID = old.AttemptID
	} else if !errors.Is(e, os.ErrNotExist) {
		return st, e
	}
	st.AttemptID = attempt
	if st.AttemptID == "" {
		st.AttemptID = core.ID()
	}
	if e = writeInstall(st); e != nil {
		return st, e
	}
	unit := runtimeInstallUnitName(id, release)
	_, e = RunCommand(ctx, "/usr/bin/systemctl", "start", "--no-block", unit)
	return st, e
}

// InstallJob runs in a dedicated systemd service. Compile commands run as the
// unprivileged build account; only verified staged files are promoted as root.
func InstallJob(id string) (ret error) {
	st, e := readInstall(id)
	if e != nil {
		return e
	}
	if e = runtimeInstallExecutionUnit(id); e != nil {
		return e
	}
	r, ok := runtimecatalog.Find(st.ReleaseID)
	if !ok {
		return errors.New("unknown release")
	}
	if st.State != "queued" || !core.ValidID(st.AttemptID) {
		return errors.New("只有已排队且编号明确的原生尝试可以执行，原回执保持")
	}
	st.State = "running"
	st.Error = ""
	var activeAttempt *runtimeBuildAttempt
	add := func(msg string) error {
		st.Steps = append(st.Steps, core.Step{Time: core.Now(), Message: msg})
		if activeAttempt != nil {
			if err := appendRuntimeAttemptLog(*activeAttempt, core.Now()+" "+msg+"\n"); err != nil {
				return err
			}
		}
		return writeInstall(st)
	}
	defer func() {
		if activeAttempt != nil {
			message := "安装结束；实际产物校验已完成"
			if ret != nil {
				message = "安装失败：" + ret.Error()
			}
			ret = errors.Join(ret, appendRuntimeAttemptLog(*activeAttempt, core.Now()+" "+message+"\n"))
		}
		if ret != nil {
			st.State = "failed"
			st.Error = ret.Error()
			st.Steps = append(st.Steps, core.Step{Time: core.Now(), Message: ret.Error()})
		} else {
			st.State = "succeeded"
		}
		if e := writeInstall(st); e != nil && ret == nil {
			ret = e
		}
	}()
	if e = add("核对固定版本目录，等待源码构建锁"); e != nil {
		return e
	}
	buildTimeout := runtimeBuildTimeout(r.Family)
	if st.ExtensionID != "" {
		buildTimeout = 30 * time.Minute
	}
	if r.Family == "docker" {
		buildTimeout = 20 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), buildTimeout)
	defer cancel()
	lock, e := acquireRuntimeNativeBuildSerialization(ctx)
	if e != nil {
		return e
	}
	defer lock.Close()
	// Binary downloads use bounded streaming paths. Apply source-build
	// admission before configuration, extraction, or extension compilation.
	if st.ExtensionID != "" || r.Family == "php" || r.Family == "nginx" || r.Family == "apache" || r.Family == "redis" {
		if st.ExtensionID == "" {
			if _, e = LoadRuntime(r.ID); e == nil {
				if _, e = verifyExistingNativeRuntime(ctx, r, ""); e != nil {
					return e
				}
				return add("该精确版本已安装，核对清单与程序文件通过")
			}
		}
		available, resourceErr := admitRuntimeReleaseBuild(r, st.ExtensionID, os.ReadFile)
		if resourceErr != nil {
			return resourceErr
		}
		if e = add(fmt.Sprintf("已核对实际任务及上级资源限制，可用构建内存约 %d MiB；内存不足时停止此任务，处理后可在原任务重试", available>>20)); e != nil {
			return e
		}
	}
	attempt, e := prepareRuntimeBuildAttempt(st)
	if e != nil {
		return e
	}
	ctx = context.WithValue(ctx, runtimeAttemptContextKey{}, attempt)
	activeAttempt = &attempt
	for _, step := range st.Steps {
		if e = appendRuntimeAttemptLog(attempt, step.Time+" "+step.Message+"\n"); e != nil {
			return e
		}
	}
	if st.ExtensionID != "" {
		ext, ok := runtimecatalog.FindExtension(st.ExtensionID)
		if !ok {
			return errors.New("扩展不在固定目录中")
		}
		return installPHPExtension(ctx, r, ext, id, add)
	}
	if r.Family == "docker" {
		return installDocker(ctx, r, id, add)
	}
	if _, e = LoadRuntime(r.ID); e == nil {
		if _, e = verifyExistingNativeRuntime(ctx, r, ""); e != nil {
			return e
		}
		return add("该精确版本已安装，核对清单与程序文件通过")
	}
	if e = runtimecatalog.RuntimeInstallAdmission(r); e != nil {
		return e
	}
	if e = admitRuntimePHPWorkerMemory(r); e != nil {
		return e
	}
	ctx, e = withRuntimePHPCompilerGC(ctx, r)
	if e != nil {
		return e
	}
	compilerPolicy, e := runtimePHPCompilerGCPolicy(ctx)
	if e != nil {
		return e
	}
	if r.Family == "mysql" {
		return installMySQL(ctx, r, id, add)
	}
	if r.Family == "mariadb" {
		return installMariaDB(ctx, r, id, add)
	}
	if r.Family == "redis" {
		return installRedis(ctx, r, id, add)
	}
	if r.Family == "node" {
		return installNode(ctx, r, id, add)
	}
	if r.Family == "apache" && !nativeWAFService().wafBuildPackagesReady([]string{"libapr1-dev", "libaprutil1-dev", "libnghttp2-dev"}) {
		return errors.New("Apache 编译依赖缺失，未下载或编译源码")
	}
	attempt, e = prepareRuntimeAttemptSource(ctx, r, id, "")
	if e != nil {
		return e
	}
	if e = add("固定摘要源码已保留到本次独立构建目录"); e != nil {
		return e
	}
	work := attempt.Work
	if e = extractSource(attempt.Archive, work); e != nil {
		return e
	}
	sourceName := r.Family + "-" + r.Version
	if r.Family == "apache" {
		sourceName = "httpd-" + r.Version
	}
	source := filepath.Join(work, sourceName)
	// Transform only the two exact, pinned official PHP sources while the
	// freshly extracted tree is root-owned, before any build account can write.
	transforms, err := prepareRuntimePHPBuildSource(r, source)
	if err != nil {
		return err
	}
	if _, e = RunCommand(ctx, "/usr/bin/chown", "-R", "panel-build:panel-build", work); e != nil {
		return e
	}
	stage := filepath.Join(work, "stage")
	flags := []string{"--prefix=" + r.Prefix(), "--with-config-file-path=" + r.Prefix() + "/etc", "--with-config-file-scan-dir=" + r.Prefix() + "/etc/conf.d", "--enable-fpm", "--disable-cgi", "--disable-phpdbg", "--without-pear", "--with-openssl", "--with-curl", "--with-zlib", "--enable-mbstring", "--enable-bcmath", "--enable-sockets", "--enable-pcntl", "--enable-exif", "--enable-ftp", "--with-mysqli=mysqlnd", "--with-pdo-mysql=mysqlnd", "--with-zip", "--enable-intl", "--enable-gd", "--with-jpeg", "--with-freetype"}
	if r.Family == "php" {
		flags = append(flags, "--enable-fileinfo")
		flags = append(flags, phpCompilerConfigureArgs()...)
	}
	if r.Family == "nginx" {
		flags = nginxConfigureFlags(r)
	}

	if r.Family == "apache" {
		flags = []string{"--prefix=" + r.Prefix(), "--enable-so", "--enable-ssl=shared", "--with-ssl", "--enable-http2=shared", "--enable-rewrite=shared", "--enable-remoteip=shared", "--enable-proxy=shared", "--enable-proxy-http=shared", "--enable-proxy-fcgi=shared", "--enable-headers=shared", "--enable-expires=shared", "--enable-deflate=shared", "--enable-status=shared", "--enable-mime=shared", "--enable-dir=shared", "--enable-log-config=shared", "--enable-unixd=shared", "--enable-mpms-shared=all", "--with-mpm=event"}
	}
	logPath := attempt.Log
	if e = add("以独立构建用户配置精确版本及固定模块"); e != nil {
		return e
	}
	if e = buildCommand(ctx, source, logPath, source+"/configure", flags...); e != nil {
		return e
	}
	jobs := runtimeBuildJobs()
	if e = add(fmt.Sprintf("开始源码编译（%d 个并行任务，整体安装期限 %d 分钟）；完整构建日志保存在专用缓存目录", jobs, int(buildTimeout/time.Minute))); e != nil {
		return e
	}
	if e = buildCommand(ctx, source, logPath, "/usr/bin/make", "-j"+strconv.Itoa(jobs)); e != nil {
		return e
	}
	if e = add("编译完成，安装到暂存目录"); e != nil {
		return e
	}
	stageArg := "INSTALL_ROOT=" + stage
	if r.Family == "nginx" || r.Family == "apache" {
		stageArg = "DESTDIR=" + stage
	}
	if e = buildCommand(ctx, source, logPath, "/usr/bin/make", "install", stageArg); e != nil {
		return e
	}
	staged := filepath.Join(stage, r.Prefix())
	if _, e = os.Stat(r.Prefix()); e == nil {
		return errors.New("目标目录已存在但没有匹配的完整清单，请核对后重试")
	}
	parent := filepath.Dir(r.Prefix())
	if e = os.MkdirAll(parent, 0755); e != nil {
		return e
	}
	temp := runtimeInstallPendingPath(r, id, attempt.ID)
	if e = copyBuildTree(staged, temp); e != nil {
		return e
	}
	if r.Family == "php" {
		if e = os.MkdirAll(filepath.Join(temp, "etc/conf.d"), 0755); e != nil {
			return e
		}
		ini := []byte("expose_php=Off\nmemory_limit=128M\nmax_execution_time=60\ndisplay_errors=Off\nlog_errors=On\ndate.timezone=UTC\ncgi.fix_pathinfo=0\nsession.cookie_httponly=1\n")
		if e = atomicWrite(filepath.Join(temp, "etc/php.ini"), ini, 0644); e != nil {
			return e
		}
	}
	candidate := filepath.Join(temp, strings.TrimPrefix(r.CLI(), r.Prefix()+"/"))
	manifest := RuntimeManifest{Release: r, Architecture: runtime.GOARCH, InstalledAt: core.Now(), Extensions: []string{}, Configure: flags, BuildTransforms: transforms, CompilerCollection: nativeCompilerCollectionContract, CompilerPolicy: compilerPolicy}
	if r.Family == "nginx" {
		version, er := RunCommand(ctx, candidate, "-V")
		if er != nil || !nginxVersionAndFlagsMatch(version, r.Version, flags) {
			return fmt.Errorf("Nginx 精确版本校验失败: %v", er)
		}
		for _, flag := range flags {
			if strings.HasPrefix(flag, "--with-") {
				if !strings.Contains(version, flag) {
					return fmt.Errorf("Nginx 缺少构建模块 %s", flag)
				}
				manifest.Extensions = append(manifest.Extensions, strings.TrimPrefix(flag, "--with-"))
			}
		}
	} else if r.Family == "apache" {
		version, er := RunCommand(ctx, candidate, "-v")
		if er != nil || !strings.Contains(version, "Apache/"+r.Version) {
			return fmt.Errorf("Apache 精确版本校验失败: %v", er)
		}
		for _, module := range []string{"mod_ssl.so", "mod_http2.so", "mod_rewrite.so", "mod_remoteip.so", "mod_proxy.so", "mod_proxy_http.so", "mod_proxy_fcgi.so", "mod_headers.so", "mod_expires.so", "mod_deflate.so", "mod_status.so"} {
			if e = ordinary(filepath.Join(temp, "modules", module), false); e != nil {
				return fmt.Errorf("Apache 缺少构建模块 %s: %w", module, e)
			}
			manifest.Extensions = append(manifest.Extensions, strings.TrimSuffix(strings.TrimPrefix(module, "mod_"), ".so"))
		}
	} else {
		version, e := RunCommand(ctx, candidate, "-n", "-r", "echo PHP_VERSION;")
		if e != nil || version != r.Version {
			return fmt.Errorf("CLI 版本核对失败: %s: %v", version, e)
		}
		fpm, err := RunCommand(ctx, filepath.Join(temp, "sbin/php-fpm"), "-n", "-v")
		if err != nil || !runtimePHPFPMVersionMatches(fpm, r.Version) {
			return fmt.Errorf("暂存 PHP-FPM 精确版本核对失败，未发布运行时: %v", err)
		}
		modules, e := RunCommand(ctx, candidate, "-n", "-m")
		if e != nil {
			return e
		}
		for _, line := range strings.Split(modules, "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "[") {
				manifest.Extensions = append(manifest.Extensions, line)
			}
		}
		for _, required := range []string{"mysqli", "pdo_mysql", "mbstring", "curl", "openssl", "zip", "intl", "gd", "fileinfo"} {
			if !strings.Contains("\n"+modules, "\n"+required+"\n") {
				return fmt.Errorf("缺少必需扩展 %s", required)
			}
		}
		manifest.Publication, e = sealRuntimePHPPublication(ctx, r, id, attempt.ID, temp, RunCommand)
		if e != nil {
			return e
		}
		if e = add(core.RuntimePHPPublicationStep); e != nil {
			return e
		}
	}
	b, _ := json.MarshalIndent(manifest, "", "  ")
	if e = atomicWrite(filepath.Join(temp, ".panel-runtime.json"), b, 0644); e != nil {
		return e
	}
	if e = os.Rename(temp, r.Prefix()); e != nil {
		return e
	}
	if e = syncRuntimeDirs(parent, filepath.Dir(parent)); e != nil {
		return e
	}
	return add("独立目录安装完成；精确版本与固定构建模块核对通过")
}

type sourceHTTPError struct{ Status int }

func (e sourceHTTPError) Error() string { return fmt.Sprintf("源码服务器 HTTP %d", e.Status) }

func downloadRuntimeSource(ctx context.Context, r runtimecatalog.Release, dst string) error {
	return downloadRuntimeSourceWith(ctx, r, dst, downloadVerifiedWithLimits)
}

func downloadVerified(ctx context.Context, url, digest, dst string) error {
	return downloadVerifiedWithLimits(ctx, url, digest, dst, sourceDownloadLimits{Total: 8 * time.Minute, BodyIdle: 45 * time.Second})
}
func extractSource(archive, dest string) error {
	f, e := os.Open(archive)
	if e != nil {
		return e
	}
	defer f.Close()
	gz, e := gzip.NewReader(f)
	if e != nil {
		return e
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var total int64
	count := 0
	for {
		h, e := tr.Next()
		if e == io.EOF {
			return nil
		}
		if e != nil {
			return e
		}
		count++
		if h.Size < 0 || h.Size > 512*1024*1024-total {
			return errors.New("源码归档超过解压限制")
		}
		total += h.Size
		if count > 100000 || total > 512*1024*1024 || h.Size < 0 {
			return errors.New("源码归档超过解压限制")
		}
		clean := filepath.Clean(h.Name)
		if !filepath.IsLocal(clean) {
			return errors.New("源码归档路径越界")
		}
		target := filepath.Join(dest, clean)
		switch h.Typeflag {
		case tar.TypeXHeader, tar.TypeXGlobalHeader:
			// archive/tar applies PAX records to the following header. They do
			// not create a filesystem object; the resulting name and link are
			// still checked by the normal path boundary below.
			continue
		case tar.TypeDir:
			if e = os.MkdirAll(target, 0755); e != nil {
				return e
			}
		case tar.TypeReg, tar.TypeRegA:
			if e = os.MkdirAll(filepath.Dir(target), 0755); e != nil {
				return e
			}
			mode := os.FileMode(0644)
			if h.Mode&0111 != 0 {
				mode = 0755
			}
			out, e := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
			if e != nil {
				return e
			}
			_, e = io.CopyN(out, tr, h.Size)
			ce := out.Close()
			if e != nil {
				return e
			}
			if ce != nil {
				return ce
			}
		case tar.TypeSymlink:
			link := filepath.Clean(h.Linkname)
			resolved := filepath.Clean(filepath.Join(filepath.Dir(clean), link))
			if filepath.IsAbs(link) || !filepath.IsLocal(resolved) {
				return fmt.Errorf("源码归档链接越界: %s", h.Name)
			}
			if e = os.MkdirAll(filepath.Dir(target), 0755); e != nil {
				return e
			}
			if e = os.Symlink(h.Linkname, target); e != nil {
				return e
			}
		default:
			return fmt.Errorf("源码归档包含不允许的链接或文件类型: %s", h.Name)
		}
	}
}
func buildCommand(ctx context.Context, dir, logPath, name string, args ...string) (ret error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	compilerPolicy, err := runtimePHPCompilerGCPolicy(ctx)
	if err != nil {
		return err
	}
	if compilerPolicy != nil {
		debug.FreeOSMemory()
		release, _ := runtimecatalog.Find(compilerPolicy.ReleaseID)
		if err := waitRuntimePHPWorkerMemory(ctx, release); err != nil {
			return err
		}
	}
	scope, e := beginRuntimeCompilerScope()
	if e != nil {
		return e
	}
	defer func() { ret = errors.Join(ret, scope.Close()) }()
	file, e := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	defer func() { ret = errors.Join(ret, file.Close()) }()
	stat, e := file.Stat()
	if e != nil {
		return e
	}
	identity, ok := stat.Sys().(*syscall.Stat_t)
	if !ok || !stat.Mode().IsRegular() || stat.Mode().Perm() != 0600 || identity.Uid != 0 || identity.Nlink != 1 || stat.Size() >= 64<<20 {
		return errors.New("私有编译日志类型、权限、所有者或容量不可核实，未执行命令")
	}
	argv := runtimeBuildIdentityArgs(name, args...)
	cmd := exec.CommandContext(ctx, "/usr/sbin/runuser", argv...)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C", "LC_ALL=C", "CFLAGS=-O2", "HOME=" + filepath.Dir(dir), "MAKEFLAGS="}
	if compilerPolicy != nil {
		cmd.Env[3] = "CFLAGS=" + compilerPolicy.CFLAGS
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// Never signal a reused numeric PID or a process group. Only stable
	// references freshly authorized in this exact dedicated service may signal.
	cmd.Cancel = func() error { _, err := scope.signalMembers(); return err }
	cmd.WaitDelay = 3 * time.Second
	out := &boundedBuffer{max: 24 * 1024}
	remaining := int64(64*1024*1024) - stat.Size()
	cmd.Stdout = io.MultiWriter(&strictRuntimeLog{File: file, Remaining: remaining}, out)
	cmd.Stderr = cmd.Stdout
	runErr := cmd.Run()
	leftovers, collectErr := scope.collect()
	diagnosticErr := scope.writeCollectionDiagnostics(file)
	if collectErr != nil || diagnosticErr != nil {
		return errors.Join(runErr, ctx.Err(), collectErr, diagnosticErr)
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("%s 构建超时: %w；原任务保留，查看 %s", filepath.Base(name), ctx.Err(), logPath)
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return fmt.Errorf("%s 构建已取消: %w；原任务保留，查看 %s", filepath.Base(name), ctx.Err(), logPath)
	}
	if runErr != nil {
		return fmt.Errorf("%s 执行失败: %w；查看 %s", filepath.Base(name), runErr, logPath)
	}
	if leftovers {
		return errors.New("编译命令遗留后台子进程；已在本服务内回收，未发布运行时")
	}
	return nil
}
func copyBuildTree(src, dest string) error {
	return copyBuildTreeBounded(src, dest, 256<<20)
}

// Official SQL archives already enforce a 1 GiB extracted-file bound. Some
// supported server binaries exceed the generic compiler-output bound; select
// that existing archive bound only for an exact, reviewed SQL release.
func runtimePromotionFileLimit(r runtimecatalog.Release) (int64, error) {
	want, ok := runtimecatalog.Find(r.ID)
	if !ok || want != r {
		return 0, errors.New("运行时发布版本与固定目录不匹配")
	}
	if r.Family == "mysql" || r.Family == "mariadb" {
		return 1 << 30, nil
	}
	return 256 << 20, nil
}

func copyRuntimeBuildTree(r runtimecatalog.Release, src, dest string) error {
	maximum, err := runtimePromotionFileLimit(r)
	if err != nil {
		return err
	}
	return copyBuildTreeBounded(src, dest, maximum)
}

func copyBuildTreeBounded(src, dest string, maximum int64) error {
	return copyBuildTreeBoundedWithSync(src, dest, maximum, (*os.File).Sync)
}

type cappedLog struct {
	File      *os.File
	Remaining int64
}

func (w *cappedLog) Write(p []byte) (int, error) {
	n := len(p)
	if w.Remaining <= 0 {
		return n, nil
	}
	part := p
	if int64(len(part)) > w.Remaining {
		part = part[:w.Remaining]
	}
	written, e := w.File.Write(part)
	w.Remaining -= int64(written)
	if e != nil {
		return written, e
	}
	return n, nil
}

func runtimeInstallTimeout(release runtimecatalog.Release) time.Duration {
	if release.Family == "php" {
		return 4 * time.Hour
	}
	return 110 * time.Minute
}
func acquireRuntimeBuildLock(ctx context.Context, file *os.File) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EAGAIN) {
			return err
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

type sourceResponseTimeout struct{ cause error }

func (e sourceResponseTimeout) Error() string { return e.cause.Error() }
func (e sourceResponseTimeout) Unwrap() error { return e.cause }

type sourceDownloadLimits struct {
	Total, BodyIdle time.Duration
}

const apacheSourceArchiveBudget = 25 * time.Minute
const phpSecuritySourceBudget = 38 * time.Minute

func runtimeSourceTotalCeiling(url, digest string) time.Duration {
	// This historical release remains pinned in installed manifests. Allow
	// its official archive to finish on a slow link without extending the
	// budget for primary URLs, different source bytes, or any other runtime.
	apache, ok := runtimecatalog.Find("apache-2.4.68")
	if ok && url == runtimecatalog.SourceArchiveURL(apache) && digest == apache.SHA256 {
		return apacheSourceArchiveBudget
	}
	for _, r := range runtimecatalog.PHPReleases() {
		if r.URL == url && r.SHA256 == digest && runtimecatalog.RuntimeInstallAdmission(r) == nil {
			return phpSecuritySourceBudget
		}
	}
	return 20 * time.Minute
}

var errRuntimeSourceBodyIdle = errors.New("源码正文传输在有界空闲预算内无进展，未发布不完整运行时")

func downloadRuntimeSourceWith(ctx context.Context, r runtimecatalog.Release, dst string, download func(context.Context, string, string, string, sourceDownloadLimits) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	known, ok := runtimecatalog.Find(r.ID)
	if !ok || known != r {
		return errors.New("源码身份不在固定已审核目录中")
	}
	if err := runtimecatalog.RuntimeInstallAdmission(r); err != nil {
		return err
	}
	limits := sourceDownloadLimits{Total: 8 * time.Minute, BodyIdle: 45 * time.Second}
	if r.ID == runtimecatalog.ApacheCurrentID {
		// The exact current 10.5 MiB Apache source can make continuous
		// progress on a slow link beyond eight minutes. Admission above
		// binds every field to the reviewed release. Keep the existing
		// 45-second idle guard, digest, size bound and terminal failures.
		limits.Total = 20 * time.Minute
	}
	if r.Family == "php" {
		// Current exact PHP sources are up to 24 MiB. Allow continuous
		// progress on slower hosts while retaining the 45-second idle guard.
		limits.Total = runtimeSourceTotalCeiling(r.URL, r.SHA256)
	}
	err := download(ctx, r.URL, r.SHA256, dst, limits)
	if cancelled := ctx.Err(); cancelled != nil {
		return cancelled
	}
	var responseTimeout sourceResponseTimeout
	if r.Family == "php" && strings.HasPrefix(r.URL, "https://www.php.net/distributions/") && errors.As(err, &responseTimeout) {
		// A new GET to the same official URL is safe before any response or
		// staged bytes. Never retry the install or use another source here.
		err = download(ctx, r.URL, r.SHA256, dst, limits)
		if cancelled := ctx.Err(); cancelled != nil {
			return cancelled
		}
	}
	var status sourceHTTPError
	if ctx.Err() == nil && errors.As(err, &status) && (status.Status == 404 || status.Status == 410) {
		if archive := runtimecatalog.SourceArchiveURL(r); archive != "" {
			// Follow only the exact catalogued Apache archive after relocation.
			// Do not resume partial content or relax its digest or idle budget.
			limits.Total = runtimeSourceTotalCeiling(archive, r.SHA256)
			return download(ctx, archive, r.SHA256, dst, limits)
		}
	}
	return err
}

type sourceProgressReader struct {
	Reader io.Reader
	Timer  *time.Timer
	Idle   time.Duration
}

func (r sourceProgressReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if n > 0 {
		r.Timer.Reset(r.Idle)
	}
	return n, err
}
func downloadVerifiedWithLimits(ctx context.Context, url, digest, dst string, limits sourceDownloadLimits) error {
	if limits.Total <= 0 || limits.Total > runtimeSourceTotalCeiling(url, digest) || limits.BodyIdle <= 0 || limits.BodyIdle > 45*time.Second {
		return errors.New("源码下载预算不在固定有界范围内")
	}
	if cached, err := verifiedRuntimeSourceCache(ctx, dst, digest); err != nil || cached {
		return err
	}
	transferContext, transferCancel := context.WithCancelCause(ctx)
	defer transferCancel(nil)
	client := &http.Client{Timeout: limits.Total, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 3 || req.URL.Scheme != "https" || (req.URL.Host != "www.php.net" && req.URL.Host != "nginx.org" && req.URL.Host != "downloads.apache.org" && req.URL.Host != "archive.apache.org" && req.URL.Host != "pecl.php.net" && req.URL.Host != "download.redis.io" && req.URL.Host != "nodejs.org" && req.URL.Host != "download.pureftpd.org") {
			return errors.New("源码下载重定向超出允许来源")
		}
		return nil
	}}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = 30 * time.Second
	client.Transport = transport
	defer transport.CloseIdleConnections()
	if strings.HasPrefix(url, "https://download.pureftpd.org/") {
		// The upstream mirror can reset HTTP/2 streams during source transfers.
		// HTTPS/1.1 keeps normal certificate and complete digest verification.
		transport.ForceAttemptHTTP2 = false
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
		transport.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		transport.Protocols = new(http.Protocols)
		transport.Protocols.SetHTTP1(true)
	}
	req, e := http.NewRequestWithContext(transferContext, "GET", url, nil)
	if e != nil {
		return e
	}
	resp, e := client.Do(req)
	if e != nil {
		var network net.Error
		if resp == nil && ctx.Err() == nil && errors.As(e, &network) && network.Timeout() {
			return sourceResponseTimeout{cause: e}
		}
		return e
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return sourceHTTPError{Status: resp.StatusCode}
	}
	idle := time.AfterFunc(limits.BodyIdle, func() { transferCancel(errRuntimeSourceBodyIdle) })
	defer idle.Stop()
	e = streamVerifiedRuntimeSourceWithContext(transferContext, sourceProgressReader{Reader: resp.Body, Timer: idle, Idle: limits.BodyIdle}, digest, dst)
	idle.Stop()
	if errors.Is(context.Cause(transferContext), errRuntimeSourceBodyIdle) {
		return errRuntimeSourceBodyIdle
	}
	if e != nil {
		return e
	}
	return context.Cause(transferContext)
}
func runtimeBuildIdentityArgs(name string, args ...string) []string {
	return append([]string{"-u", "panel-build", "--", "/usr/bin/setpriv", "--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs", "--", name}, args...)
}
func copyBuildTreeWithSync(src, dest string, syncFile func(*os.File) error) error {
	return copyBuildTreeBoundedWithSync(src, dest, 256<<20, syncFile)
}
func copyBuildTreeBoundedWithSync(src, dest string, maximum int64, syncFile func(*os.File) error) error {
	if syncFile == nil {
		return errors.New("缺少构建文件落盘操作")
	}
	var directories []string
	if maximum != 256<<20 && maximum != 1<<30 {
		return errors.New("构建输出复制界限无效")
	}
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		rel, e := filepath.Rel(src, path)
		if e != nil {
			return e
		}
		target := filepath.Join(dest, rel)
		if d.IsDir() {
			if err := os.MkdirAll(target, 0755); err != nil {
				return err
			}
			directories = append(directories, target)
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			link, er := os.Readlink(path)
			if er != nil {
				return er
			}
			resolved, er := filepath.EvalSymlinks(path)
			if er != nil {
				return er
			}
			inside, er := filepath.Rel(src, resolved)
			if er != nil || !filepath.IsLocal(inside) {
				return fmt.Errorf("构建链接越界: %s", rel)
			}
			st, er := os.Stat(resolved)
			if er != nil || !st.Mode().IsRegular() {
				return fmt.Errorf("构建链接目标不是普通文件: %s", rel)
			}
			if er = os.MkdirAll(filepath.Dir(target), 0755); er != nil {
				return er
			}
			return os.Symlink(link, target)
		} else if !d.Type().IsRegular() {
			return fmt.Errorf("构建输出含特殊文件: %s", rel)
		}
		st, e := os.Lstat(path)
		if e != nil {
			return e
		}
		if !st.Mode().IsRegular() || st.Size() < 0 || st.Size() > maximum {
			return fmt.Errorf("构建输出文件超过复制限制或类型无效: %s（上限 %d 字节）", rel, maximum)
		}
		mode := os.FileMode(0644)
		if st.Mode()&0111 != 0 {
			mode = 0755
		}
		in, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if e != nil {
			return e
		}
		defer in.Close()
		opened, e := in.Stat()
		if e != nil || !sameRuntimeSourceFile(st, opened) {
			return errors.New("构建输出在打开期间变化，未复制")
		}
		out, e := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, mode)
		if e != nil {
			return e
		}
		n, copyErr := io.CopyN(out, in, st.Size())
		var extra [1]byte
		more, endErr := in.Read(extra[:])
		after, statErr := in.Stat()
		current, curErr := os.Lstat(path)
		defer out.Close()
		if copyErr != nil {
			return copyErr
		}
		if n != st.Size() || more != 0 || !errors.Is(endErr, io.EOF) || statErr != nil || curErr != nil || !sameRuntimeSourceFile(st, after) || !sameRuntimeSourceFile(after, current) {
			return errors.New("构建输出在复制期间变化或长度不完整，未发布运行时")
		}
		if err := syncFile(out); err != nil {
			return err
		}
		if err := out.Close(); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	for i := len(directories) - 1; i >= -1; i-- {
		path := filepath.Dir(dest)
		if i >= 0 {
			path = directories[i]
		}
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
		if err != nil {
			return err
		}
		syncErr := syncFile(f)
		closeErr := f.Close()
		if syncErr != nil || closeErr != nil {
			return errors.Join(syncErr, closeErr)
		}
	}
	return nil
}
