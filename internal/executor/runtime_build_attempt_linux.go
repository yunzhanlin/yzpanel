//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const runtimeAttemptCache = runtimeBuildCache
const legacyRuntimeAttemptCache = "/var/cache/panel-build"
const runtimeAttemptContract = "independent_native_attempt_v1"

type runtimeBuildAttempt struct {
	Contract                 string `json:"contract"`
	JobID                    string `json:"job_id"`
	ID                       string `json:"attempt_id"`
	ReleaseID                string `json:"release_id"`
	ExtensionID              string `json:"extension_id,omitempty"`
	SourceSHA                string `json:"source_sha256"`
	CreatedAt                string `json:"created_at"`
	PreviousID               string `json:"previous_attempt_id,omitempty"`
	Root, Work, Archive, Log string `json:"-"`
}

type runtimeAttemptContextKey struct{}

func runtimeAttemptPaths(st InstallStatus) (runtimeBuildAttempt, error) {
	r, known := runtimecatalog.Find(st.ReleaseID)
	if !core.ValidID(st.JobID) || !core.ValidID(st.AttemptID) || !known || st.PreviousAttemptID != "" && (!core.ValidID(st.PreviousAttemptID) || st.PreviousAttemptID == st.AttemptID) {
		return runtimeBuildAttempt{}, errors.New("构建尝试身份缺失；请核对原任务并明确重试，未重新执行旧工作树")
	}
	sum := r.SHA256
	if st.ExtensionID != "" {
		ext, ok := runtimecatalog.FindExtension(st.ExtensionID)
		if !ok || r.Family != "php" {
			return runtimeBuildAttempt{}, errors.New("构建扩展身份无效")
		}
		sum = ext.SHA256
	}
	cache, err := selectRuntimeAttemptCache(runtimeAttemptCache, legacyRuntimeAttemptCache, st.JobID, st.AttemptID)
	if err != nil {
		return runtimeBuildAttempt{}, err
	}
	root := filepath.Join(cache, st.JobID, "attempts", st.AttemptID)
	return runtimeBuildAttempt{Contract: runtimeAttemptContract, JobID: st.JobID, ID: st.AttemptID, ReleaseID: st.ReleaseID, ExtensionID: st.ExtensionID, SourceSHA: sum, PreviousID: st.PreviousAttemptID,
		Root: root, Work: filepath.Join(root, "work"), Archive: filepath.Join(root, "source.archive"), Log: filepath.Join(root, "build.log")}, nil
}

// selectRuntimeAttemptCache is read-only. Only new original attempts use the
// new Root-managed cache; an existing old attempt keeps its recorded identity.
func selectRuntimeAttemptCache(current, legacy, job, attempt string) (string, error) {
	if !core.ValidID(job) || !core.ValidID(attempt) {
		return "", errors.New("invalid native attempt identity")
	}
	found := ""
	for _, cache := range []string{current, legacy} {
		missing := false
		for _, path := range []string{cache, filepath.Join(cache, job), filepath.Join(cache, job, "attempts"), filepath.Join(cache, job, "attempts", attempt)} {
			info, err := os.Lstat(path)
			if errors.Is(err, os.ErrNotExist) {
				missing = true
				break
			}
			if err != nil {
				return "", err
			}
			if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return "", errors.New("native attempt namespace is linked or not a directory; original retained")
			}
		}
		if !missing {
			if found != "" {
				return "", errors.New("native attempt exists in both cache namespaces; no adoption or replay")
			}
			found = cache
		}
	}
	if found != "" {
		return found, nil
	}
	return current, nil
}

func runtimeAttemptDirectory(path string) error {
	if err := ownedRuntimePath(path, true); err != nil {
		return err
	}
	st, err := os.Lstat(path)
	if err != nil || st.Mode() != os.ModeDir|0755 {
		return errors.New("构建尝试目录权限异常，未修复原目录")
	}
	return nil
}

func prepareRuntimeBuildAttempt(st InstallStatus) (runtimeBuildAttempt, error) {
	a, err := runtimeAttemptPaths(st)
	if err != nil {
		return a, err
	}
	if !strings.HasPrefix(a.Root, runtimeAttemptCache+string(os.PathSeparator)) {
		return a, errors.New("historical native attempt retained; it cannot be executed again")
	}
	base, err := prepareRuntimeBuildDirectory(st.JobID)
	if err != nil {
		return a, err
	}
	if err = runtimeAttemptDirectory(base); err != nil {
		return a, err
	}
	// Never rename, delete or chown legacy work/build.log or a previous
	// attempt's compiler-owned contents. New identities use the Root cache.
	if err = os.Mkdir(filepath.Join(base, "attempts"), 0755); err == nil {
		err = os.Chmod(filepath.Join(base, "attempts"), 0755)
	} else if errors.Is(err, os.ErrExist) {
		err = nil
	}
	if err != nil {
		return a, err
	}
	if err = runtimeAttemptDirectory(filepath.Join(base, "attempts")); err != nil {
		return a, err
	}
	dir, err := os.Open(filepath.Join(base, "attempts"))
	if err != nil {
		return a, err
	}
	defer dir.Close()
	names, readErr := dir.Readdirnames(65)
	if readErr != nil && !errors.Is(readErr, io.EOF) || len(names) >= 64 {
		return a, errors.New("本任务构建尝试已达保留限额，未删除旧源码或输出")
	}
	var disk syscall.Statfs_t
	if err = syscall.Statfs(base, &disk); err != nil {
		return a, err
	}
	if disk.Bsize <= 0 || disk.Bavail*uint64(disk.Bsize) < 2<<30 {
		return a, errors.New("独立构建尝试需至少2GiB可用空间，旧源码与日志保持")
	}
	// Exclusive creation is intentional: restarting the same native attempt
	// cannot execute or overwrite the tree left by its previous process.
	if err = os.Mkdir(a.Root, 0755); err != nil {
		return a, fmt.Errorf("构建尝试目录已存在或不可创建，原件保持: %w", err)
	}
	if err = os.Chmod(a.Root, 0755); err != nil {
		return a, err
	}
	if err = runtimeAttemptDirectory(a.Root); err != nil {
		return a, err
	}
	if err = os.Mkdir(a.Work, 0755); err != nil {
		return a, err
	}
	if err = os.Chmod(a.Work, 0755); err != nil {
		return a, err
	}
	a.CreatedAt = core.Now()
	encoded, err := json.Marshal(a)
	if err != nil {
		return a, err
	}
	f, err := os.OpenFile(filepath.Join(a.Root, "attempt.json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return a, err
	}
	_, writeErr := f.Write(encoded)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil {
		return a, writeErr
	}
	if syncErr != nil {
		return a, syncErr
	}
	if closeErr != nil {
		return a, closeErr
	}
	return a, syncRuntimeDirs(a.Root, filepath.Join(base, "attempts"), base)
}

func verifyRuntimeBuildAttempt(a runtimeBuildAttempt) error {
	expected, err := runtimeAttemptPaths(InstallStatus{JobID: a.JobID, AttemptID: a.ID, ReleaseID: a.ReleaseID, ExtensionID: a.ExtensionID, PreviousAttemptID: a.PreviousID})
	if err != nil || a.Root != expected.Root || a.Work != expected.Work || a.Archive != expected.Archive || a.Log != expected.Log || a.SourceSHA != expected.SourceSHA || a.Contract != runtimeAttemptContract {
		return errors.New("构建尝试路径或源码摘要不属于固定身份")
	}
	for _, path := range []string{filepath.Dir(filepath.Dir(filepath.Dir(a.Root))), filepath.Dir(filepath.Dir(a.Root)), filepath.Dir(a.Root)} {
		if err := runtimeAttemptDirectory(path); err != nil {
			return err
		}
	}
	if err := ownedRuntimePath(a.Root, true); err != nil {
		return err
	}
	rootInfo, err := os.Lstat(a.Root)
	if err != nil || (rootInfo.Mode() != os.ModeDir|0755 && rootInfo.Mode() != os.ModeDir|0700) {
		return errors.New("构建尝试目录既非活动也非已封存状态")
	}
	f, err := os.OpenFile(filepath.Join(a.Root, "attempt.json"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil || !runtimeInstallPrivateFile(before) || before.Size() > 4096 || before.Size() < 1 {
		return errors.New("构建尝试原件身份异常")
	}
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return err
	}
	after, err := f.Stat()
	current, curErr := os.Lstat(filepath.Join(a.Root, "attempt.json"))
	var recorded runtimeBuildAttempt
	if err != nil || curErr != nil || !runtimeInstallSamePrivateFile(before, after) || !runtimeInstallSamePrivateFile(after, current) || json.Unmarshal(data, &recorded) != nil || recorded.Contract != a.Contract || recorded.JobID != a.JobID || recorded.ID != a.ID || recorded.ReleaseID != a.ReleaseID || recorded.ExtensionID != a.ExtensionID || recorded.SourceSHA != a.SourceSHA || recorded.PreviousID != a.PreviousID || recorded.CreatedAt == "" {
		return errors.New("构建尝试绑定或原件摘要读取不可核实")
	}
	return nil
}

func nativeRuntimeAttempt(ctx context.Context, id string) (runtimeBuildAttempt, error) {
	a, ok := ctx.Value(runtimeAttemptContextKey{}).(runtimeBuildAttempt)
	if !ok || a.JobID != id {
		return a, errors.New("缺少当前独立构建尝试，未执行旧工作树")
	}
	return a, verifyRuntimeBuildAttempt(a)
}

// Only verified archive bytes can be shared. Extracted trees and compiler
// outputs are never a retry input. The destination is exclusive and remains
// as evidence even if copying, hashing or the download later fails.
func copyRuntimeAttemptArchive(ctx context.Context, src string, a runtimeBuildAttempt, maximum int64) error {
	if !runtimeSourceDigestValid(a.SourceSHA) || maximum < 1 || maximum > 1536<<20 {
		return errors.New("尝试源码摘要或大小界限无效")
	}
	if err := verifyRuntimeBuildAttempt(a); err != nil {
		return err
	}
	for dir := filepath.Dir(src); ; dir = filepath.Dir(dir) {
		if err := ownedRuntimePath(dir, true); err != nil {
			return err
		}
		if dir == "/" {
			break
		}
	}
	f, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return err
	}
	owner, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() || owner.Uid != 0 || owner.Nlink != 1 || before.Mode().Perm()&0022 != 0 || before.Size() < 1 || before.Size() > maximum {
		return errors.New("旧归档包身份、链接、权限或大小异常，原件保持")
	}
	if release, ok := runtimecatalog.Find(a.ReleaseID); ok && isSQLRuntime(release) {
		if err := checkSQLInstallSpace(a.Root, "复制已验证的数据库归档", uint64(before.Size())); err != nil {
			return err
		}
	}
	out, err := os.OpenFile(a.Archive, os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	defer out.Close()
	h := sha256.New()
	buf := make([]byte, 128<<10)
	var total int64
	for {
		if err = ctx.Err(); err != nil {
			return err
		}
		n, readErr := f.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > maximum {
				return errors.New("旧归档包超过尝试限额")
			}
			if _, err = out.Write(buf[:n]); err != nil {
				return err
			}
			h.Write(buf[:n])
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return readErr
		}
	}
	after, err := f.Stat()
	current, curErr := os.Lstat(src)
	if err != nil || curErr != nil || !sameRuntimeSourceFile(before, after) || !sameRuntimeSourceFile(after, current) || total != before.Size() || hex.EncodeToString(h.Sum(nil)) != a.SourceSHA {
		return errors.New("旧归档包在复制时变化或SHA不匹配，拒绝解包")
	}
	if err = out.Sync(); err != nil {
		return err
	}
	return syncRuntimeDirs(a.Root)
}

func prepareRuntimeAttemptSource(ctx context.Context, r runtimecatalog.Release, id string, extension string) (runtimeBuildAttempt, error) {
	a, err := nativeRuntimeAttempt(ctx, id)
	if err != nil {
		return a, err
	}
	if a.ReleaseID != r.ID || a.ExtensionID != extension {
		return a, errors.New("源码与当前构建尝试不匹配")
	}
	cacheName := "source.tar.gz"
	if extension != "" {
		cacheName = "extension.tgz"
	}
	legacy := filepath.Join(legacyRuntimeAttemptCache, id, "source-cache", cacheName)
	if prior, err := priorRuntimeAttemptArchive(ctx, a, runtimeSourceMaxBytes); err != nil {
		return a, err
	} else if prior != "" {
		return a, copyRuntimeAttemptArchive(ctx, prior, a, runtimeSourceMaxBytes)
	}
	if cached, err := verifiedOptionalLegacyRuntimeSourceCache(ctx, legacyRuntimeAttemptCache, id, cacheName, a.SourceSHA); err != nil {
		return a, err
	} else if cached {
		return a, copyRuntimeAttemptArchive(ctx, legacy, a, runtimeSourceMaxBytes)
	}
	if extension != "" {
		ext, _ := runtimecatalog.FindExtension(extension)
		err = downloadVerified(ctx, ext.URL, ext.SHA256, a.Archive)
	} else {
		err = downloadRuntimeSource(ctx, r, a.Archive)
	}
	return a, err
}

func priorRuntimeAttemptArchive(ctx context.Context, a runtimeBuildAttempt, maximum int64) (string, error) {
	previous := a.PreviousID
	seen := map[string]bool{a.ID: true}
	for count := 0; previous != ""; count++ {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if count >= 64 || seen[previous] || !core.ValidID(previous) {
			return "", errors.New("历史构建尝试链异常或超过限额")
		}
		seen[previous] = true
		cache, cacheErr := selectRuntimeAttemptCache(runtimeAttemptCache, legacyRuntimeAttemptCache, a.JobID, previous)
		if cacheErr != nil {
			return "", cacheErr
		}
		path := filepath.Join(cache, a.JobID, "attempts", previous, "attempt.json")
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		if err != nil {
			return "", err
		}
		info, statErr := f.Stat()
		if statErr != nil || !runtimeInstallPrivateFile(info) || info.Size() < 1 || info.Size() > 4096 {
			f.Close()
			return "", errors.New("历史构建尝试原件身份异常")
		}
		data, readErr := io.ReadAll(io.LimitReader(f, 4097))
		after, afterErr := f.Stat()
		f.Close()
		current, curErr := os.Lstat(path)
		var recorded runtimeBuildAttempt
		if readErr != nil || afterErr != nil || curErr != nil || !runtimeInstallSamePrivateFile(info, after) || !runtimeInstallSamePrivateFile(after, current) || json.Unmarshal(data, &recorded) != nil || recorded.JobID != a.JobID || recorded.ID != previous || recorded.ReleaseID != a.ReleaseID || recorded.ExtensionID != a.ExtensionID || recorded.SourceSHA != a.SourceSHA {
			return "", errors.New("历史构建尝试绑定不可核实")
		}
		prior, err := runtimeAttemptPaths(InstallStatus{JobID: a.JobID, AttemptID: previous, ReleaseID: a.ReleaseID, ExtensionID: a.ExtensionID, PreviousAttemptID: recorded.PreviousID})
		if err != nil {
			return "", err
		}
		if err = verifyRuntimeBuildAttempt(prior); err != nil {
			return "", err
		}
		if matches, err := runtimeAttemptArchiveMatches(ctx, prior.Archive, a.SourceSHA, maximum); err != nil {
			return "", err
		} else if matches {
			return prior.Archive, nil
		}
		previous = recorded.PreviousID
	}
	return "", nil
}

func runtimeAttemptArchiveMatches(ctx context.Context, path, want string, maximum int64) (bool, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return false, err
	}
	identity, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() || identity.Uid != 0 || identity.Nlink != 1 || before.Mode().Perm()&0022 != 0 || before.Size() < 1 || before.Size() > maximum {
		return false, errors.New("历史归档包身份、链接或大小异常，未修改原件")
	}
	h := sha256.New()
	buf := make([]byte, 128<<10)
	var total int64
	for {
		if err = ctx.Err(); err != nil {
			return false, err
		}
		n, readErr := f.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > maximum {
				return false, errors.New("历史归档包读取超限")
			}
			h.Write(buf[:n])
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return false, readErr
		}
	}
	after, err := f.Stat()
	current, curErr := os.Lstat(path)
	if err != nil || curErr != nil || !sameRuntimeSourceFile(before, after) || !sameRuntimeSourceFile(after, current) || total != before.Size() {
		return false, errors.New("历史归档包在读取期间变化")
	}
	return hex.EncodeToString(h.Sum(nil)) == want, nil
}

func prepareRuntimeSQLArchive(ctx context.Context, r runtimecatalog.Release, id string) (runtimeBuildAttempt, error) {
	a, err := nativeRuntimeAttempt(ctx, id)
	if err != nil {
		return a, err
	}
	if a.ReleaseID != r.ID || a.ExtensionID != "" || (r.Family != "mysql" && r.Family != "mariadb") {
		return a, errors.New("SQL归档不属于当前独立尝试")
	}
	maximum := int64(1536 << 20)
	if r.Family == "mariadb" {
		maximum = 1024 << 20
	}
	legacy := filepath.Join(legacyRuntimeAttemptCache, id, r.Family+map[string]string{"mysql": ".tar.xz", "mariadb": ".tar.gz"}[r.Family])
	candidates := []string{legacy}
	if r.Family == "mysql" {
		candidates = append([]string{filepath.Join("/var/cache/panel-source-verification/mysql", filepath.Base(r.URL))}, candidates...)
	}
	for _, source := range candidates {
		if matches, err := runtimeAttemptArchiveMatches(ctx, source, a.SourceSHA, maximum); err != nil {
			return a, err
		} else if matches {
			return a, copyRuntimeAttemptArchive(ctx, source, a, maximum)
		}
	}
	if source, err := priorRuntimeAttemptArchive(ctx, a, maximum); err != nil {
		return a, err
	} else if source != "" {
		return a, copyRuntimeAttemptArchive(ctx, source, a, maximum)
	}
	if r.Family == "mysql" {
		err = mysqlDownload(ctx, r, a.Archive)
	} else {
		err = mariadbDownload(ctx, r, a.Archive)
	}
	return a, err
}

func openRuntimeAttemptLog(a runtimeBuildAttempt) (*os.File, int64, error) {
	if err := verifyRuntimeBuildAttempt(a); err != nil {
		return nil, 0, err
	}
	f, err := os.OpenFile(a.Log, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil || !runtimeInstallPrivateFile(st) || st.Size() >= 64<<20 {
		f.Close()
		return nil, 0, errors.New("构建日志身份或64MiB容量异常，原件保留")
	}
	return f, (64 << 20) - st.Size(), nil
}

type strictRuntimeLog struct {
	File      *os.File
	Remaining int64
}

func (w *strictRuntimeLog) Write(p []byte) (int, error) {
	if int64(len(p)) > w.Remaining {
		return 0, errors.New("构建日志达到64MiB限额，未截断后冒报完整成功")
	}
	n, err := w.File.Write(p)
	w.Remaining -= int64(n)
	return n, err
}

func appendRuntimeAttemptLog(a runtimeBuildAttempt, text string) error {
	f, remaining, err := openRuntimeAttemptLog(a)
	if err != nil {
		return err
	}
	_, writeErr := (&strictRuntimeLog{File: f, Remaining: remaining}).Write([]byte(text))
	return errors.Join(writeErr, f.Sync(), f.Close())
}

// A completed attempt becomes inaccessible to the shared unprivileged build
// account by sealing only its root wrapper. Contents, ownership, mtimes and
// paths inside work remain untouched. PID1 also calls this after SIGKILL/OOM.
func runtimeInstallExecutionUnit(id string) error {
	if !core.ValidID(id) || os.Geteuid() != 0 {
		return errors.New("封存任务身份无效")
	}
	cg, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return err
	}
	text := string(cg)
	normal, normalErr := decodeRuntimeCompilerCgroup(text)
	valid := normalErr == nil && filepath.Base(normal) == "panel-install@"+id+".service"
	if !valid {
		leaf := "panel-docker-install@" + id + ".service"
		valid = text == "0::/system.slice/"+leaf+"\n" || text == `0::/system.slice/system-panel\x2ddocker\x2dinstall.slice/`+leaf+"\n"
	}
	if !valid {
		return errors.New("封存不属于原独立安装单元，未改其它目录")
	}
	return nil
}

func SealInstallAttempt(id string) error {
	if err := runtimeInstallExecutionUnit(id); err != nil {
		return err
	}
	st, err := readInstall(id)
	if err != nil {
		return err
	}
	if st.AttemptID == "" {
		return nil
	}
	a, err := runtimeAttemptPaths(st)
	if err != nil {
		return err
	}
	if _, err = os.Lstat(a.Root); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	if err = verifyRuntimeBuildAttempt(a); err != nil {
		return err
	}
	if err = os.Chmod(a.Root, 0700); err != nil {
		return err
	}
	result := os.Getenv("SERVICE_RESULT")
	if len(result) > 64 || strings.ContainsAny(result, "\r\n\x00") {
		return errors.New("封存服务诊断格式异常")
	}
	root, err := os.OpenRoot(a.Root)
	if err != nil {
		return err
	}
	defer root.Close()
	if data, readErr := readRuntimeInstallPrivateFile(root, "sealed.json"); readErr == nil {
		var previous struct {
			JobID     string `json:"job_id"`
			AttemptID string `json:"attempt_id"`
		}
		if json.Unmarshal(data, &previous) != nil || previous.JobID != id || previous.AttemptID != st.AttemptID {
			return errors.New("已有封存原件不匹配")
		}
		return nil
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return readErr
	}
	data, _ := json.Marshal(map[string]string{"job_id": id, "attempt_id": st.AttemptID, "sealed_at": core.Now(), "service_result": result})
	f, err := root.OpenFile("sealed.json", os.O_CREATE|os.O_EXCL|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	_, writeErr := f.Write(data)
	err = errors.Join(writeErr, f.Sync(), f.Close())
	if err != nil {
		return err
	}
	return syncRuntimeDirs(a.Root, filepath.Dir(a.Root))
}
