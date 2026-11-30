//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

const runtimeReconcileContract = "verified_existing_native_runtime_v1"

type runtimeCompletedVerification struct {
	Contract    string            `json:"contract"`
	VerifiedAt  string            `json:"verified_at"`
	ManifestSHA string            `json:"manifest_sha256"`
	Programs    map[string]string `json:"programs"`
}

func runtimeVerificationPaths(r runtimecatalog.Release, extension string) (string, []string, error) {
	manifest := filepath.Join(r.Prefix(), ".panel-runtime.json")
	paths := []string{r.CLI()}
	if r.Family == "php" {
		paths = append(paths, r.FPM())
	}
	if r.Family == "mysql" {
		paths = append(paths, r.Prefix()+"/bin/mysqld", r.Prefix()+"/bin/mysqldump")
	}
	if r.Family == "mariadb" {
		paths = append(paths, r.Prefix()+"/bin/mariadbd", r.Prefix()+"/bin/mariadb-dump", r.Prefix()+"/scripts/mariadb-install-db")
	}
	if r.Family == "redis" {
		paths = append(paths, r.Prefix()+"/bin/redis-cli")
	}
	if extension != "" {
		ext, ok := runtimecatalog.FindExtension(extension)
		if !ok || r.Family != "php" {
			return "", nil, errors.New("成功对账扩展身份不匹配")
		}
		manifest = filepath.Join(ext.Prefix(r), ".panel-extension.json")
		paths = append(paths, filepath.Join(ext.Prefix(r), ext.Name+".so"))
	}
	return manifest, paths, nil
}

func verifiedRuntimeFileSHA(path string) (string, error) {
	return verifiedRuntimeFileSHAWithExactSize(path, 0)
}

func verifiedRuntimeFileSHAWithExactSize(path string, exactSize int64) (string, error) {
	maximum := int64(256 << 20)
	if exactSize > 0 {
		maximum = exactSize
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		if err := ownedRuntimePath(dir, true); err != nil {
			return "", err
		}
		if dir == "/" {
			break
		}
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	before, err := f.Stat()
	if err != nil {
		return "", err
	}
	identity, ok := before.Sys().(*syscall.Stat_t)
	if !ok || !before.Mode().IsRegular() || identity.Uid != 0 || identity.Nlink != 1 || before.Mode().Perm()&0022 != 0 || before.Size() < 1 || before.Size() > maximum || (exactSize > 0 && before.Size() != exactSize) {
		return "", errors.New("成功对账程序身份、权限、链接或大小异常")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maximum+1))
	if err != nil {
		return "", err
	}
	after, err := f.Stat()
	current, curErr := os.Lstat(path)
	if err != nil || curErr != nil || !sameRuntimeSourceFile(before, after) || !sameRuntimeSourceFile(after, current) || n != before.Size() {
		return "", errors.New("成功对账文件在读取期间变化")
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func verifiedRuntimeProgramSHA(r runtimecatalog.Release, path string) (string, error) {
	if r.Family != "mysql" || r.Version != runtimecatalog.MySQLNovemberPatchVersion || filepath.Base(path) == ".panel-runtime.json" {
		return verifiedRuntimeFileSHA(path)
	}
	pinned := runtimecatalog.MySQLNovemberPatchProgram(runtime.GOARCH, filepath.Base(path))
	if pinned.Bytes == 0 || pinned.SHA256 == "" {
		return "", errors.New("MySQL 安全补丁程序身份不在签名清单中")
	}
	sha, err := verifiedRuntimeFileSHAWithExactSize(path, pinned.Bytes)
	if err != nil || sha != pinned.SHA256 {
		return "", errors.New("MySQL 安全补丁程序大小或摘要与签名清单不符")
	}
	return sha, nil
}

func verifyExistingNativeRuntime(ctx context.Context, r runtimecatalog.Release, extension string) (*runtimeCompletedVerification, error) {
	manifest, paths, err := runtimeVerificationPaths(r, extension)
	if err != nil {
		return nil, err
	}
	before := map[string]string{}
	for _, path := range append([]string{manifest}, paths...) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		sum, err := verifiedRuntimeProgramSHA(r, path)
		if err != nil {
			return nil, err
		}
		before[path] = sum
	}
	if err = verifyRuntimeVersion(ctx, r); err != nil {
		return nil, err
	}
	if r.Family == "php" {
		fpm, err := RunCommand(ctx, r.FPM(), "-v")
		if err != nil || !runtimePHPFPMVersionMatches(fpm, r.Version) {
			return nil, errors.New("成功对账的PHP-FPM精确版本未通过")
		}
		modules, err := RunCommand(ctx, r.CLI(), "-n", "-m")
		if err != nil {
			return nil, err
		}
		for _, required := range []string{"mysqli", "pdo_mysql", "mbstring", "curl", "openssl", "zip", "intl", "gd", "fileinfo"} {
			if !strings.Contains("\n"+modules+"\n", "\n"+required+"\n") {
				return nil, errors.New("成功对账PHP缺少原必需扩展：" + required)
			}
		}
	}
	if extension != "" {
		ext, _ := runtimecatalog.FindExtension(extension)
		if _, err = LoadPHPExtension(ctx, r, ext); err != nil {
			return nil, err
		}
	}
	for path, want := range before {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		sum, err := verifiedRuntimeProgramSHA(r, path)
		if err != nil || sum != want {
			return nil, errors.New("成功对账期间实际程序或清单发生变化")
		}
	}
	proof := &runtimeCompletedVerification{Contract: runtimeReconcileContract, VerifiedAt: core.Now(), ManifestSHA: before[manifest], Programs: map[string]string{}}
	for _, path := range paths {
		proof.Programs[path] = before[path]
	}
	return proof, nil
}

// Called only under the native-start lock after a complete service observation.
// A new explicit intent can acknowledge an already successful installation by
// verifying the real current artifacts, preserving the old raw receipt, and
// publishing a new bound no-op receipt. It never starts the old compiler.
func reconcileSuccessfulInstall(ctx context.Context, id, attempt string, old InstallStatus) (InstallStatus, error) {
	r, known := runtimecatalog.Find(old.ReleaseID)
	if !known || old.State != "succeeded" || old.JobID != id || !core.ValidID(attempt) || attempt == old.AttemptID {
		return old, errors.New("成功安装对账请求不匹配")
	}
	proof, err := verifyExistingNativeRuntime(ctx, r, old.ExtensionID)
	if err != nil {
		return old, err
	}
	if err = retainRuntimeInstallReceipt(id, old, true); err != nil {
		return old, err
	}
	raw, err := readRuntimeInstallRecordBytes(id)
	if err != nil {
		return old, err
	}
	sum := sha256.Sum256(raw)
	next := InstallStatus{JobID: id, ReleaseID: old.ReleaseID, ExtensionID: old.ExtensionID, AttemptID: attempt, PreviousAttemptID: old.AttemptID, PreviousRecordSHA: hex.EncodeToString(sum[:]), State: "succeeded", Steps: []core.Step{{Time: core.Now(), Message: "实际清单、程序摘要及精确版本重新核对通过；原成功回执已保留，未重新编译"}}, Verification: proof}
	if err = writeInstall(next); err != nil {
		return old, err
	}
	return next, nil
}

func validateRuntimeCompletionVerification(st InstallStatus, r runtimecatalog.Release) error {
	if st.Verification == nil {
		if st.PreviousRecordSHA != "" {
			return errors.New("成功对账摘要缺少对应核验")
		}
		return nil
	}
	v := st.Verification
	if st.State != "succeeded" || st.AttemptID == "" || v.Contract != runtimeReconcileContract || v.VerifiedAt == "" || !runtimeSourceDigestValid(st.PreviousRecordSHA) || !runtimeSourceDigestValid(v.ManifestSHA) {
		return errors.New("成功对账证据不完整")
	}
	_, paths, err := runtimeVerificationPaths(r, st.ExtensionID)
	if err != nil {
		return err
	}
	if len(paths) != len(v.Programs) {
		return errors.New("成功对账程序集合不匹配")
	}
	for _, path := range paths {
		if !runtimeSourceDigestValid(v.Programs[path]) {
			return errors.New("成功对账程序摘要缺失")
		}
	}
	return nil
}
