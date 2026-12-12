//go:build linux

package executor

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
)

const phpRuntimeINIDirectory = "ini-settings"

func readPHPRuntimeINISettings(dir *os.File, release runtimecatalog.Release) (core.PHPRuntimeINISettings, error) {
	var out core.PHPRuntimeINISettings
	err := readPrivateMySQLJSONAt(dir, release.ID+".json", 4096, &out)
	if errors.Is(err, os.ErrNotExist) {
		return core.InheritedPHPRuntimeINISettings(release), nil
	}
	if err != nil || !out.ValidFor(release) {
		return out, errors.New("无法核对 PHP 版本设置记录")
	}
	return out, nil
}

func phpRuntimeINISettings(release runtimecatalog.Release) (core.PHPRuntimeINISettings, error) {
	dir, err := openPHPVersionSettings(phpRuntimeINIDirectory, false)
	if errors.Is(err, os.ErrNotExist) {
		return core.InheritedPHPRuntimeINISettings(release), nil
	}
	if err != nil {
		return core.PHPRuntimeINISettings{}, err
	}
	defer dir.Close()
	return readPHPRuntimeINISettings(dir, release)
}

func savePHPRuntimeINISettings(dir *os.File, release runtimecatalog.Release, change core.PHPRuntimeINIChange) (core.PHPRuntimeINISettings, error) {
	var empty core.PHPRuntimeINISettings
	if !core.PHP8Release(release) || !change.Valid() {
		return empty, errors.New("PHP 版本设置无效")
	}
	lock, err := lockPHPVersionSettings(dir, release.ID)
	if err != nil {
		return empty, err
	}
	defer lock.Close()
	out, err := readPHPRuntimeINISettings(dir, release)
	if err != nil {
		return empty, err
	}
	if out.Revision != change.ExpectedRevision {
		return empty, errors.New("PHP 版本设置已变化")
	}
	options := change.Options.WithPrevious(out.Options)
	if out.Options == options {
		return out, nil
	}
	out.Revision = core.Hash(core.ID() + out.Revision)
	out.Options = options
	if err := writePHPVersionSettings(dir, release.ID, out); err != nil {
		return empty, err
	}
	saved, err := readPHPRuntimeINISettings(dir, release)
	if err != nil || saved != out {
		return empty, errors.New("无法核对保存后的 PHP 版本设置")
	}
	return saved, nil
}

func phpDisplayOverridePool(instance string, release runtimecatalog.Release) (*os.File, error) {
	base, err := openMariaDBCredentialRoot(phpConfigRoot)
	if err != nil {
		return nil, err
	}
	defer base.Close()
	dir, err := openMariaDBCredentialChild(base, instance, false)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	raw, err := phpWakeReadConfig(dir)
	if err != nil {
		return nil, err
	}
	site := core.Site{ID: instance[:32], PHPVersionID: release.ID}
	original := phpPoolConfiguration(site, "/srv/panel/sites/"+site.ID)
	const defaultFlag = "php_admin_flag[display_errors] = off\n"
	content, ok := strings.CutSuffix(original, defaultFlag)
	if !ok || core.PHPInstanceID(site) != instance || !bytes.Equal(raw, []byte(original)) {
		return nil, errors.New("所选 PHP-FPM 池与面板默认配置不一致")
	}

	// Retain the site file and pass only a sealed, regenerated pool to FPM.
	// The default pool has no includes and no administrator-supplied content.
	fd, err := unix.MemfdCreate("panel-php-effective-pool", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(fd), "panel-php-effective-pool")
	closeOnError := func(err error) (*os.File, error) {
		file.Close()
		return nil, fmt.Errorf("无法准备实际 PHP-FPM 版本配置: %w", err)
	}
	if _, err := io.WriteString(file, content+"php_admin_flag[display_errors] = on\n"); err != nil {
		return closeOnError(err)
	}
	if err := file.Chmod(0400); err != nil {
		return closeOnError(err)
	}
	const seals = unix.F_SEAL_SEAL | unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK
	if _, err := unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS, seals); err != nil {
		return closeOnError(err)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return closeOnError(err)
	}
	return file, nil
}

func servePHPRuntimeINISettings(w http.ResponseWriter, r *http.Request) {
	release, ok := runtimecatalog.Find(r.PathValue("id"))
	if !ok || !core.PHP8Release(release) || r.URL.RawQuery != "" || r.URL.ForceQuery {
		respond(w, http.StatusNotFound, map[string]string{"error": "未找到所选 PHP 8 运行时"})
		return
	}
	lock, err := runtimeUseLock()
	if err != nil {
		respond(w, http.StatusConflict, map[string]string{"error": "PHP 运行时状态正在变化"})
		return
	}
	defer lock.Close()
	if _, err := LoadRuntime(release.ID); err != nil {
		respond(w, http.StatusConflict, map[string]string{"error": "所选 PHP 运行时尚未安装"})
		return
	}
	var out core.PHPRuntimeINISettings
	if r.Method == http.MethodGet {
		out, err = phpRuntimeINISettings(release)
	} else {
		var change core.PHPRuntimeINIChange
		if !readJSON(w, r, &change) {
			return
		}
		if !change.Valid() {
			respond(w, http.StatusBadRequest, map[string]string{"error": "PHP 版本设置无效"})
			return
		}
		if zone := change.Options.Timezone; zone != "" {
			actual, probeErr := RunCommandWithTimeout(r.Context(), 5*time.Second, release.CLI(), "-n", "-d",
				"date.timezone="+zone, "-r", "echo date_default_timezone_get();")
			if probeErr != nil || strings.TrimSpace(actual) != zone {
				respond(w, http.StatusConflict, map[string]string{"error": "此 PHP 运行时无法验证所选时区"})
				return
			}
		}
		var dir *os.File
		dir, err = openPHPVersionSettings(phpRuntimeINIDirectory, true)
		if err == nil {
			defer dir.Close()
			out, err = savePHPRuntimeINISettings(dir, release, change)
		}
	}
	if err != nil {
		respond(w, http.StatusConflict, map[string]string{"error": "PHP 版本设置无法核对，或已被其他操作修改"})
		return
	}
	respond(w, http.StatusOK, out)
}
