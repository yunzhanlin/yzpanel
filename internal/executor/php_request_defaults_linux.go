//go:build linux

package executor

import (
	"errors"
	"net/http"
	"os"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
)

const phpRequestDefaultsDirectory = "request-defaults"

func readPHPRequestDefaults(dir *os.File, release runtimecatalog.Release) (core.PHPRequestDefaults, error) {
	var result core.PHPRequestDefaults
	err := readPrivateMySQLJSONAt(dir, release.ID+".json", 4096, &result)
	if errors.Is(err, os.ErrNotExist) {
		return core.InheritedPHPRequestDefaults(release), nil
	}
	if err != nil || !result.ValidFor(release) {
		return result, errors.New("PHP 版本请求限制的私有记录无法核对")
	}
	return result, nil
}

func phpRequestDefaults(release runtimecatalog.Release) (core.PHPRequestDefaults, error) {
	dir, err := openPHPVersionSettings(phpRequestDefaultsDirectory, false)
	if errors.Is(err, os.ErrNotExist) {
		return core.InheritedPHPRequestDefaults(release), nil
	}
	if err != nil {
		return core.PHPRequestDefaults{}, err
	}
	defer dir.Close()
	return readPHPRequestDefaults(dir, release)
}

func updatePHPRequestDefaults(dir *os.File, release runtimecatalog.Release, change core.PHPRequestDefaultsChange) (core.PHPRequestDefaults, error) {
	var empty core.PHPRequestDefaults
	if !core.PHP8Release(release) || !change.Valid() {
		return empty, errors.New("PHP 请求限制无效")
	}
	lock, err := lockPHPVersionSettings(dir, release.ID)
	if err != nil {
		return empty, err
	}
	defer lock.Close()
	current, err := readPHPRequestDefaults(dir, release)
	if err != nil {
		return empty, err
	}
	if change.ExpectedRevision != current.Revision {
		return empty, errors.New("PHP 版本请求限制已变更")
	}
	if current.Limits.Equal(*change.Limits) {
		return current, nil
	}
	result := core.PHPRequestDefaults{
		ReleaseID: release.ID, Revision: core.Hash(core.ID() + current.Revision), Limits: *change.Limits,
	}
	if err := writePHPVersionSettings(dir, release.ID, result); err != nil {
		return empty, err
	}
	saved, err := readPHPRequestDefaults(dir, release)
	if err != nil || saved.Revision != result.Revision || !saved.Limits.Equal(*change.Limits) {
		return empty, errors.New("PHP 版本请求限制写入结果无法核对")
	}
	return saved, nil
}

func servePHPRequestDefaults(w http.ResponseWriter, r *http.Request) {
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
	var result core.PHPRequestDefaults
	if r.Method == http.MethodGet {
		result, err = phpRequestDefaults(release)
	} else {
		var change core.PHPRequestDefaultsChange
		if !readJSON(w, r, &change) {
			return
		}
		if !change.Valid() {
			respond(w, http.StatusBadRequest, map[string]string{"error": "PHP 版本默认设置无效"})
			return
		}
		if _, err := phpVersionFunctionArgs(r.Context(), release, change.Limits.DisabledFunctions); err != nil {
			respond(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		var dir *os.File
		dir, err = openPHPVersionSettings(phpRequestDefaultsDirectory, true)
		if err == nil {
			defer dir.Close()
			result, err = updatePHPRequestDefaults(dir, release, change)
		}
	}
	if err != nil {
		respond(w, http.StatusConflict, map[string]string{"error": "PHP 版本请求限制无法核对，请刷新后重试"})
		return
	}
	respond(w, http.StatusOK, result)
}
