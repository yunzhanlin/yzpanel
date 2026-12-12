//go:build linux

package executor

import (
	"errors"
	"net/http"
	"os"
	"strconv"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
)

const phpSessionPolicyDirectory = "session-defaults"

func openPHPSessionPolicies(create bool) (*os.File, error) {
	return openPHPVersionSettings(phpSessionPolicyDirectory, create)
}

func readPHPSessionPolicy(dir *os.File, release runtimecatalog.Release) (core.PHPSessionPolicy, error) {
	var out core.PHPSessionPolicy
	err := readPrivateMySQLJSONAt(dir, release.ID+".json", 4096, &out)
	if errors.Is(err, os.ErrNotExist) {
		return core.DefaultPHPSessionPolicy(release), nil
	}
	if err != nil || !out.ValidFor(release) {
		return out, errors.New("PHP 版本会话规则的私有记录无法核对")
	}
	return out, nil
}

func phpSessionPolicy(release runtimecatalog.Release) (core.PHPSessionPolicy, error) {
	dir, err := openPHPSessionPolicies(false)
	if errors.Is(err, os.ErrNotExist) {
		return core.DefaultPHPSessionPolicy(release), nil
	}
	if err != nil {
		return core.PHPSessionPolicy{}, err
	}
	defer dir.Close()
	return readPHPSessionPolicy(dir, release)
}

func updatePHPSessionPolicy(dir *os.File, release runtimecatalog.Release, request core.PHPSessionPolicyChange) (core.PHPSessionPolicy, error) {
	var empty core.PHPSessionPolicy
	if !core.PHP8Release(release) || !request.Valid() {
		return empty, errors.New("PHP 版本会话设置无效")
	}
	lock, err := lockPHPVersionSettings(dir, release.ID)
	if err != nil {
		return empty, err
	}
	defer lock.Close()
	current, err := readPHPSessionPolicy(dir, release)
	if err != nil {
		return empty, err
	}
	if current.Revision != request.ExpectedRevision {
		return empty, errors.New("PHP 会话设置已变化，请刷新后重试")
	}
	if current.LifetimeSeconds == request.LifetimeSeconds && current.CollectionPct == request.CollectionPct {
		return current, nil
	}
	out := core.PHPSessionPolicy{ReleaseID: release.ID, Revision: core.Hash(core.ID() + current.Revision),
		LifetimeSeconds: request.LifetimeSeconds, CollectionPct: request.CollectionPct}
	if err := writePHPVersionSettings(dir, release.ID, out); err != nil {
		return empty, err
	}
	readback, err := readPHPSessionPolicy(dir, release)
	if err != nil || readback != out {
		return empty, errors.New("保存后的 PHP 会话规则无法核对")
	}
	return out, nil
}

func phpSessionPolicyArgs(release runtimecatalog.Release) ([]string, error) {
	if !core.PHP8Release(release) {
		return nil, nil
	}
	settings, err := phpSessionPolicy(release)
	if err != nil {
		return nil, err
	}
	return phpSessionIniArgs(settings), nil
}

func phpSessionIniArgs(settings core.PHPSessionPolicy) []string {
	var args []string
	if settings.LifetimeSeconds > 0 {
		args = append(args, "-d", "session.gc_maxlifetime="+strconv.Itoa(settings.LifetimeSeconds))
	}
	if settings.CollectionPct >= 0 {
		args = append(args, "-d", "session.gc_probability="+strconv.Itoa(settings.CollectionPct),
			"-d", "session.gc_divisor=100")
	}
	return args
}

func servePHPSessionPolicy(w http.ResponseWriter, r *http.Request) {
	release, ok := runtimecatalog.Find(r.PathValue("id"))
	if !ok || !core.PHP8Release(release) || r.URL.RawQuery != "" || r.URL.ForceQuery {
		respond(w, http.StatusNotFound, map[string]string{"error": "未找到所选 PHP 8 运行时"})
		return
	}
	if _, err := LoadRuntime(release.ID); err != nil {
		respond(w, http.StatusConflict, map[string]string{"error": "所选 PHP 运行时尚未安装"})
		return
	}
	var out core.PHPSessionPolicy
	var err error
	if r.Method == http.MethodGet {
		out, err = phpSessionPolicy(release)
	} else {
		var change core.PHPSessionPolicyChange
		if !readJSON(w, r, &change) {
			return
		}
		if !change.Valid() {
			respond(w, http.StatusBadRequest, map[string]string{"error": "PHP 会话清理阈值或概率无效"})
			return
		}
		dir, openErr := openPHPSessionPolicies(true)
		if openErr == nil {
			defer dir.Close()
			out, err = updatePHPSessionPolicy(dir, release, change)
		} else {
			err = openErr
		}
	}
	if err != nil {
		respond(w, http.StatusConflict, map[string]string{"error": "PHP 会话设置无法核对，请刷新后重试"})
		return
	}
	respond(w, http.StatusOK, out)
}
