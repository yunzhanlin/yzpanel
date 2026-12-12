//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
)

func idlePHPSystemdJob(value string) bool {
	return value == "" || value == "0" || strings.HasPrefix(value, "0 ")
}

func (s *Service) activePHPPoolInvocation(ctx context.Context, site core.Site, release runtimecatalog.Release) (string, error) {
	unit := poolUnit(site)
	raw, err := s.Config.Run(ctx, "/usr/bin/systemctl", "show", unit,
		"--property=Id,LoadState,ActiveState,SubState,MainPID,InvocationID,ControlGroup,Job")
	if err != nil {
		return "", err
	}
	p := parseSystemdProperties(raw)[unit]
	invocation := p["InvocationID"]
	pid, pidErr := strconv.Atoi(p["MainPID"])
	if p["LoadState"] != "loaded" || p["ActiveState"] != "active" || p["SubState"] != "running" ||
		p["ControlGroup"] != poolControlGroup(site) || !idlePHPSystemdJob(p["Job"]) ||
		pidErr != nil || pid < 2 || !core.ValidPHPServiceInvocation(invocation) {
		return "", errors.New("目标 PHP-FPM 池未处于稳定运行状态")
	}
	exe, err := os.Readlink(s.systemPath(fmt.Sprintf("/proc/%d/exe", pid)))
	if err != nil || exe != release.FPM() {
		return "", errors.New("目标 PHP-FPM 进程与所选版本不符")
	}
	return invocation, nil
}

func (s *Service) activePHPPoolSocket(ctx context.Context, site core.Site) error {
	path := s.systemPath(poolSocket(site))
	dir, err := openMariaDBCredentialRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	if _, err := phpWakeSocketAt(dir); err != nil {
		return err
	}
	conn, err := (&net.Dialer{Timeout: 500 * time.Millisecond}).DialContext(ctx, "unix", path)
	if err != nil {
		return err
	}
	return conn.Close()
}

func (s *Service) restartPHPPool(ctx context.Context, instance, expected string) (out core.PHPPoolRestartResult, dispatched bool, err error) {
	if !phpServiceID.MatchString(instance) || !core.ValidPHPServiceInvocation(expected) {
		return out, false, errors.New("PHP-FPM 操作标识无效")
	}
	releaseWeb, err := s.lockSiteWebMutation(ctx)
	if err != nil {
		return out, false, err
	}
	defer releaseWeb()
	if err := s.phpWorkerMutationBusy(); err != nil {
		return out, false, err
	}
	if err := lockWebMutex(ctx, &s.mu); err != nil {
		return out, false, err
	}
	defer s.mu.Unlock()
	unlockRuntime, err := s.lockRuntimeUse()
	if err != nil {
		return out, false, err
	}
	defer unlockRuntime()
	bindings, err := openMariaDBCredentialRoot(s.systemPath(phpConfigRoot + "/bindings"))
	if err != nil {
		return out, false, err
	}
	defer bindings.Close()
	site, original, err := readPHPPoolBinding(bindings, instance)
	if err != nil || site.Settings.Mode != "files" {
		return out, false, errors.New("PHP-FPM 绑定无法核对")
	}
	if err := s.siteApplyGuard(site.ID, ""); err != nil {
		return out, false, err
	}
	if err := s.phpWorkerSiteMutationGuard(site.ID); err != nil {
		return out, false, err
	}
	release, _ := runtimecatalog.Find(site.PHPVersionID)
	if _, err := LoadRuntime(release.ID); err != nil {
		return out, false, err
	}
	if _, state := s.readFPMConfiguration(site, instance); state != "ready" {
		return out, false, errors.New("目标 FPM 配置无法核对，请先查看配置差异")
	}
	if current, err := s.activePHPPoolInvocation(ctx, site, release); err != nil || current != expected {
		return out, false, errors.New("PHP-FPM 状态已变化，请重新核对后提交")
	}
	if err := ctx.Err(); err != nil {
		return out, false, err
	}
	if _, err := s.Config.Run(ctx, "/usr/bin/systemctl", "--no-block", "--job-mode=fail", "try-restart", poolUnit(site)); err != nil {
		return out, true, err
	}

	poll := time.NewTicker(250 * time.Millisecond)
	defer poll.Stop()
	for {
		invocation, observedErr := s.activePHPPoolInvocation(ctx, site, release)
		if observedErr == nil && invocation != expected && s.activePHPPoolSocket(ctx, site) == nil {
			_, current, err := readPHPPoolBinding(bindings, instance)
			if err != nil || !bytes.Equal(original, current) {
				return out, true, errors.New("PHP-FPM 重启时站点绑定发生变化")
			}
			return core.PHPPoolRestartResult{InstanceID: instance, Invocation: invocation}, true, nil
		}
		select {
		case <-ctx.Done():
			return out, true, ctx.Err()
		case <-poll.C:
		}
	}
}

func (s *Service) servePHPPoolRestart(w http.ResponseWriter, r *http.Request) {
	var in core.PHPPoolRestartRequest
	if !readJSON(w, r, &in) {
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		respond(w, http.StatusBadRequest, map[string]string{"error": "无效 PHP-FPM 重启请求"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	result, dispatched, err := s.restartPHPPool(ctx, r.PathValue("instance"), in.Invocation)
	if err != nil {
		if !dispatched {
			respond(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		respond(w, http.StatusServiceUnavailable, map[string]string{"error": "原重启请求已发出，PHP-FPM 新进程或监听尚待核对"})
		return
	}
	respond(w, http.StatusOK, result)
}
