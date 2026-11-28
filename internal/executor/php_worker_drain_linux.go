//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// A zero MainPID does not prove that the unit's forked children have exited.
// Capture the original group before stopping; systemd may clear ControlGroup
// while a failed/unavailable stop is being inspected.
func (s *Service) phpWorkerGroup(ctx context.Context, v core.PHPWorker) (string, bool, error) {
	out, e := s.Config.Run(ctx, "/usr/bin/systemctl", "show", phpWorkerUnit(v.ID), "--property=ActiveState,MainPID,ControlGroup")
	if e != nil {
		return "", false, e
	}
	p := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		k, value, ok := strings.Cut(line, "=")
		if ok {
			p[k] = value
		}
	}
	pid, e := strconv.Atoi(p["MainPID"])
	group, hasGroup := p["ControlGroup"]
	if e != nil || pid < 0 || !hasGroup {
		return "", false, errors.New("无法核对 PHP 进程控制组")
	}
	stopped := false
	switch p["ActiveState"] {
	case "inactive", "failed":
		stopped = pid == 0
	case "active", "activating", "deactivating":
	default:
		return "", false, errors.New("无法核对 PHP 进程停止状态")
	}
	if group != "" && group != "/system.slice/"+phpWorkerUnit(v.ID) {
		return "", false, errors.New("PHP 进程控制组路径不匹配")
	}
	// Restart=always has an activating/auto-restart interval with no process
	// or group. This is safe to stop, but is never itself a drain proof: the
	// caller must still stop the unit and inspect its canonical cgroup path.
	if group == "" && !stopped && (p["ActiveState"] != "activating" || pid != 0) {
		return "", false, errors.New("运行中的 PHP 进程缺少控制组")
	}
	return group, stopped, nil
}

func (s *Service) phpWorkerGroupEmpty(group string, v core.PHPWorker) error {
	return s.phpUnitGroupEmpty(group, "/system.slice/"+phpWorkerUnit(v.ID))
}

func (s *Service) phpUnitGroupEmpty(group, expected string) error {
	if group == "" {
		return nil
	}
	if group != expected {
		return errors.New("PHP 控制组身份无效")
	}
	// cgroup.events populated includes descendants, unlike cgroup.procs.
	base := filepath.Join(s.Config.SystemRoot, "sys/fs/cgroup")
	for _, p := range []string{filepath.Join(s.Config.SystemRoot, "sys"), filepath.Join(s.Config.SystemRoot, "sys/fs"), base, filepath.Join(base, "system.slice")} {
		if e := ordinary(p, true); e != nil {
			return e
		}
	}
	if e := ordinary(filepath.Join(base, "cgroup.controllers"), false); e != nil {
		return fmt.Errorf("需要 cgroup v2 排空证明: %w", e)
	}
	dir := filepath.Join(base, strings.TrimPrefix(group, "/"))
	for parent := filepath.Dir(dir); parent != base; parent = filepath.Dir(parent) {
		if e := ordinary(parent, true); errors.Is(e, os.ErrNotExist) {
			return nil
		} else if e != nil {
			return e
		}
	}
	if e := ordinary(dir, true); errors.Is(e, os.ErrNotExist) {
		return nil
	} else if e != nil {
		return e
	}
	path := filepath.Join(dir, "cgroup.events")
	if e := ordinary(path, false); e != nil {
		return e
	}
	b, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	populated := ""
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "populated" {
			if populated != "" {
				return errors.New("控制组 populated 字段重复")
			}
			populated = fields[1]
		}
	}
	if populated != "0" {
		return fmt.Errorf("PHP 进程控制组尚未排空或状态未知: populated=%q", populated)
	}
	return nil
}

func (s *Service) phpWorkerDrainProof(ctx context.Context, v core.PHPWorker, originalGroup string) error {
	group, stopped, e := s.phpWorkerGroup(ctx, v)
	if e != nil {
		return e
	}
	if !stopped {
		return errors.New("PHP 进程尚未完全停止")
	}
	if e = s.phpWorkerGroupEmpty(originalGroup, v); e != nil {
		return e
	}
	if e = s.phpWorkerGroupEmpty(group, v); e != nil {
		return e
	}
	// Always inspect the canonical path, even if systemd has already cleared
	// ControlGroup before a repeated stop/delete or a crash recovery inspection.
	return s.phpWorkerGroupEmpty("/system.slice/"+phpWorkerUnit(v.ID), v)
}
