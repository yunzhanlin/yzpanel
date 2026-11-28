//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"strconv"
	"strings"
	"time"
)

// A pool has a 90-second systemd stop limit. Allow time for its stop and the
// systemd reply without raising the default limit for unrelated commands.
const phpPoolCommandWait = 120 * time.Second

type phpPoolIntent struct {
	active, enabled bool
}

type phpBindingChange struct {
	s                 *Service
	site, old         core.Site
	path              string
	before, candidate workerFileSnapshot
	oldIntent         phpPoolIntent
	oldTouched        bool
}

func validPoolSite(site core.Site) bool {
	r, ok := runtimecatalog.Find(site.PHPVersionID)
	return core.ValidID(site.ID) && ok && r.Family == "php" && core.ValidatePHPSettings(site.Settings.PHP) == nil
}

func (s *Service) poolIntent(ctx context.Context, site core.Site) (phpPoolIntent, error) {
	var intent phpPoolIntent
	if !validPoolSite(site) {
		return intent, errors.New("PHP 池身份无效")
	}
	var e error
	if intent.active, e = s.systemdUnitState(ctx, "is-active", poolUnit(site)); e != nil {
		return intent, e
	}
	intent.enabled, e = s.systemdUnitState(ctx, "is-enabled", poolUnit(site))
	return intent, e
}

func (s *Service) poolCommand(ctx context.Context, action string, site core.Site) error {
	if !validPoolSite(site) || (action != "stop" && action != "start" && action != "enable" && action != "disable") {
		return errors.New("PHP 池操作无效")
	}
	_, e := s.Config.RunWait(ctx, phpPoolCommandWait, "/usr/bin/systemctl", action, poolUnit(site))
	return e
}

func poolControlGroup(site core.Site) string {
	// systemd places template instances in their implicit per-template slice.
	return "/system.slice/system-panel\\x2dphp.slice/" + poolUnit(site)
}

func (s *Service) poolProcessStopped(ctx context.Context, site core.Site) (bool, error) {
	if !validPoolSite(site) {
		return false, errors.New("PHP 池身份无效")
	}
	unit := poolUnit(site)
	out, e := s.Config.Run(ctx, "/usr/bin/systemctl", "show", unit, "--property=ActiveState,MainPID,ControlGroup")
	if e != nil {
		return false, e
	}
	props := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		k, value, ok := strings.Cut(line, "=")
		if ok {
			if _, duplicate := props[k]; duplicate {
				return false, errors.New("PHP 池停止状态重复")
			}
			props[k] = value
		}
	}
	pid, e := strconv.Atoi(props["MainPID"])
	group, found := props["ControlGroup"]
	if e != nil || pid < 0 || !found || (group != "" && group != poolControlGroup(site)) {
		return false, errors.New("PHP 池控制组或进程身份无法核对")
	}
	switch props["ActiveState"] {
	case "inactive", "failed":
		return pid == 0, nil
	case "active", "activating", "deactivating":
		if group == "" && (props["ActiveState"] != "activating" || pid != 0) {
			return false, errors.New("运行中的 PHP 池缺少控制组")
		}
		return false, nil
	default:
		return false, errors.New("PHP 池停止状态无法核对")
	}
}

func (s *Service) poolStopped(ctx context.Context, site core.Site) error {
	stopped, e := s.poolProcessStopped(ctx, site)
	if e != nil {
		return e
	}
	if !stopped {
		return errors.New("PHP 池尚未完全停止")
	}
	return s.phpUnitGroupEmpty(poolControlGroup(site), poolControlGroup(site))
}

func (s *Service) retirePHPPool(ctx context.Context, site core.Site) error {
	// Stop and independently prove an empty control group before removing boot
	// intent. A successful systemctl invocation alone is not a drain receipt.
	if _, e := s.poolProcessStopped(ctx, site); e != nil {
		return e
	}
	if e := s.poolCommand(ctx, "stop", site); e != nil {
		return e
	}
	if e := s.poolStopped(ctx, site); e != nil {
		return e
	}
	if e := s.poolCommand(ctx, "disable", site); e != nil {
		return e
	}
	intent, e := s.poolIntent(ctx, site)
	if e != nil {
		return e
	}
	if intent.active || intent.enabled {
		return errors.New("PHP 池停止或开机禁用未生效")
	}
	return s.poolStopped(ctx, site)
}

func (s *Service) restorePHPPool(ctx context.Context, site core.Site, intent phpPoolIntent) error {
	boot, active := "disable", "stop"
	if intent.enabled {
		boot = "enable"
	}
	if intent.active {
		active = "start"
	}
	if e := s.poolCommand(ctx, boot, site); e != nil {
		return e
	}
	if e := s.poolCommand(ctx, active, site); e != nil {
		return e
	}
	actual, e := s.poolIntent(ctx, site)
	if e != nil {
		return e
	}
	if actual != intent {
		return errors.New("原 PHP 池运行与开机状态未恢复")
	}
	if !intent.active {
		return s.poolStopped(ctx, site)
	}
	return nil
}

func (s *Service) newPHPBindingChange(ctx context.Context, site core.Site, path string) (*phpBindingChange, error) {
	before, e := workerSnapshotBytes(path, true)
	if e != nil {
		return nil, e
	}
	c := &phpBindingChange{s: s, site: site, path: path, before: before}
	if before.Exists {
		if json.Unmarshal(before.Data, &c.old) != nil || c.old.ID != site.ID || (c.old.PHPVersionID != "" && !validPoolSite(c.old)) {
			return nil, errors.New("原 PHP 绑定身份或内容损坏")
		}
		if c.old.PHPVersionID != "" {
			if c.oldIntent, e = s.poolIntent(ctx, c.old); e != nil {
				return nil, e
			}
		}
	}
	site.RuntimeInstanceID = core.PHPInstanceID(site)
	data, e := json.Marshal(site)
	if e != nil {
		return nil, e
	}
	c.candidate = workerFileSnapshot{Exists: true, Data: data}
	return c, nil
}

func (c *phpBindingChange) commit(ctx context.Context) error {
	if e := allowedSnapshotFile(c.path, c.before, c.before); e != nil {
		return e
	}
	if c.site.PHPVersionID != "" {
		if poolID(c.site) == poolID(c.old) {
			c.oldTouched = true
		}
		if e := c.s.poolCommand(ctx, "enable", c.site); e != nil {
			return e
		}
		intent, e := c.s.poolIntent(ctx, c.site)
		if e != nil {
			return e
		}
		if !intent.active || !intent.enabled {
			return errors.New("候选 PHP 池运行或开机状态未生效")
		}
	}
	if c.old.PHPVersionID != "" && poolID(c.old) != poolID(c.site) {
		c.oldTouched = true // A failed systemctl call may already have changed state.
		if e := c.s.retirePHPPool(ctx, c.old); e != nil {
			return fmt.Errorf("旧 PHP 池清理失败，未提交新绑定: %w", e)
		}
	}
	if e := allowedSnapshotFile(c.path, c.before, c.before); e != nil {
		return e
	}
	return atomicWrite(c.path, c.candidate.Data, 0600)
}

func (c *phpBindingChange) rollback() error {
	// Compensation must have its own finite command budgets even when the
	// initiating request was cancelled. Never overwrite an external binding.
	ctx := context.Background()
	if e := allowedSnapshotFile(c.path, c.before, c.candidate); e != nil {
		return e
	}
	var errs []error
	if c.oldTouched {
		if e := c.s.restorePHPPool(ctx, c.old, c.oldIntent); e != nil {
			errs = append(errs, fmt.Errorf("原 PHP 池恢复失败: %w", e))
		}
	}
	if c.site.PHPVersionID != "" && poolID(c.old) != poolID(c.site) {
		if e := c.s.retirePHPPool(ctx, c.site); e != nil {
			errs = append(errs, fmt.Errorf("候选 PHP 池清理失败: %w", e))
		}
	}
	actual, e := workerSnapshotBytes(c.path, true)
	if e != nil {
		errs = append(errs, e)
	} else if actual.Exists == c.candidate.Exists && bytes.Equal(actual.Data, c.candidate.Data) {
		if e := restoreSnapshotFile(c.path, c.before, 0600); e != nil {
			errs = append(errs, e)
		}
	} else if actual.Exists != c.before.Exists || !bytes.Equal(actual.Data, c.before.Data) {
		errs = append(errs, errors.New("PHP 绑定恢复期间发生外部变化"))
	}
	return errors.Join(errs...)
}
