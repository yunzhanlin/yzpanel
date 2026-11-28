//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

func hardeningValues(profile string) map[string]string {
	v := map[string]string{"fs.protected_hardlinks": "1", "fs.protected_symlinks": "1", "fs.protected_fifos": "2", "fs.protected_regular": "2", "kernel.kptr_restrict": "2", "kernel.dmesg_restrict": "1", "kernel.yama.ptrace_scope": "1", "net.ipv4.conf.all.accept_redirects": "0", "net.ipv4.conf.default.accept_redirects": "0", "net.ipv4.conf.all.send_redirects": "0", "net.ipv4.conf.default.send_redirects": "0", "net.ipv6.conf.all.accept_redirects": "0", "net.ipv6.conf.default.accept_redirects": "0"}
	if profile == "strict" {
		// 1 cannot be cleared in a running kernel. 2 provides the same
		// unprivileged-call restriction while allowing uninstall to restore it.
		v["kernel.unprivileged_bpf_disabled"] = "2"
		v["net.ipv4.conf.all.log_martians"] = "1"
	}
	return v
}

func hardeningKeys(values map[string]string) []string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func renderSysctl(values map[string]string) string {
	var out strings.Builder
	out.WriteString("# managed by panel system-hardening 1.0\n")
	for _, key := range hardeningKeys(values) {
		fmt.Fprintf(&out, "%s = %s\n", key, values[key])
	}
	return out.String()
}

func (s *Service) sysctlValue(ctx context.Context, key string) (string, error) {
	out, e := s.Config.Run(ctx, "/usr/sbin/sysctl", "-n", key)
	return strings.TrimSpace(out), e
}

// inspectHardening never applies a profile or reads the saved installation
// originals. A shared deadline bounds all reads, including a degraded host.
func (s *Service) inspectHardening(parent context.Context, profile string) *core.HardeningChecks {
	out := &core.HardeningChecks{Profile: profile, Items: []core.HardeningCheck{}}
	defer func() { out.CheckedAt = core.Now() }()
	if profile != "baseline" && profile != "strict" {
		out.Profile = ""
		out.Detail = "已保存的加固等级无法识别，未猜测目标值"
		return out
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	values := hardeningValues(profile)
	for _, key := range hardeningKeys(values) {
		row := core.HardeningCheck{Key: key, Expected: values[key], State: "unknown"}
		if ctx.Err() != nil {
			row.Detail = "本轮读取已取消或超时，未确认实际值"
		} else {
			actual, err := s.sysctlValue(ctx, key)
			switch {
			case err != nil:
				row.State = "read_error"
				row.Detail = "当前内核参数读取失败"
			case actual == "" || len(actual) > 10 || strings.IndexFunc(actual, func(r rune) bool { return r < '0' || r > '9' }) != -1:
				row.Detail = "未返回可识别的当前数值"
			default:
				n, parseErr := strconv.ParseUint(actual, 10, 32)
				if parseErr != nil {
					row.Detail = "未返回可识别的当前数值"
				} else {
					value := strconv.FormatUint(n, 10)
					row.Actual = &value
					row.State = "mismatch"
					if value == row.Expected {
						row.State = "match"
					}
				}
			}
		}
		out.Items = append(out.Items, row)
	}
	return out
}

func validHardeningPrevious(manifest softwareManifest) error {
	profile, _ := manifest.Settings["profile"].(string)
	if profile != "baseline" && profile != "strict" {
		return errors.New("系统加固安装记录的等级无效，拒绝修改")
	}
	values := hardeningValues(profile)
	if len(manifest.Previous) != len(values) {
		return errors.New("系统加固原值记录不完整，拒绝猜测恢复值；请核对安装前记录")
	}
	for key := range values {
		value, ok := manifest.Previous[key]
		if _, err := strconv.ParseUint(value, 10, 32); !ok || err != nil {
			return fmt.Errorf("系统加固参数 %s 原值记录无效，拒绝修改", key)
		}
	}
	return nil
}

func (s *Service) readHardeningValues(ctx context.Context, keys map[string]string) (map[string]string, error) {
	values := make(map[string]string, len(keys))
	for _, key := range hardeningKeys(keys) {
		value, err := s.sysctlValue(ctx, key)
		if err != nil {
			return nil, fmt.Errorf("无法读取内核参数 %s: %w", key, err)
		}
		if _, err = strconv.ParseUint(value, 10, 32); err != nil {
			return nil, fmt.Errorf("内核参数 %s 的原值不是有效数值", key)
		}
		values[key] = value
	}
	return values, nil
}

func (s *Service) verifyHardeningValues(ctx context.Context, values map[string]string) error {
	for _, key := range hardeningKeys(values) {
		actual, err := s.sysctlValue(ctx, key)
		if err != nil || actual != values[key] {
			return fmt.Errorf("内核参数 %s 实际值未生效: %w", key, errors.Join(err, errors.New("实际值与目标值不一致")))
		}
	}
	return nil
}

func irreversibleHardeningChange(live, target map[string]string) error {
	const key = "kernel.unprivileged_bpf_disabled"
	if want, tracked := target[key]; tracked && want == "1" && live[key] != "1" {
		return errors.New("拒绝写入不可撤销的 BPF 设置 1")
	}
	if want, tracked := target[key]; tracked && live[key] == "1" && want != "1" {
		return errors.New("当前内核的 BPF 设置为不可撤销的 1；请由管理员核对启动配置和恢复方案，拒绝部分修改")
	}
	return nil
}

func (s *Service) applyHardening(ctx context.Context, settings map[string]any, install bool, add func(string)) error {
	tx, lockErr := s.lockSecurityRecovery(true)
	if lockErr != nil {
		return lockErr
	}
	defer tx.close()
	if err := tx.admission(); err != nil {
		return err
	}
	old, oldErr := s.readSoftwareManifest("system-hardening")
	if install && oldErr == nil {
		return errors.New("系统基线加固已安装，请使用配置操作")
	}
	if oldErr != nil && !errors.Is(oldErr, os.ErrNotExist) {
		return fmt.Errorf("系统加固安装记录不可读取，拒绝覆盖: %w", oldErr)
	}
	if !install && oldErr != nil {
		return errors.New("请先安装系统基线加固")
	}
	profile, _ := settings["profile"].(string)
	if profile != "baseline" && profile != "strict" {
		return errors.New("系统加固等级无效")
	}
	if oldErr == nil {
		if err := validHardeningPrevious(old); err != nil {
			return err
		}
	}
	values := hardeningValues(profile)
	target := make(map[string]string, len(values)+len(old.Previous))
	for key, value := range old.Previous {
		target[key] = value // release parameters outside the new profile
	}
	for key, value := range values {
		target[key] = value
	}
	live, err := s.readHardeningValues(ctx, target)
	if err != nil {
		return err
	}
	if err = irreversibleHardeningChange(live, target); err != nil {
		return err
	}
	manifest := softwareManifest{ID: "system-hardening", Version: "1.0", Settings: settings, Previous: make(map[string]string, len(values)), InstalledAt: core.Now()}
	if oldErr == nil {
		manifest.InstalledAt = old.InstalledAt
	}
	for key := range values {
		if original, ok := old.Previous[key]; ok {
			manifest.Previous[key] = original
		} else {
			manifest.Previous[key] = live[key]
		}
	}
	path := s.systemPath("/etc/sysctl.d/99-zz-panel-hardening.conf")
	legacy := s.systemPath("/etc/sysctl.d/90-panel-hardening.conf")
	if err = os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	backups := make([]fileBackup, 0, 3)
	for _, name := range []string{path, legacy, s.softwareManifestPath("system-hardening")} {
		backup, e := backupFile(name)
		if e != nil {
			return e
		}
		if install && backup.existed {
			return errors.New("检测到未登记的系统加固配置，拒绝覆盖")
		}
		backups = append(backups, backup)
	}
	before, err := s.securityImages("system-hardening")
	if err != nil {
		return err
	}
	manifestData, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	after := []securityFileImage{securityTarget([]byte(renderSysctl(values)), 0644), {}, securityTarget(manifestData, 0600)}
	action := "configure"
	if install {
		action = "install"
	}
	if err = tx.prepare("system-hardening", action, before, after, live, target, intrusionServiceState{}); err != nil {
		return err
	}
	if err = atomicWrite(path, []byte(renderSysctl(values)), 0644); err == nil && backups[1].existed {
		err = s.removeSecurityFile(legacy)
	}
	if err == nil {
		_, err = s.Config.Run(ctx, "/usr/sbin/sysctl", "-p", path)
	}
	if err == nil {
		for _, key := range hardeningKeys(old.Previous) {
			if _, retained := values[key]; retained {
				continue
			}
			if _, err = s.Config.Run(ctx, "/usr/sbin/sysctl", "-w", key+"="+target[key]); err != nil {
				break
			}
		}
	}
	if err == nil {
		err = s.verifyHardeningValues(ctx, target)
	}
	if err == nil {
		err = s.writeSoftwareManifest(manifest)
	}
	if err != nil {
		return tx.rollback(err)
	}
	if err = tx.save("committed"); err != nil {
		return tx.rollback(err)
	}
	add("应用固定 sysctl 基线，记录新增参数原值并恢复已移出等级的参数")
	return nil
}

func (s *Service) uninstallHardening(ctx context.Context, add func(string)) error {
	tx, lockErr := s.lockSecurityRecovery(true)
	if lockErr != nil {
		return lockErr
	}
	defer tx.close()
	if err := tx.admission(); err != nil {
		return err
	}
	manifest, err := s.readSoftwareManifest("system-hardening")
	if err != nil {
		return errors.New("系统基线加固未安装或安装记录不可读取")
	}
	if err = validHardeningPrevious(manifest); err != nil {
		return err
	}
	live, err := s.readHardeningValues(ctx, manifest.Previous)
	if err != nil {
		return err
	}
	if err = irreversibleHardeningChange(live, manifest.Previous); err != nil {
		return err
	}
	backups := make([]fileBackup, 0, 3)
	for _, path := range []string{s.systemPath("/etc/sysctl.d/99-zz-panel-hardening.conf"), s.systemPath("/etc/sysctl.d/90-panel-hardening.conf"), s.softwareManifestPath("system-hardening")} {
		backup, e := backupFile(path)
		if e != nil {
			return e
		}
		backups = append(backups, backup)
	}
	before, err := s.securityImages("system-hardening")
	if err != nil {
		return err
	}
	if err = tx.prepare("system-hardening", "uninstall", before, make([]securityFileImage, 3), live, manifest.Previous, intrusionServiceState{}); err != nil {
		return err
	}
	for _, backup := range backups[:2] {
		if err = s.removeSecurityFile(backup.path); err != nil {
			return tx.rollback(err)
		}
	}
	for _, key := range hardeningKeys(manifest.Previous) {
		if _, err = s.Config.Run(ctx, "/usr/sbin/sysctl", "-w", key+"="+manifest.Previous[key]); err != nil {
			return tx.rollback(err)
		}
	}
	if err = s.verifyHardeningValues(ctx, manifest.Previous); err == nil {
		err = s.removeSecurityFile(s.softwareManifestPath("system-hardening"))
	}
	if err != nil {
		return tx.rollback(err)
	}
	if err = tx.save("committed"); err != nil {
		return tx.rollback(err)
	}
	add("移除 sysctl 基线并逐项核对安装前实际值已恢复")
	return nil
}
