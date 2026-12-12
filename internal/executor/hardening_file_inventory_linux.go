//go:build linux

package executor

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"golang.org/x/sys/unix"

	"local/panel/internal/core"
)

func (s *Service) hardeningFileInventory(out *taskInventory) error {
	directory := s.systemPath("/etc")
	etc, err := openTaskStartupDirectory(directory)
	if err != nil {
		return errors.New("无法核对系统配置目录")
	}
	defer etc.Close()
	opened, err := etc.Stat()
	if err != nil {
		return errors.New("无法核对系统配置目录")
	}

	journal, journalErr := s.hardeningJournalRoot()
	if journal != nil {
		defer journal.Close()
	}
	canProtect := journalErr == nil && integrityKernelHasCapability()

	targets := make([]core.HardeningProtectionTarget, 0, len(core.HardeningFileRules())+len(core.HardeningFixedProtectionTargets()))
	for _, file := range core.HardeningFileRules() {
		target, _ := core.FindHardeningProtectionTarget(file.Name)
		targets = append(targets, target)
	}
	targets = append(targets, core.HardeningFixedProtectionTargets()...)
	cronFiles, partial := hardeningCronProtectionTargets(etc, taskInventoryLimit-len(targets))
	targets = append(targets, cronFiles...)
	unitFiles, partialUnits := hardeningLocalServiceTargets(etc, taskInventoryLimit-len(targets))
	targets = append(targets, unitFiles...)
	out.Partial = out.Partial || partial || partialUnits
	spoolPath := s.systemPath(core.HardeningUserCronParent)
	spool, spoolErr := openHardeningCronSpool(spoolPath)
	if spool != nil {
		defer spool.Close()
	}
	for _, target := range targets {
		root := etc
		var rootErr error
		if target.ID == core.HardeningUserCronDirectory {
			root, rootErr = spool, spoolErr
		}
		row := map[string]string{
			"path": target.Path(), "owner": "—", "mode": "—",
			"limit": fmt.Sprintf("%04o", target.Max), "immutable": "—", "state": "未发现",
		}
		if target.Directory {
			row["target_kind"] = "directory"
		}
		const required = unix.STATX_TYPE | unix.STATX_MODE | unix.STATX_UID | unix.STATX_GID | unix.STATX_NLINK
		var stat unix.Statx_t
		err := rootErr
		if err == nil {
			stat, err = readHardeningFileNamedStat(root, target.Relative)
		}
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil || stat.Mask&required != required:
			out.Partial = true
			row["state"] = "无法核对"
		case stat.Mode&unix.S_IFMT == unix.S_IFLNK:
			row["state"] = "符号链接"
		case !hardeningProtectionType(uint32(stat.Mode), uint64(stat.Nlink), target.Directory):
			row["state"] = "文件类型异常"
		default:
			mode := stat.Mode & 07777
			row["owner"] = fmt.Sprintf("%d / %d", stat.Uid, stat.Gid)
			row["mode"] = fmt.Sprintf("%04o", mode)
			row["immutable"] = "文件系统未报告"
			if stat.Attributes_mask&unix.STATX_ATTR_IMMUTABLE != 0 {
				row["immutable"] = "未锁定"
				if stat.Attributes&unix.STATX_ATTR_IMMUTABLE != 0 {
					row["immutable"] = "内核锁定"
				}
			}
			row["state"] = "权限符合"
			if !hardeningFileModeMatches(stat, target) {
				row["state"] = "权限需核对"
			}
			if max, ok := core.HardeningFileModeLimit(target.ID); ok && hardeningFileModeRepairable(stat, max) {
				row["repair_token"] = hardeningFileModeToken(stat)
			}
		}
		if journalErr == nil {
			hardeningFileProtectionStatus(journal, root, target, stat, canProtect && rootErr == nil, row)
		}
		out.add(row)
	}
	if spool != nil {
		reopened, openErr := openHardeningCronSpool(spoolPath)
		if openErr != nil {
			return errors.New("核查期间用户计划任务目录已变化")
		}
		before, beforeErr := spool.Stat()
		after, afterErr := reopened.Stat()
		_ = reopened.Close()
		if beforeErr != nil || afterErr != nil || !os.SameFile(before, after) || before.Mode() != after.Mode() {
			return errors.New("核查期间用户计划任务目录已变化")
		}
	}
	visible, err := os.Lstat(directory)
	if err != nil || !os.SameFile(opened, visible) || opened.Mode() != visible.Mode() {
		out.Rows = []map[string]string{}
		return errors.New("核查期间系统配置目录已变化")
	}
	return nil
}

func hardeningCronProtectionTargets(etc *os.File, limit int) ([]core.HardeningProtectionTarget, bool) {
	dir, err := openIntegrityFlagTarget(etc, core.HardeningCronDirectory, true)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false
	}
	if err != nil {
		return nil, true
	}
	defer dir.Close()

	var identity unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &identity); err != nil || identity.Uid != 0 || identity.Mode&0022 != 0 {
		return nil, true
	}
	names, err := dir.Readdirnames(limit + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, true
	}
	partial := len(names) > limit
	sort.Strings(names)
	rows := make([]core.HardeningProtectionTarget, 0, min(len(names), limit))
	for _, leaf := range names[:min(len(names), limit)] {
		if target, ok := core.FindHardeningProtectionTarget(core.HardeningCronIDPrefix + leaf); ok {
			rows = append(rows, target)
		}
	}
	var latest unix.Stat_t
	if unix.Fstatat(int(etc.Fd()), core.HardeningCronDirectory, &latest, unix.AT_SYMLINK_NOFOLLOW) != nil ||
		integrityInodeIdentityOf(latest) != integrityInodeIdentityOf(identity) || latest.Ctim != identity.Ctim {
		return nil, true
	}
	return rows, partial
}

func openHardeningLocalServiceDirectory(etc *os.File) (*os.File, error) {
	systemd, err := openIntegrityFlagTarget(etc, "systemd", true)
	if err != nil {
		return nil, err
	}
	defer systemd.Close()
	directory, err := openIntegrityFlagTarget(systemd, "system", true)
	if err != nil {
		return nil, err
	}
	for _, parent := range []*os.File{systemd, directory} {
		var identity unix.Stat_t
		if err := unix.Fstat(int(parent.Fd()), &identity); err != nil || identity.Uid != 0 || identity.Mode&0022 != 0 {
			directory.Close()
			return nil, errors.New("本机 systemd 服务目录权限无法核对")
		}
	}
	return directory, nil
}

func openHardeningLocalServiceDropin(directory *os.File, leaf string) (*os.File, error) {
	file, err := openIntegrityFlagTarget(directory, leaf, true)
	if err != nil {
		return nil, err
	}
	var identity unix.Stat_t
	if unix.Fstat(int(file.Fd()), &identity) != nil || identity.Uid != 0 || identity.Mode&0022 != 0 {
		file.Close()
		return nil, errors.New("本机 systemd 服务覆盖配置目录权限无法核对")
	}
	return file, nil
}

func hardeningLocalDropinTargets(directory *os.File, unit, leaf string, limit int) ([]core.HardeningProtectionTarget, bool) {
	if limit <= 0 {
		return nil, true
	}
	parent, err := openHardeningLocalServiceDropin(directory, leaf)
	if err != nil {
		return nil, true
	}
	defer parent.Close()
	root, _ := core.FindHardeningProtectionTarget(core.HardeningLocalDropinDirectoryPrefix + unit)
	targets := []core.HardeningProtectionTarget{root}
	names, err := parent.Readdirnames(limit)
	if err != nil && !errors.Is(err, io.EOF) {
		return targets, true
	}
	sort.Strings(names)
	for _, filename := range names[:min(len(names), limit-1)] {
		target, valid := core.FindHardeningProtectionTarget(core.HardeningLocalDropinFilePrefix + unit + "~" + filename)
		if !valid {
			continue
		}
		stat, err := readHardeningFileNamedStat(parent, filename)
		if err == nil && stat.Mode&unix.S_IFMT == unix.S_IFREG {
			targets = append(targets, target)
		}
	}
	return targets, len(names) == limit
}

func hardeningLocalServiceTargets(etc *os.File, limit int) ([]core.HardeningProtectionTarget, bool) {
	directory, err := openHardeningLocalServiceDirectory(etc)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false
	}
	if err != nil {
		return nil, true
	}
	defer directory.Close()
	const scanLimit = 1024
	names, err := directory.Readdirnames(scanLimit + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, true
	}
	sort.Strings(names)
	var targets []core.HardeningProtectionTarget
	partial := len(names) > scanLimit
	for _, leaf := range names[:min(len(names), scanLimit)] {
		if unit, dropin := strings.CutSuffix(leaf, ".d"); dropin {
			if _, valid := core.FindHardeningProtectionTarget(core.HardeningLocalDropinDirectoryPrefix + unit); valid {
				children, more := hardeningLocalDropinTargets(directory, unit, leaf, limit-len(targets))
				targets = append(targets, children...)
				partial = partial || more
			}
			continue
		}
		target, valid := core.FindHardeningProtectionTarget(core.HardeningLocalServiceIDPrefix + leaf)
		if !valid {
			continue
		}
		stat, err := readHardeningFileNamedStat(directory, leaf)
		if err != nil {
			partial = true
			continue
		}
		if stat.Mode&unix.S_IFMT != unix.S_IFREG {
			continue
		}
		if len(targets) == limit {
			return targets, true
		}
		targets = append(targets, target)
	}
	return targets, partial
}
