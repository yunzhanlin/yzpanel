//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"local/panel/internal/core"
)

const hardeningFileRecordPrefix = "hardening-file-protection-"

func hardeningFileRecordName(name string) string { return hardeningFileRecordPrefix + name + ".json" }

func readHardeningFileProtection(root *os.Root, target core.HardeningProtectionTarget) (*integrityInodeFlagState, error) {
	leaf := hardeningFileRecordName(target.ID)
	file, err := hardeningReadBackupLimit(root, leaf, filepath.Join(root.Name(), leaf), true, 2048)
	if err != nil || !file.existed {
		return nil, err
	}
	var original integrityInodeFlagState
	if file.mode != 0600 || decodeHardeningPrivateJSON(file.data, &original, nil, 64) != nil ||
		original.Identity.Inode == 0 || original.Identity.UID != 0 ||
		!hardeningProtectionType(original.Identity.Mode, original.Identity.Links, target.Directory) || original.Flags < 0 ||
		original.Flags&integrityImmutableFlag != 0 {
		return nil, errors.New("关键文件写保护原记录无法核对")
	}
	return &original, nil
}

func hardeningFileProtectionIdentity(current integrityInodeIdentity, original integrityInodeIdentity) bool {
	// The immutable bit changes ctime, but not the original identity and
	// content metadata witnesses. Never transfer authority to a replacement.
	return current == original
}

func hardeningFileProtectionToken(stat unix.Statx_t) string {
	return core.Hash(fmt.Sprintf("%s:%d:%d:%d:%d", hardeningFileModeToken(stat),
		stat.Attributes&unix.STATX_ATTR_IMMUTABLE, stat.Size, stat.Mtime.Sec, stat.Mtime.Nsec))
}

func hardeningProtectionType(mode uint32, links uint64, directory bool) bool {
	if directory {
		return mode&unix.S_IFMT == unix.S_IFDIR && links > 0
	}
	return mode&unix.S_IFMT == unix.S_IFREG && links == 1
}

func hardeningFileModeMatches(stat unix.Statx_t, target core.HardeningProtectionTarget) bool {
	mode := stat.Mode & 07777
	if target.ID == core.HardeningUserCronDirectory {
		// Debian/Ubuntu's classic cron spool is root-owned with a separate
		// group and the sticky bit. Leave nonstandard layouts untouched.
		return stat.Uid == 0 && stat.Gid != 0 && mode == target.Max
	}
	return stat.Uid == 0 && mode&^target.Max == 0 && mode&0400 != 0 && (!target.Directory || mode&0100 != 0)
}

func openHardeningCronSpool(path string) (*os.File, error) {
	// The base may be a separately mounted /var filesystem, or a writable
	// bind inside the transient service. Child lookup still disallows mounts.
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, err
	}
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil || stat.Uid != 0 || stat.Mode&0022 != 0 {
		_ = unix.Close(fd)
		return nil, errors.New("用户计划任务的上级目录无法核对")
	}
	return os.NewFile(uintptr(fd), path), nil
}

func hardeningFileProtectable(stat unix.Statx_t, target core.HardeningProtectionTarget) bool {
	const required = unix.STATX_TYPE | unix.STATX_MODE | unix.STATX_UID | unix.STATX_GID |
		unix.STATX_NLINK | unix.STATX_INO | unix.STATX_CTIME
	return stat.Mask&required == required && stat.Ino != 0 &&
		hardeningProtectionType(uint32(stat.Mode), uint64(stat.Nlink), target.Directory) &&
		stat.Attributes_mask&unix.STATX_ATTR_IMMUTABLE != 0 && stat.Attributes&unix.STATX_ATTR_IMMUTABLE == 0 &&
		hardeningFileModeMatches(stat, target)
}

func writeHardeningFileProtection(root *os.Root, name string, original integrityInodeFlagState) error {
	data, err := json.Marshal(original)
	if err != nil {
		return err
	}
	temp := "." + hardeningFileRecordName(name) + "." + core.ID()
	record, err := openSecurityLeaf(root, temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer func() { _ = root.Remove(temp) }()
	if _, err = record.Write(data); err == nil {
		err = record.Sync()
	}
	if closeErr := record.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	fd := int(dir.Fd())
	if err = unix.Renameat2(fd, temp, fd, hardeningFileRecordName(name), unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	return dir.Sync()
}

func readHardeningFileNamedStat(root *os.File, name string) (unix.Statx_t, error) {
	var stat unix.Statx_t
	fd, err := unix.Openat2(int(root.Fd()), name, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC | unix.O_NOFOLLOW,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return stat, err
	}
	defer unix.Close(fd)
	err = unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_BASIC_STATS, &stat)
	return stat, err
}

func changeHardeningFileProtection(directory *os.File, journal *os.Root, name, action, expected string) (core.HardeningFileProtectionReceipt, error) {
	var out core.HardeningFileProtectionReceipt
	target, _ := core.FindHardeningProtectionTarget(name)
	if !core.ValidHardeningFileProtection(name, action, expected) {
		return out, errors.New("关键文件操作参数无效")
	}
	if path, local := strings.CutPrefix(target.Relative, core.HardeningLocalServiceDirectory+"/"); local {
		parent, err := openHardeningLocalServiceDirectory(directory)
		if err != nil {
			return out, err
		}
		defer parent.Close()
		if dropin, _, child := strings.Cut(path, "/"); child {
			dir, err := openHardeningLocalServiceDropin(parent, dropin)
			if err != nil {
				return out, err
			}
			defer dir.Close()
		}
	}
	original, err := readHardeningFileProtection(journal, target)
	if err != nil {
		return out, err
	}
	file, err := openIntegrityFlagTarget(directory, target.Relative, target.Directory)
	if err != nil {
		return out, err
	}
	defer file.Close()
	var pinned unix.Statx_t
	named, err := readHardeningFileNamedStat(directory, target.Relative)
	if err != nil || unix.Statx(int(file.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_BASIC_STATS, &pinned) != nil ||
		hardeningFileProtectionToken(pinned) != expected || hardeningFileProtectionToken(named) != expected {
		return out, errors.New("关键文件自上次核对后已变化")
	}
	current, err := readIntegrityInodeFlags(file, target.Directory)
	if err != nil {
		return out, err
	}
	if action == "protect" {
		if original != nil || current.Flags&integrityImmutableFlag != 0 || !hardeningFileProtectable(pinned, target) {
			return out, errors.New("关键文件不满足新建写保护的条件")
		}
		if err = writeHardeningFileProtection(journal, name, current); err != nil {
			return out, err
		}
	} else if original == nil || !hardeningFileProtectionIdentity(current.Identity, original.Identity) {
		return out, errors.New("未找到与当前文件一致的原保护记录")
	}
	if latest, err := readHardeningFileNamedStat(directory, target.Relative); err != nil || hardeningFileProtectionToken(latest) != expected {
		return out, errors.New("关键文件在操作前被替换或修改")
	}
	protect := action == "protect"
	if _, err := setIntegrityInodeImmutable(file, target.Directory, current, protect); err != nil {
		return out, err
	}
	observed, err := readHardeningFileNamedStat(directory, target.Relative)
	if err != nil || observed.Ino != pinned.Ino || observed.Dev_major != pinned.Dev_major || observed.Dev_minor != pinned.Dev_minor ||
		observed.Attributes_mask&unix.STATX_ATTR_IMMUTABLE == 0 || (observed.Attributes&unix.STATX_ATTR_IMMUTABLE != 0) != protect {
		return out, errors.New("无法回读原文件的实际写保护状态")
	}
	if !protect {
		if err := file.Sync(); err != nil {
			return out, err
		}
		if err := journal.Remove(hardeningFileRecordName(name)); err != nil {
			return out, err
		}
		if err := hardeningJournalSync(journal); err != nil {
			return out, err
		}
	}
	return core.HardeningFileProtectionReceipt{File: name, Protected: protect}, nil
}

func RunHardeningFileProtection(input string, out *os.File) error {
	action, rest, _ := strings.Cut(input, ":")
	name, expected, _ := strings.Cut(rest, ":")
	if os.Geteuid() != 0 || !integrityKernelHasCapability() || !core.ValidHardeningFileProtection(name, action, expected) {
		return errors.New("关键文件写保护需要有效请求和内核权限")
	}
	s := &Service{Config: Config{SystemRoot: "/", SecurityDir: "/etc/panel/security-apps"}}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	lock, err := s.hardeningMutationLock(ctx)
	if err != nil {
		return err
	}
	defer lock.Close()
	if _, err := s.readSoftwareManifest("system-hardening"); err != nil {
		return errors.New("系统加固原安装清单无法核对")
	}
	target, _ := core.FindHardeningProtectionTarget(name)
	openDirectory := openTaskStartupDirectory
	if target.ID == core.HardeningUserCronDirectory {
		openDirectory = openHardeningCronSpool
	}
	directory, err := openDirectory(target.BaseDirectory())
	if err != nil {
		return err
	}
	defer directory.Close()
	journal, err := s.hardeningJournalRoot()
	if err != nil {
		return err
	}
	defer journal.Close()
	result, err := changeHardeningFileProtection(directory, journal, name, action, expected)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}

func (s *Service) serveHardeningFileProtection(w http.ResponseWriter, r *http.Request) {
	name, action := r.PathValue("file"), r.PathValue("action")
	var in core.HardeningFileProtectionRequest
	if !readJSON(w, r, &in) {
		return
	}
	if !core.ValidHardeningFileProtection(name, action, in.Expected) || r.URL.RawQuery != "" || r.URL.ForceQuery {
		respond(w, http.StatusBadRequest, map[string]string{"error": "关键文件操作参数无效"})
		return
	}
	program, err := os.Readlink("/proc/self/exe")
	if err != nil || !filepath.IsAbs(program) || filepath.Base(program) != "panel-executor" ||
		s.systemPath("/etc") != "/etc" || s.Config.SecurityDir != "/etc/panel/security-apps" {
		respond(w, http.StatusConflict, map[string]string{"error": "关键文件执行器无法核对"})
		return
	}
	writePaths := "/etc"
	if name == core.HardeningUserCronDirectory {
		writePaths = "/etc/panel " + core.HardeningUserCronParent
	}
	raw, err := s.Config.Run(r.Context(), "/usr/bin/systemd-run", "--quiet", "--wait", "--pipe", "--collect", "--no-ask-password",
		"--unit=panel-hardening-file-"+core.ID()+".service", "--property=Type=oneshot", "--property=TimeoutStartSec=10s",
		"--property=NoNewPrivileges=yes", "--property=ProtectSystem=strict", "--property=ProtectHome=yes",
		"--property=PrivateTmp=yes", "--property=PrivateNetwork=yes", "--property=RestrictAddressFamilies=AF_UNIX",
		"--property=CapabilityBoundingSet=CAP_LINUX_IMMUTABLE CAP_DAC_OVERRIDE",
		"--property=ReadWritePaths="+writePaths, program,
		fmt.Sprintf("--hardening-file-protection=%s:%s:%s", action, name, in.Expected))
	var out core.HardeningFileProtectionReceipt
	if err != nil || json.Unmarshal([]byte(raw), &out) != nil || out.File != name || out.Protected != (action == "protect") {
		respond(w, http.StatusConflict, map[string]string{"error": "未确认内核写保护操作"})
		return
	}
	respond(w, http.StatusOK, out)
}

func hardeningFileProtectionStatus(journal *os.Root, directory *os.File, target core.HardeningProtectionTarget, stat unix.Statx_t, capable bool, row map[string]string) {
	original, err := readHardeningFileProtection(journal, target)
	if err != nil {
		row["immutable"] = "原保护记录待核对"
		return
	}
	if original == nil && (!capable || !hardeningFileProtectable(stat, target)) {
		return
	}
	fd, err := openIntegrityFlagTarget(directory, target.Relative, target.Directory)
	if err != nil {
		if original != nil {
			row["immutable"] = "原文件待核对"
		}
		return
	}
	defer fd.Close()
	var pinned unix.Statx_t
	if unix.Statx(int(fd.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_BASIC_STATS, &pinned) != nil ||
		hardeningFileProtectionToken(pinned) != hardeningFileProtectionToken(stat) {
		return
	}
	flags, err := readIntegrityInodeFlags(fd, target.Directory)
	if err != nil {
		row["immutable"] = "写保护状态待核对"
		return
	}
	if original == nil {
		if flags.Flags&integrityImmutableFlag == 0 {
			row["protection_action"] = "protect"
		}
	} else if !hardeningFileProtectionIdentity(flags.Identity, original.Identity) {
		row["immutable"] = "原文件待核对"
		return
	} else {
		row["immutable"] = "云栈写保护"
		if flags.Flags&integrityImmutableFlag == 0 {
			row["immutable"] = "原保护记录待结束"
		}
		if capable {
			row["protection_action"] = "release"
		}
	}
	if row["protection_action"] != "" {
		row["protection_id"] = target.ID
		row["protection_token"] = hardeningFileProtectionToken(stat)
	}
}

func (s *Service) requireHardeningFileProtectionReleased() error {
	root, err := s.hardeningJournalRoot()
	if err != nil {
		return err
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	names, err := dir.Readdirnames(2049)
	if (err != nil && !errors.Is(err, io.EOF)) || len(names) > 2048 {
		return errors.New("无法完整核对关键文件写保护记录")
	}
	for _, name := range names {
		if strings.HasPrefix(name, hardeningFileRecordPrefix) {
			return errors.New("存在关键文件写保护或未闭合原记录，请先在关键文件清单解除保护")
		}
	}
	return nil
}
