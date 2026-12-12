//go:build linux

package executor

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"local/panel/internal/core"
)

func hardeningFileModeToken(info unix.Statx_t) string {
	return core.Hash(fmt.Sprintf("%d:%d:%d:%d:%d:%d:%d:%d:%d", info.Dev_major, info.Dev_minor, info.Ino,
		info.Ctime.Sec, info.Ctime.Nsec, info.Mode, info.Uid, info.Gid, info.Nlink))
}

func hardeningFileModeRepairable(info unix.Statx_t, maximum uint16) bool {
	const required = unix.STATX_TYPE | unix.STATX_MODE | unix.STATX_UID | unix.STATX_GID |
		unix.STATX_NLINK | unix.STATX_INO | unix.STATX_CTIME
	mode := info.Mode & 07777
	return info.Mask&required == required && info.Ino != 0 && info.Mode&unix.S_IFMT == unix.S_IFREG &&
		info.Uid == 0 && info.Nlink == 1 && info.Attributes&unix.STATX_ATTR_IMMUTABLE == 0 &&
		mode&0400 != 0 && mode&^maximum != 0
}

func repairHardeningFileModeAt(directory, name, expected string) (core.HardeningFileRepairReceipt, error) {
	var empty core.HardeningFileRepairReceipt
	limit, allowed := core.HardeningFileModeLimit(name)
	if !allowed || !(core.HardeningFileRepairRequest{Expected: expected}).Valid() {
		return empty, errors.New("文件或原权限回执无效")
	}
	root, err := openTaskStartupDirectory(directory)
	if err != nil {
		return empty, err
	}
	defer root.Close()
	fd, err := unix.Openat(int(root.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return empty, err
	}
	defer unix.Close(fd)
	var before unix.Statx_t
	if err := unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_BASIC_STATS, &before); err != nil ||
		!hardeningFileModeRepairable(before, limit) || hardeningFileModeToken(before) != expected {
		return empty, errors.New("文件身份或原权限已变化，请重新核对")
	}
	n, err := unix.Fgetxattr(fd, "system.posix_acl_access", nil)
	if n > 0 || err != nil && !errors.Is(err, unix.ENODATA) && !errors.Is(err, unix.ENOTSUP) {
		return empty, errors.New("文件具有自定义权限 ACL，未调整原权限")
	}
	var visible unix.Statx_t
	if err := unix.Statx(int(root.Fd()), name, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT, unix.STATX_BASIC_STATS, &visible); err != nil ||
		hardeningFileModeToken(visible) != expected {
		return empty, errors.New("系统文件在修复前已替换")
	}
	want := before.Mode & limit
	if err := unix.Fchmod(fd, uint32(want)); err != nil {
		return empty, err
	}
	if err := unix.Fsync(fd); err != nil {
		return empty, err
	}
	var after unix.Statx_t
	if err := unix.Statx(int(root.Fd()), name, unix.AT_SYMLINK_NOFOLLOW|unix.AT_NO_AUTOMOUNT, unix.STATX_BASIC_STATS, &after); err != nil ||
		after.Ino != before.Ino || after.Dev_major != before.Dev_major || after.Dev_minor != before.Dev_minor ||
		after.Uid != before.Uid || after.Gid != before.Gid || after.Nlink != 1 || after.Size != before.Size ||
		after.Mtime != before.Mtime || after.Mode != unix.S_IFREG|want {
		return empty, errors.New("未能确认原文件在修复后的权限")
	}
	return core.HardeningFileRepairReceipt{File: name, Before: before.Mode & 07777, After: want}, nil
}

func RunHardeningFileModeRepair(input string, out *os.File) error {
	name, expected, ok := strings.Cut(input, ":")
	if !ok || os.Geteuid() != 0 {
		return errors.New("文件权限修复需要 Root 执行器与原核查回执")
	}
	result, err := repairHardeningFileModeAt("/etc", name, expected)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(result)
}

func (s *Service) serveHardeningFileModeRepair(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	if _, ok := core.HardeningFileModeLimit(name); !ok || r.URL.RawQuery != "" || r.URL.ForceQuery {
		respond(w, http.StatusNotFound, map[string]string{"error": "未知的受管系统文件"})
		return
	}
	var in core.HardeningFileRepairRequest
	if !readJSON(w, r, &in) {
		return
	}
	if !in.Valid() {
		respond(w, http.StatusBadRequest, map[string]string{"error": "原权限回执无效"})
		return
	}
	view, err := s.inspectHardeningWorkspace(r.Context())
	if err != nil || !view.Installed {
		respond(w, http.StatusConflict, map[string]string{"error": "请先核对已安装的系统加固模块"})
		return
	}
	program, err := os.Readlink("/proc/self/exe")
	if err != nil || !filepath.IsAbs(program) || filepath.Base(program) != "panel-executor" || s.systemPath("/etc") != "/etc" {
		respond(w, http.StatusConflict, map[string]string{"error": "文件权限执行器无法核对"})
		return
	}
	raw, err := s.Config.Run(r.Context(), "/usr/bin/systemd-run", "--quiet", "--wait", "--pipe", "--collect", "--no-ask-password",
		"--unit=panel-hardening-file-"+core.ID()+".service", "--property=Type=oneshot", "--property=TimeoutStartSec=10s",
		"--property=NoNewPrivileges=yes", "--property=ProtectSystem=strict", "--property=ProtectHome=yes",
		"--property=PrivateTmp=yes", "--property=PrivateNetwork=yes", "--property=RestrictAddressFamilies=AF_UNIX",
		"--property=ReadWritePaths=/etc/"+name, program, "--hardening-file-mode="+name+":"+in.Expected)
	var out core.HardeningFileRepairReceipt
	if err != nil || json.Unmarshal([]byte(raw), &out) != nil || !out.ValidFor(name) {
		respond(w, http.StatusConflict, map[string]string{"error": "未确认文件权限修复，请重新核对原文件"})
		return
	}
	respond(w, http.StatusOK, out)
}
