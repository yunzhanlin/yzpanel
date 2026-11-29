//go:build linux

package executor

import (
	"errors"
	"local/panel/internal/core"
	"os"
	"os/user"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

func prepareRuntimeBuildBase(id string) (string, error) {
	account, err := user.Lookup("panel-build")
	if err != nil {
		return "", err
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil || uid <= 0 {
		return "", errors.New("独立构建账户无效")
	}
	return prepareLegacyRuntimeBuildDirectory("/var/cache/panel-build", id, uint32(uid))
}

// Old installers recursively chowned this cache to panel-build. On an explicit
// retry, adopt only this exact task directory after the global build lock;
// never recursively change old source files, logs or compiler work trees.
func prepareLegacyRuntimeBuildDirectory(parent, id string, legacyUID uint32) (string, error) {
	if !core.ValidID(id) || legacyUID == uint32(os.Geteuid()) {
		return "", errors.New("构建缓存任务或旧账户无效")
	}
	if err := ownedRuntimePath(parent, true); err != nil {
		return "", err
	}
	dir, err := os.OpenFile(parent, os.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	if err := unix.Mkdirat(int(dir.Fd()), id, 0755); err != nil && !errors.Is(err, unix.EEXIST) {
		return "", err
	}
	fd, err := unix.Openat(int(dir.Fd()), id, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return "", err
	}
	if (st.Uid != uint32(os.Geteuid()) && st.Uid != legacyUID) || st.Mode&0022 != 0 {
		return "", errors.New("构建任务目录所有者或权限异常")
	}
	if st.Uid != uint32(os.Geteuid()) {
		if err := unix.Fchown(fd, os.Geteuid(), os.Getegid()); err != nil {
			return "", err
		}
	}
	if err := unix.Fchmod(fd, 0755); err != nil {
		return "", err
	}
	if err := unix.Mkdirat(fd, "source-cache", 0700); err != nil && !errors.Is(err, unix.EEXIST) {
		return "", err
	}
	cacheFD, err := unix.Openat(fd, "source-cache", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer unix.Close(cacheFD)
	if err := unix.Fstat(cacheFD, &st); err != nil {
		return "", err
	}
	if st.Uid != uint32(os.Geteuid()) || st.Mode&0777 != 0700 {
		return "", errors.New("源码缓存目录必须由执行器独占")
	}
	if err := unix.Fsync(fd); err != nil {
		return "", err
	}
	if err := dir.Sync(); err != nil {
		return "", err
	}
	return filepath.Join(parent, id), nil
}
