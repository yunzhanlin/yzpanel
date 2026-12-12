//go:build linux

package executor

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

func openPHPVersionSettings(directory string, create bool) (*os.File, error) {
	base, err := openMariaDBCredentialRoot(phpConfigRoot)
	if err != nil {
		return nil, err
	}
	defer base.Close()
	if create {
		if err := unix.Mkdirat(int(base.Fd()), directory, 0700); err != nil && !errors.Is(err, unix.EEXIST) {
			return nil, err
		}
		if err := base.Sync(); err != nil {
			return nil, err
		}
	}
	return openMariaDBCredentialChild(base, directory, true)
}

func lockPHPVersionSettings(dir *os.File, releaseID string) (*os.File, error) {
	lock, err := coldStorageOpen(dir, releaseID+".lock", unix.O_RDWR|unix.O_CREAT, 0600)
	if err != nil {
		return nil, err
	}
	info, err := coldStorageStat(lock)
	if err != nil || info.Mode != unix.S_IFREG|0600 || info.Uid != 0 || info.Nlink != 1 {
		lock.Close()
		return nil, errors.New("PHP 版本设置锁不可信")
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		return nil, errors.New("所选 PHP 版本的设置正在变更")
	}
	return lock, nil
}

func writePHPVersionSettings(dir *os.File, releaseID string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	path := filepath.Join("/proc/self/fd", strconv.Itoa(int(dir.Fd())), releaseID+".json")
	return atomicWrite(path, raw, 0600)
}
