//go:build linux

package executor

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

func intrusionManifestDirectoryInfo(info os.FileInfo, dir, anchor bool) bool {
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return false
	}
	if dir {
		return info.IsDir() && (anchor && info.Mode().Perm()&0022 == 0 && info.Mode().Perm()&0700 == 0700 || !anchor && info.Mode().Perm() == 0700)
	}
	return info.Mode().IsRegular() && info.Mode().Perm() == 0600 && owner.Nlink == 1
}

func intrusionManifestRecordInfo(info os.FileInfo) bool {
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) || owner.Nlink != 1 || !info.Mode().IsRegular() ||
		info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return false
	}
	// Existing root-owned 0640 records are retained by transaction rollback.
	// Accept that legacy mode only for the executor's own group; never other
	// readable/writable records or a foreign group. New writes remain 0600.
	return info.Mode().Perm() == 0600 || info.Mode().Perm() == 0640 && owner.Gid == uint32(os.Getegid())
}

func (s *Service) intrusionManifestDirectory() (*os.Root, error) {
	if !filepath.IsAbs(s.Config.SecurityDir) || filepath.Clean(s.Config.SecurityDir) != s.Config.SecurityDir {
		return nil, errors.New("软件安装清单根目录无效")
	}
	info, err := os.Lstat(s.Config.SecurityDir)
	if err != nil {
		return nil, err
	}
	if !intrusionManifestDirectoryInfo(info, true, true) {
		return nil, errors.New("软件安装清单根目录身份或权限异常")
	}
	root, err := os.OpenRoot(s.Config.SecurityDir)
	if err != nil {
		return nil, errors.New("软件安装清单根目录打开期间变化或不可读取")
	}
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) || !intrusionManifestDirectoryInfo(opened, true, true) {
		root.Close()
		return nil, errors.New("软件安装清单根目录读取身份变化")
	}
	return root, nil
}

func (s *Service) intrusionManifestAnchorCurrent(root *os.Root) bool {
	opened, err := root.Stat(".")
	visible, visibleErr := os.Lstat(s.Config.SecurityDir)
	return err == nil && visibleErr == nil && os.SameFile(opened, visible) &&
		intrusionManifestDirectoryInfo(opened, true, true) && intrusionManifestDirectoryInfo(visible, true, true)
}
