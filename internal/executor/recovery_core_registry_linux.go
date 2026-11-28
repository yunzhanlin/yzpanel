//go:build linux

package executor

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path"
	"strings"

	"golang.org/x/sys/unix"
)

// Catalog/cache files belong to this target, not to the source snapshot. Pin
// their full identity before exchanging directories and keep them with the old
// target in the rollback directory. Never execute or adopt their contents.
func coreRecoveryRegistrySnapshot(parent *os.File, uid, gid uint32) (map[string]coreRecoveryFile, error) {
	items := map[string]coreRecoveryFile{}
	var total int64
	var walk func(*os.File, string, string, int) error
	walk = func(parent *os.File, name, relative string, depth int) error {
		if depth > 8 || len(items) >= 128 {
			return errors.New("registry cache exceeds recovery bounds")
		}
		var before, after, named unix.Stat_t
		if e := unix.Fstatat(int(parent.Fd()), name, &before, unix.AT_SYMLINK_NOFOLLOW); e != nil {
			return e
		}
		dir := before.Mode&unix.S_IFMT == unix.S_IFDIR
		if before.Uid != uid || before.Gid != gid || dir && before.Mode&07777 != 0700 || !dir && (before.Mode&unix.S_IFMT != unix.S_IFREG || before.Mode&07777 != 0600 || before.Nlink != 1 || before.Size < 0 || before.Size > 16<<20) {
			return errors.New("registry cache has foreign ownership, links or permissions; preserve it")
		}
		flags := unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC
		if dir {
			flags |= unix.O_DIRECTORY
		}
		fd, e := unix.Openat(int(parent.Fd()), name, flags, 0)
		if e != nil {
			return e
		}
		f := os.NewFile(uintptr(fd), "registry-cache")
		defer f.Close()
		if unix.Fstat(fd, &after) != nil || !sameRecoveryStageSource(before, after) {
			return errors.New("registry cache changed while opening")
		}
		item := coreRecoveryFile{Device: uint64(before.Dev), Inode: before.Ino, Mode: before.Mode & 07777, UID: uid, GID: gid, Size: before.Size}
		if dir {
			entries, e := f.ReadDir(129)
			if e != nil && e != io.EOF {
				return e
			}
			if len(entries) > 128 {
				return errors.New("registry cache directory exceeds recovery bounds")
			}
			for _, entry := range entries {
				if entry.Name() == "." || entry.Name() == ".." || strings.ContainsAny(entry.Name(), "/\\\x00") {
					return errors.New("invalid registry cache name")
				}
				if e = walk(f, entry.Name(), path.Join(relative, entry.Name()), depth+1); e != nil {
					return e
				}
			}
		} else {
			total += before.Size
			if total > 32<<20 {
				return errors.New("registry cache total exceeds recovery bounds")
			}
			h := sha256.New()
			n, e := io.Copy(h, io.LimitReader(f, before.Size+1))
			if e != nil || n != before.Size {
				return errors.New("registry cache length changed")
			}
			item.SHA256 = hex.EncodeToString(h.Sum(nil))
		}
		if unix.Fstat(fd, &after) != nil || unix.Fstatat(int(parent.Fd()), name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || !sameRecoveryStageSource(before, after) || !sameRecoveryStageSource(after, named) {
			return errors.New("registry cache identity changed during capture")
		}
		items[relative] = item
		return nil
	}
	if e := walk(parent, "app-registry", ".", 0); e != nil {
		return nil, e
	}
	return items, nil
}
