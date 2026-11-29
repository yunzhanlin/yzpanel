//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

const runtimeSourceMaxBytes = 64 << 20

func runtimeSourceDigestValid(want string) bool {
	digest, err := hex.DecodeString(want)
	return err == nil && len(digest) == sha256.Size && hex.EncodeToString(digest) == want
}

func sameRuntimeSourceFile(a, b os.FileInfo) bool {
	x, okX := a.Sys().(*syscall.Stat_t)
	y, okY := b.Sys().(*syscall.Stat_t)
	return okX && okY && os.SameFile(a, b) && x.Size == y.Size && x.Mtim == y.Mtim && x.Ctim == y.Ctim && x.Mode == y.Mode && x.Uid == y.Uid && x.Gid == y.Gid && x.Nlink == y.Nlink
}

// A retry may reuse only a bounded, owned, ordinary file whose bytes still
// match the reviewed catalog digest. Retain an old incomplete/corrupt download
// under a new exclusive name; never truncate it while another download runs.
func verifiedRuntimeSourceCache(ctx context.Context, destination, want string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if !runtimeSourceDigestValid(want) {
		return false, errors.New("源码固定 SHA-256 无效")
	}
	if err := ownedRuntimePath(filepath.Dir(destination), true); err != nil {
		return false, err
	}
	entry, err := os.Lstat(destination)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	stat, ok := entry.Sys().(*syscall.Stat_t)
	if !ok || !entry.Mode().IsRegular() || stat.Uid != uint32(os.Geteuid()) || stat.Nlink != 1 || entry.Mode().Perm()&0022 != 0 || entry.Size() > runtimeSourceMaxBytes {
		return false, errors.New("源码缓存类型、所有者、链接、权限或大小异常，拒绝覆盖")
	}
	f, err := os.OpenFile(destination, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !sameRuntimeSourceFile(entry, opened) {
		return false, errors.New("源码缓存在打开时发生变化")
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, runtimeSourceMaxBytes+1))
	if err != nil {
		return false, err
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	after, err := os.Lstat(destination)
	if err != nil || !sameRuntimeSourceFile(opened, after) || n != opened.Size() {
		return false, errors.New("源码缓存在摘要核对时发生变化")
	}
	if hex.EncodeToString(h.Sum(nil)) == want {
		return true, nil
	}
	retained := destination + ".rejected-" + core.ID()
	if err := unix.Renameat2(unix.AT_FDCWD, destination, unix.AT_FDCWD, retained, unix.RENAME_NOREPLACE); err != nil {
		return false, fmt.Errorf("无法保留原未通过校验的源码缓存: %w", err)
	}
	return false, syncRuntimeSourceDirectory(destination)
}

// Publish only after EOF, the size bound, the reviewed SHA-256 and fsync.
// A failed attempt remains private; an existing destination is never replaced.
func streamVerifiedRuntimeSource(body io.Reader, want, destination string) error {
	return streamVerifiedRuntimeSourceWithContext(context.Background(), body, want, destination)
}

func streamVerifiedRuntimeSourceWithContext(ctx context.Context, body io.Reader, want, destination string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !runtimeSourceDigestValid(want) {
		return errors.New("源码固定 SHA-256 无效")
	}
	if err := ownedRuntimePath(filepath.Dir(destination), true); err != nil {
		return err
	}
	pending := destination + ".pending-" + core.ID()
	f, err := os.OpenFile(pending, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(body, runtimeSourceMaxBytes+1))
	if err != nil {
		return err
	}
	if n > runtimeSourceMaxBytes {
		return errors.New("源码包超过限制（64 MiB），拒绝发布")
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		return errors.New("源码 SHA-256 不匹配，拒绝执行")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := unix.Renameat2(unix.AT_FDCWD, pending, unix.AT_FDCWD, destination, unix.RENAME_NOREPLACE); err != nil {
		return fmt.Errorf("源码目标已存在或发生变化，拒绝覆盖: %w", err)
	}
	return syncRuntimeSourceDirectory(destination)
}

func syncRuntimeSourceDirectory(destination string) error {
	dir, err := os.Open(filepath.Dir(destination))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
