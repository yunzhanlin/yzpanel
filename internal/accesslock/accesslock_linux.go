//go:build linux

// Package accesslock coordinates Core commits with Root entry recovery.
package accesslock

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

const Path = "/run/panel-executor/panel-access-commit.lock"

// Only Root creates this lock in a Root-owned, non-writable directory. Core
// opens the same inode read-only; Linux flock does not require file writes.
func Lock(ctx context.Context, path string, group int, create bool) (*os.File, error) {
	st, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	stat, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.IsDir() || stat.Uid != 0 || st.Mode().Perm()&0022 != 0 {
		return nil, errors.New("unsafe access commit lock directory")
	}
	if create {
		f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDONLY|syscall.O_NOFOLLOW, 0600)
		if e == nil {
			e = f.Chown(0, group)
			if e == nil {
				e = f.Chmod(0660)
			}
			closeErr := f.Close()
			if e != nil {
				return nil, e
			}
			if closeErr != nil {
				return nil, closeErr
			}
		} else if !errors.Is(e, os.ErrExist) {
			return nil, e
		}
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	st, err = f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	stat, ok = st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || stat.Uid != 0 || int(stat.Gid) != group || stat.Nlink != 1 || st.Size() != 0 || st.Mode().Perm() != 0660 {
		f.Close()
		return nil, errors.New("unsafe access commit lock inode")
	}
	for {
		if err = ctx.Err(); err != nil {
			f.Close()
			return nil, err
		}
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			if err = ctx.Err(); err == nil {
				return f, nil
			}
			f.Close()
			return nil, err
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			f.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(25 * time.Millisecond):
		}
	}
}
