//go:build linux

package executor

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// SQLite must read the committed WAL as part of the same read transaction.
// Reading panel.db alone, or using immutable=1, can falsely classify a host as
// empty. Pin the directory and validate all present database/sidecar inodes.
func readRecoveryTargetSQLite(ctx context.Context, directory string, owner uint32) ([]byte, error) {
	root, err := os.OpenRoot("/")
	if err != nil {
		return nil, err
	}
	defer root.Close()
	dir, err := openRootPathNoLinks(root, strings.TrimPrefix(directory, "/"), os.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	var ds unix.Stat_t
	if err = unix.Fstat(int(dir.Fd()), &ds); err != nil || ds.Uid != owner || ds.Mode&0022 != 0 {
		return nil, errors.New("target panel directory ownership is invalid")
	}
	files := map[string]*os.File{}
	identities := map[string]unix.Stat_t{}
	defer func() {
		for _, f := range files {
			f.Close()
		}
	}()
	for _, name := range []string{"panel.db", "panel.db-wal", "panel.db-shm"} {
		fd, e := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if errors.Is(e, unix.ENOENT) && name != "panel.db" {
			continue
		}
		if e != nil {
			return nil, e
		}
		f := os.NewFile(uintptr(fd), name)
		files[name] = f
		var st unix.Stat_t
		if e = unix.Fstat(fd, &st); e != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Uid != owner || st.Mode&0037 != 0 || st.Size < 0 || st.Size > 128*1024*1024 {
			return nil, errors.New("target SQLite inode ownership, type or bound is invalid")
		}
		identities[name] = st
	}
	if files["panel.db-wal"] != nil && files["panel.db-shm"] == nil {
		return nil, errors.New("existing WAL requires its owned shared-memory index for read-only recovery inspection")
	}
	// SQLite can create WAL/SHM even for mode=ro, when the main DB retains a WAL
	// header but no sidecars exist. Inspect a bounded private copy instead. Never
	// let validation alter the live database/key transaction or its rollback area.
	tmp, err := os.MkdirTemp("", "panel-recovery-sqlite-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	for name, f := range files {
		copy, e := os.OpenFile(filepath.Join(tmp, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return nil, e
		}
		n, e := io.Copy(copy, io.LimitReader(f, identities[name].Size+1))
		e = errors.Join(e, copy.Close())
		if e != nil {
			return nil, e
		}
		if n != identities[name].Size {
			return nil, errors.New("target SQLite copy length changed")
		}
	}
	dsn := "file:" + filepath.Join(tmp, "panel.db") + "?mode=ro&_defensive=true&_pragma=query_only(ON)&_pragma=trusted_schema(OFF)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if _, err = conn.ExecContext(ctx, "BEGIN"); err != nil {
		return nil, err
	}
	defer conn.ExecContext(context.Background(), "ROLLBACK")
	var pages, size int64
	if err = conn.QueryRowContext(ctx, "PRAGMA page_count").Scan(&pages); err != nil {
		return nil, err
	}
	if err = conn.QueryRowContext(ctx, "PRAGMA page_size").Scan(&size); err != nil {
		return nil, err
	}
	if size < 512 || size > 65536 || pages < 1 || pages > 64*1024*1024/size {
		return nil, errors.New("target SQLite snapshot exceeds 64 MiB")
	}
	var image []byte
	err = conn.Raw(func(driver any) error {
		s, ok := driver.(interface{ Serialize() ([]byte, error) })
		if !ok {
			return errors.New("SQLite driver lacks consistent serialization")
		}
		var e error
		image, e = s.Serialize()
		return e
	})
	if err != nil {
		return nil, err
	}
	if int64(len(image)) != pages*size {
		return nil, errors.New("target SQLite snapshot length changed")
	}
	for name, before := range identities {
		var after, current unix.Stat_t
		if err = unix.Fstat(int(files[name].Fd()), &after); err != nil {
			return nil, err
		}
		if err = unix.Fstatat(int(dir.Fd()), name, &current, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return nil, err
		}
		if !sameRecoveryStageSource(before, after) || after.Nlink != 1 || current.Dev != after.Dev || current.Ino != after.Ino {
			return nil, errors.New("target SQLite inode identity changed during snapshot")
		}
	}
	return image, nil
}
