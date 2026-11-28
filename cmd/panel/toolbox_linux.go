//go:build linux

package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"os"
	"syscall"
)

func localToolbox(data, action string) error {
	// Keep offline account edits outside the installer's SQLite handoff.
	lock, err := os.OpenFile("/opt/panel/releases/.release.lock", os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer lock.Close()
	st, err := lock.Stat()
	if err != nil {
		return err
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() || owner.Uid != 0 || owner.Nlink != 1 || st.Mode().Perm()&0022 != 0 {
		return errors.New("发布锁身份不安全")
	}
	if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		return errors.New("面板正在升级，稍后再维护账户")
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	// No alternate database, network address or executor path is accepted here.
	if err := dropRecoveryIdentity(data); err != nil {
		return err
	}
	var in core.ToolboxRequest
	d := json.NewDecoder(io.LimitReader(os.Stdin, 4097))
	d.DisallowUnknownFields()
	if err := d.Decode(&in); err != nil {
		return err
	}
	if err := d.Decode(&struct{}{}); err != io.EOF {
		return errors.New("维护输入必须为单个JSON对象")
	}
	db, err := sql.Open("sqlite", "file:/var/lib/panel/panel.db?mode=rw&_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	// Do not migrate, recover jobs, bootstrap accounts or start any worker.
	s := &core.Store{DB: db}
	out, err := s.LocalToolbox(action, in)
	if err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
