//go:build linux

package executor

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/core"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// RunRecoverySessionRevoker is a fixed operation in a dedicated owner process.
// Its only inputs are an inherited Core directory and bounded source-session
// hashes on stdin. It also pauses restored email through one fixed recognized
// table. It accepts no paths, SQL, credentials or configuration.
func RunRecoverySessionRevoker(ctx context.Context, directory *os.File, input io.Reader) error {
	if directory == nil || input == nil || os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() {
		return errors.New("invalid recovery session helper identity")
	}
	var parent unix.Stat_t
	if err := unix.Fstat(int(directory.Fd()), &parent); err != nil || parent.Mode&unix.S_IFMT != unix.S_IFDIR || parent.Mode&07777 != 0750 || parent.Uid != uint32(os.Geteuid()) || parent.Gid != uint32(os.Getegid()) {
		return errors.New("unsafe inherited Core directory")
	}
	raw, err := io.ReadAll(io.LimitReader(input, (3<<20)+1))
	if err != nil || len(raw) > 3<<20 {
		return errors.New("invalid source session input size")
	}
	var hashes []string
	if json.Unmarshal(raw, &hashes) != nil || hashes == nil || len(hashes) > 10000 {
		return errors.New("invalid source session input")
	}
	seen := map[string]bool{}
	for _, hash := range hashes {
		if len(hash) == 0 || len(hash) > 256 || seen[hash] {
			return errors.New("invalid source session identity")
		}
		seen[hash] = true
	}
	check := func(name string, optional bool) (unix.Stat_t, error) {
		var st unix.Stat_t
		err := unix.Fstatat(int(directory.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if optional && errors.Is(err, unix.ENOENT) {
			return st, nil
		}
		if err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 || st.Uid != parent.Uid || st.Gid != parent.Gid || st.Mode&07777 != 0600 || st.Size < 0 || st.Size > 128<<20 {
			return st, errors.New("unsafe inherited Core database or sidecar")
		}
		return st, nil
	}
	before, err := check("panel.db", false)
	if err != nil {
		return err
	}
	for _, name := range []string{"panel.db-wal", "panel.db-shm"} {
		if _, err = check(name, true); err != nil {
			return err
		}
	}
	// This helper is never a long-running server. Newly created WAL sidecars
	// inherit the same private mode and owner as the existing Core database.
	syscall.Umask(0077)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	db, err := sql.Open("sqlite", fmt.Sprintf("file:/proc/self/fd/%d/panel.db?mode=rw", directory.Fd()))
	if err != nil {
		return errors.New("cannot open inherited Core database")
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(ctx)
	if err != nil {
		return errors.New("cannot connect to inherited Core database")
	}
	defer conn.Close()
	if _, err = conn.ExecContext(ctx, `PRAGMA trusted_schema=OFF; PRAGMA busy_timeout=10000`); err != nil {
		return errors.New("cannot protect inherited Core database")
	}
	var trusted int
	if err = conn.QueryRowContext(ctx, `PRAGMA trusted_schema`).Scan(&trusted); err != nil || trusted != 0 {
		return errors.New("inherited Core schema protection unavailable")
	}
	var tables, triggers int
	if err = conn.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name='sessions'`).Scan(&tables); err != nil || tables != 1 {
		return errors.New("inherited Core session table differs")
	}
	if err = conn.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='trigger' AND tbl_name='sessions'`).Scan(&triggers); err != nil || triggers != 0 {
		return errors.New("unexpected inherited Core session trigger")
	}
	var mailTables int
	if err = conn.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE name='notification_mail_state'`).Scan(&mailTables); err != nil {
		return errors.New("cannot inspect inherited notification state")
	}
	if mailTables > 0 {
		var ddl string
		if mailTables != 1 || conn.QueryRowContext(ctx, `SELECT sql FROM sqlite_master WHERE type='table' AND name='notification_mail_state'`).Scan(&ddl) != nil || ddl != core.NotificationMailStateDDL {
			return errors.New("inherited notification state schema differs")
		}
		if err = conn.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='trigger' AND tbl_name='notification_mail_state'`).Scan(&triggers); err != nil || triggers != 0 {
			return errors.New("unexpected inherited notification state trigger")
		}
	}
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return errors.New("cannot begin source session revocation")
	}
	defer tx.Rollback()
	for _, hash := range hashes {
		if _, err = tx.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash=?`, hash); err != nil {
			return errors.New("cannot revoke source session")
		}
	}
	if mailTables == 1 {
		result, e := tx.ExecContext(ctx, `UPDATE notification_mail_state SET paused=1 WHERE id=1`)
		if e != nil {
			return errors.New("cannot pause recovered notification mail")
		}
		if count, _ := result.RowsAffected(); count != 1 {
			return errors.New("inherited notification state is missing")
		}
	}
	if err = tx.Commit(); err != nil {
		return errors.New("cannot commit source session revocation")
	}
	after, err := check("panel.db", false)
	if err != nil || before.Dev != after.Dev || before.Ino != after.Ino {
		return errors.New("inherited Core database identity changed")
	}
	for _, name := range []string{"panel.db-wal", "panel.db-shm"} {
		if _, err = check(name, true); err != nil {
			return err
		}
	}
	return nil
}
