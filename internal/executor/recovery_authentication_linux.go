//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
)

// Revoke only sessions present in the authenticated source. A completed replay
// must preserve sessions created by a new login on the recovered machine.
func recoverySourceSessions(ctx context.Context, v verifiedSystemBundle) ([]string, error) {
	db, e := openRecoverySnapshot(ctx, v.files["var/lib/panel/panel.db"])
	if e != nil {
		return nil, e
	}
	defer db.Close()
	rows, e := db.QueryContext(ctx, "SELECT token_hash FROM sessions ORDER BY token_hash LIMIT 10001")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	hashes := []string{}
	for rows.Next() {
		var h string
		if e = rows.Scan(&h); e != nil {
			return nil, e
		}
		if len(h) > 256 || len(hashes) >= 10000 {
			return nil, errors.New("source sessions exceed recovery bounds")
		}
		hashes = append(hashes, h)
	}
	return hashes, rows.Err()
}

func verifyRecoverySessions(ctx context.Context, v verifiedSystemBundle, target string, uid uint32) error {
	hashes, e := recoverySourceSessions(ctx, v)
	if e != nil {
		return e
	}
	raw, e := readRecoveryTargetSQLite(ctx, target, uid)
	if e != nil {
		return e
	}
	db, e := openRecoverySnapshot(ctx, raw)
	if e != nil {
		return e
	}
	defer db.Close()
	for _, h := range hashes {
		var n int
		if e = db.QueryRowContext(ctx, "SELECT count(*) FROM sessions WHERE token_hash=?", h).Scan(&n); e != nil {
			return e
		}
		if n != 0 {
			return errors.New("a source login session is still active")
		}
	}
	return nil
}

func revokeRecoverySessions(ctx context.Context, v verifiedSystemBundle, target string, uid, gid uint32) error {
	return revokeRecoverySessionsWithCommand(ctx, v, target, uid, gid, func() *exec.Cmd {
		return exec.CommandContext(ctx, "/opt/panel/current/bin/panel-executor", "--revoke-recovery-sessions")
	})
}

func revokeRecoverySessionsWithCommand(ctx context.Context, v verifiedSystemBundle, target string, uid, gid uint32, command func() *exec.Cmd) error {
	hashes, e := recoverySourceSessions(ctx, v)
	if e != nil {
		return e
	}
	// This read pins and checks the existing database and all WAL sidecars before
	// the fixed helper opens them. Run as their owner, never create root WAL files.
	if _, e = readRecoveryTargetSQLite(ctx, target, uid); e != nil {
		return e
	}
	dir, e := coreRecoveryOpenDirectory(target)
	if e != nil {
		return e
	}
	defer dir.Close()
	input, e := json.Marshal(hashes)
	if e != nil {
		return e
	}
	// Use the installed SQLite engine: Debian 12's system SQLite rejects
	// schema57 JSON CHECK constraints with trusted_schema disabled. The fixed
	// child keeps that protection and runs as the existing Core file owner.
	cmd := command()
	if cmd == nil {
		return errors.New("missing recovered session helper")
	}
	cmd.Stdin = bytes.NewReader(input)
	cmd.ExtraFiles = []*os.File{dir}
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{gid}}}
	if e = cmd.Run(); e != nil {
		return errors.New("recovered session revocation failed")
	}
	// This is an apply-time check. Completed recovery verification permits a
	// later explicit operator resume; it must never pause that new policy again.
	raw, e := readRecoveryTargetSQLite(ctx, target, uid)
	if e != nil {
		return e
	}
	db, e := openRecoverySnapshot(ctx, raw)
	if e != nil {
		return e
	}
	defer db.Close()
	var mailTables int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE name='notification_mail_state'`).Scan(&mailTables); e != nil {
		return e
	}
	if mailTables > 0 {
		var paused int
		if e = db.QueryRowContext(ctx, `SELECT paused FROM notification_mail_state WHERE id=1`).Scan(&paused); e != nil || paused != 1 {
			return errors.New("recovered notification mail was not paused")
		}
	}
	return verifyRecoverySessions(ctx, v, target, uid)
}

func recoveryLoginNotice(ctx context.Context, v verifiedSystemBundle) ([]byte, error) {
	db, e := openRecoverySnapshot(ctx, v.files["var/lib/panel/panel.db"])
	if e != nil {
		return nil, e
	}
	defer db.Close()
	a, e := (&core.Store{DB: db}).PanelAccess()
	if e != nil {
		return nil, e
	}
	// Password hashes in a backup cannot produce a plaintext password. Explicitly
	// retire the fresh target's credentials rather than leaving them advertised.
	return json.Marshal(map[string]any{"restored": true, "snapshot_sha256": v.digest, "entry": a.HTTPEntry, "message": "面板已恢复，请使用备份原账号及密码重新登录；本机初次安装密码已失效。"})
}

func recoveryFirstLoginNotice(ctx context.Context, v verifiedSystemBundle, first, work string, apply bool) error {
	want, e := recoveryLoginNotice(ctx, v)
	if e != nil {
		return e
	}
	d, e := openPrivateBackupRoot(work)
	if e != nil {
		return e
	}
	defer d.Close()
	current, e := gatewayRead(first, 4096)
	if e != nil {
		return e
	}
	info, e := os.Lstat(first)
	if e != nil || info.Mode().Perm() != 0600 {
		return errors.New("first-login credentials must remain private")
	}
	backup := filepath.Join(work, "original-first-login.json")
	old, readErr := gatewayRead(backup, 4096)
	if readErr == nil {
		info, e = os.Lstat(backup)
		if e != nil || info.Mode().Perm() != 0600 {
			return errors.New("retained first-login credentials must remain private")
		}
	}
	if errors.Is(readErr, os.ErrNotExist) && apply {
		if bytes.Equal(current, want) {
			return errors.New("original first-login evidence is missing")
		}
		if e = atomicWrite(backup, current, 0600); e != nil {
			return e
		}
		old = current
	} else if readErr != nil {
		return readErr
	}
	if bytes.Equal(current, want) {
		return nil
	}
	if !apply || !bytes.Equal(current, old) {
		return errors.New("first-login metadata differs; preserve original credentials")
	}
	return atomicWrite(first, want, 0600)
}

func recoveryPanelIDs() (uint32, uint32, error) {
	a, e := user.Lookup("panel")
	if e != nil {
		return 0, 0, e
	}
	u, e := strconv.ParseUint(a.Uid, 10, 32)
	if e != nil {
		return 0, 0, e
	}
	g, e := strconv.ParseUint(a.Gid, 10, 32)
	return uint32(u), uint32(g), e
}

func applyRecoveryAuthentication(ctx context.Context, v verifiedSystemBundle, work string) error {
	if e := requireRecoveryCoreStopped(ctx); e != nil {
		return e
	}
	u, g, e := recoveryPanelIDs()
	if e != nil {
		return e
	}
	if e = revokeRecoverySessions(ctx, v, "/var/lib/panel", u, g); e != nil {
		return e
	}
	return recoveryFirstLoginNotice(ctx, v, "/etc/panel/first-login.json", work, true)
}

func verifyRecoveryAuthentication(ctx context.Context, v verifiedSystemBundle, work string) error {
	u, _, e := recoveryPanelIDs()
	if e != nil {
		return e
	}
	if e = verifyRecoverySessions(ctx, v, "/var/lib/panel", u); e != nil {
		return e
	}
	return recoveryFirstLoginNotice(ctx, v, "/etc/panel/first-login.json", work, false)
}
