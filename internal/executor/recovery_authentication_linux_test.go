//go:build linux

package executor

import (
	"bytes"
	"context"
	"local/panel/internal/core"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestRecoveryAuthenticationRevokesSourceSessionKeepsNewLogin(t *testing.T) {
	target, work, _ := coreTransactionFixture(t)
	p := filepath.Join(t.TempDir(), "source.db")
	s, e := core.OpenStore(p)
	if e != nil {
		t.Fatal(e)
	}
	id := core.ID()
	if _, e = s.DB.Exec(`INSERT INTO users(id,username,password_hash,created_at) VALUES(?,'original-admin',X'1234','2026-10-16T00:00:00Z');INSERT INTO sessions(token_hash,user_id,csrf,expires_at) VALUES('original-session',?,'old-csrf',2000000000)`, id, id); e != nil {
		t.Fatal(e)
	}
	s.DB.Close()
	raw, _ := os.ReadFile(p)
	v := coreTransactionInputs()
	v.files["var/lib/panel/panel.db"] = raw
	if _, e = transactRecoveryCore(v, target, work, 0, 0, false, nil); e != nil {
		t.Fatal(e)
	}
	c := context.Background()
	revoke := func() error {
		return revokeRecoverySessionsWithCommand(c, v, target, 0, 0, func() *exec.Cmd {
			return exec.CommandContext(c, os.Args[0], "-test.run=^TestRecoverySessionRevokerProcessHelper$", "--", "owned-session-revoker")
		})
	}
	if e = verifyRecoverySessions(c, v, target, 0); e == nil {
		t.Fatal("original session still accepted")
	}
	if e = revoke(); e != nil {
		t.Fatal(e)
	}
	if e = verifyRecoveryCoreCompletedAt(c, v, target, work, 0, 0); e != nil {
		t.Fatal(e)
	}
	live, e := core.OpenStore(filepath.Join(target, "panel.db"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = live.DB.Exec(`INSERT INTO sessions(token_hash,user_id,csrf,expires_at) VALUES('new-session',?,'new-csrf',2000000000)`, id); e != nil {
		t.Fatal(e)
	}
	live.DB.Close()
	if e = revoke(); e != nil {
		t.Fatal(e)
	}
	live, e = core.OpenStore(filepath.Join(target, "panel.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer live.DB.Close()
	var n int
	if e = live.DB.QueryRow(`SELECT count(*) FROM sessions WHERE token_hash='new-session'`).Scan(&n); e != nil || n != 1 {
		t.Fatal("new login removed by replay", e)
	}
	first := filepath.Join(t.TempDir(), "first-login.json")
	if e = os.WriteFile(first, []byte(`{"username":"fresh-admin","password":"old-target-secret"}`), 0600); e != nil {
		t.Fatal(e)
	}
	if e = recoveryFirstLoginNotice(c, v, first, work, true); e != nil {
		t.Fatal(e)
	}
	notice, _ := os.ReadFile(first)
	if bytes.Contains(notice, []byte("old-target-secret")) {
		t.Fatal("stale password still advertised")
	}
	old, _ := os.ReadFile(filepath.Join(work, "original-first-login.json"))
	if !bytes.Contains(old, []byte("old-target-secret")) {
		t.Fatal("original rollback credentials lost")
	}
	if e = recoveryFirstLoginNotice(c, v, first, work, false); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(first, []byte(`{"external":true}`), 0600); e != nil {
		t.Fatal(e)
	}
	if e = recoveryFirstLoginNotice(c, v, first, work, true); e == nil {
		t.Fatal("foreign credential metadata overwritten")
	}
}
