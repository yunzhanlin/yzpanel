//go:build linux

package executor

import (
	"context"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRecoverySessionRevokerProcessHelper(t *testing.T) {
	if os.Args[len(os.Args)-1] != "owned-session-revoker" {
		return
	}
	directory := os.NewFile(3, "inherited-core-fixture")
	err := RunRecoverySessionRevoker(context.Background(), directory, os.Stdin)
	directory.Close()
	if err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

func TestRecoverySessionRevokerRejectsMalformedInputsAndForeignFiles(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned Core helper fixture")
	}
	for _, kind := range []string{"null", "object", "duplicate", "empty-hash", "trailing", "oversized", "session-trigger", "mail-state-trigger", "mail-state-shape", "mail-state-missing", "mail-state-view", "symlink", "hardlink", "foreign-mode", "foreign-owner", "foreign-sidecar", "directory-mode"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0750); err != nil {
				t.Fatal(err)
			}
			name := filepath.Join(dir, "panel.db")
			s, err := core.OpenStore(name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = s.DB.Exec(`INSERT INTO users(id,username,password_hash,created_at)VALUES('fixture','fixture',X'1234','2026-10-18T00:00:00Z');INSERT INTO sessions(token_hash,user_id,csrf,expires_at)VALUES('source-session','fixture','csrf',2000000000)`); err != nil {
				t.Fatal(err)
			}
			if kind == "session-trigger" {
				if _, err = s.DB.Exec(`CREATE TRIGGER foreign_session_delete BEFORE DELETE ON sessions BEGIN DELETE FROM users; END`); err != nil {
					t.Fatal(err)
				}
			}
			q := map[string]string{
				"mail-state-trigger": `CREATE TRIGGER unsafe_mail_pause AFTER UPDATE ON notification_mail_state BEGIN DELETE FROM users; END`,
				"mail-state-shape":   `ALTER TABLE notification_mail_state ADD COLUMN foreign_field INTEGER`,
				"mail-state-missing": `DELETE FROM notification_mail_state`,
				"mail-state-view":    `DROP TABLE notification_mail_state;CREATE VIEW notification_mail_state AS SELECT 1 AS id,0 AS paused`,
			}[kind]
			if q != "" {
				if _, err = s.DB.Exec(q); err != nil {
					t.Fatal(err)
				}
			}
			s.DB.Close()
			if err = os.Chmod(name, 0600); err != nil {
				t.Fatal(err)
			}
			input := `["source-session"]`
			switch kind {
			case "null":
				input = `null`
			case "object":
				input = `{}`
			case "duplicate":
				input = `["source-session","source-session"]`
			case "empty-hash":
				input = `[""]`
			case "trailing":
				input += `{}`
			case "oversized":
				input = strings.Repeat(" ", 3<<20+1)
			case "symlink":
				if err = os.Rename(name, name+".original"); err == nil {
					err = os.Symlink(name+".original", name)
				}
			case "hardlink":
				err = os.Link(name, name+".linked")
			case "foreign-mode":
				err = os.Chmod(name, 0644)
			case "foreign-owner":
				err = os.Chown(name, 65534, 65534)
			case "foreign-sidecar":
				err = os.WriteFile(name+"-wal", []byte("unowned sidecar"), 0644)
				if err == nil {
					err = os.Chmod(name+"-wal", 0644)
				}
			case "directory-mode":
				err = os.Chmod(dir, 0777)
			}
			if err != nil {
				t.Fatal(err)
			}
			directory, err := os.Open(dir)
			if err != nil {
				t.Fatal(err)
			}
			err = RunRecoverySessionRevoker(context.Background(), directory, strings.NewReader(input))
			directory.Close()
			if err == nil {
				t.Fatal("unsafe helper input accepted")
			}
			if kind == "foreign-sidecar" {
				if err = os.Remove(name + "-wal"); err != nil {
					t.Fatal(err)
				}
			}
			// Reopen read-only with the same engine. The rejected operation must
			// leave the original source session intact, including linked fixtures.
			if kind == "symlink" {
				name += ".original"
			}
			raw, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			db, err := openRecoverySnapshot(context.Background(), raw)
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			var count int
			if err = db.QueryRow(`SELECT count(*) FROM sessions WHERE token_hash='source-session'`).Scan(&count); err != nil || count != 1 {
				t.Fatal("rejected helper changed source session", err)
			}
		})
	}
}
