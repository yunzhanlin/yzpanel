//go:build linux

package executor

import (
	"bytes"
	"context"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"path/filepath"
	"testing"
)

func TestRecoveryCoreCompletedAllowsRuntimeObservationAndRejectsRuntimeDrift(t *testing.T) {
	target, work, _ := coreTransactionFixture(t)
	source := filepath.Join(t.TempDir(), "panel.db")
	store, err := core.OpenStore(source)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"php-8.2.33", "php-8.3.33"} {
		release, ok := runtimecatalog.Find(id)
		if !ok {
			t.Fatal("fixed runtime fixture missing")
		}
		if err = store.RecordInstallation(release, "amd64"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err = store.DB.Exec(`UPDATE runtime_installations SET detected_at='2026-10-15T00:00:00Z'`); err != nil {
		t.Fatal(err)
	}
	if err = store.DB.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	v := coreTransactionInputs()
	v.files["var/lib/panel/panel.db"] = raw
	if _, err = transactRecoveryCore(v, target, work, 0, 0, false, nil); err != nil {
		t.Fatal(err)
	}
	live, err := core.OpenStore(filepath.Join(target, "panel.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer live.DB.Close()
	if _, err = live.DB.Exec(`PRAGMA wal_autocheckpoint=0`); err != nil {
		t.Fatal(err)
	}
	release, _ := runtimecatalog.Find("php-8.2.33")
	if err = live.RecordObservedInstallation(release, "amd64"); err != nil {
		t.Fatal(err)
	}
	check := func() error {
		t.Helper()
		for _, name := range []string{"panel.db", "panel.db-wal", "panel.db-shm"} {
			if err := os.Chmod(filepath.Join(target, name), 0600); err != nil {
				t.Fatal(err)
			}
		}
		return verifyRecoveryCoreCompletedAt(context.Background(), v, target, work, 0, 0)
	}
	before, err := os.ReadFile(filepath.Join(target, "panel.db-wal"))
	if err != nil || len(before) == 0 {
		t.Fatal("observation did not commit to WAL", err)
	}
	if err = check(); err != nil {
		t.Fatal("normal runtime observation invalidated completed recovery", err)
	}
	after, err := os.ReadFile(filepath.Join(target, "panel.db-wal"))
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("verification changed observed runtime WAL", err)
	}
	for _, change := range []string{
		`binary_path='/tmp/replaced-runtime'`,
		`architecture='arm64'`,
		`status='quarantined'`,
		`version_id='php-8.3.33'`,
		`id='different-runtime'`,
	} {
		t.Run(change, func(t *testing.T) {
			if _, err := live.DB.Exec(`UPDATE runtime_installations SET ` + change + ` WHERE id='php-8.2.33'`); err != nil {
				t.Fatal(err)
			}
			if check() == nil {
				t.Fatal("runtime identity or status drift accepted")
			}
			if _, err := live.DB.Exec(`UPDATE runtime_installations SET id='php-8.2.33',version_id='php-8.2.33',binary_path=?,architecture='amd64',status='installed' WHERE id IN ('php-8.2.33','different-runtime')`, release.CLI()); err != nil {
				t.Fatal(err)
			}
			if err := check(); err != nil {
				t.Fatal("original runtime configuration no longer verifies", err)
			}
		})
	}
}

func TestRecoveryCoreCompletedKeepsCommittedWALAndRejectsConfigurationDrift(t *testing.T) {
	target, work, _ := coreTransactionFixture(t)
	source := filepath.Join(t.TempDir(), "panel.db")
	store, e := core.OpenStore(source)
	if e != nil {
		t.Fatal(e)
	}
	id := core.ID()
	if _, e = store.DB.Exec(`INSERT INTO users(id,username,password_hash,created_at) VALUES(?,'original-admin',X'1234','2026-10-15T00:00:00Z'); INSERT INTO account_security(user_id,totp_secret) VALUES(?,X'1122')`, id, id); e != nil {
		t.Fatal(e)
	}
	if e = store.DB.Close(); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(source)
	if e != nil {
		t.Fatal(e)
	}
	v := coreTransactionInputs()
	v.files["var/lib/panel/panel.db"] = raw
	if _, e = transactRecoveryCore(v, target, work, 0, 0, false, nil); e != nil {
		t.Fatal(e)
	}
	check := func() {
		t.Helper()
		if e := verifyRecoveryCoreCompletedAt(context.Background(), v, target, work, 0, 0); e != nil {
			t.Fatal(e)
		}
	}
	check()
	live, e := core.OpenStore(filepath.Join(target, "panel.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer live.DB.Close()
	if _, e = live.DB.Exec(`PRAGMA wal_autocheckpoint=0; INSERT INTO sessions(token_hash,user_id,csrf,expires_at) VALUES('new-session',?,'new-csrf',2000000000);INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES('original-admin','login','account','success','2026-10-15T00:00:00Z'); UPDATE account_security SET last_step=456 WHERE user_id=?`, id, id); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"panel.db", "panel.db-wal", "panel.db-shm"} {
		if e = os.Chmod(filepath.Join(target, name), 0600); e != nil {
			t.Fatal(e)
		}
	}
	before, e := os.ReadFile(filepath.Join(target, "panel.db-wal"))
	if e != nil || len(before) == 0 {
		t.Fatal("committed WAL missing", e)
	}
	check()
	check()
	after, e := os.ReadFile(filepath.Join(target, "panel.db-wal"))
	if e != nil || !bytes.Equal(before, after) {
		t.Fatal("completed verifier changed WAL", e)
	}
	for _, q := range []string{`UPDATE users SET password_hash=X'5678' WHERE id=?`, `UPDATE account_security SET totp_secret=X'3344' WHERE user_id=?`, `UPDATE users SET username='tampered-admin' WHERE id=?`} {
		tx, e := live.DB.Begin()
		if e != nil {
			t.Fatal(e)
		}
		if _, e = tx.Exec(q, id); e != nil {
			tx.Rollback()
			t.Fatal(e)
		}
		if e = tx.Commit(); e != nil {
			t.Fatal(e)
		}
		if e = verifyRecoveryCoreCompletedAt(context.Background(), v, target, work, 0, 0); e == nil {
			t.Fatal("configuration drift accepted")
		}
		if q == `UPDATE users SET username='tampered-admin' WHERE id=?` {
			break
		}
		if _, e = live.DB.Exec(`UPDATE users SET password_hash=X'1234' WHERE id=?;UPDATE account_security SET totp_secret=X'1122' WHERE user_id=?`, id, id); e != nil {
			t.Fatal(e)
		}
		check()
	}
}

func TestRecoveryCoreCompletedRejectsChangedPairIdentity(t *testing.T) {
	for _, kind := range []string{"key-bytes", "key-inode", "database-inode", "directory-inode"} {
		t.Run(kind, func(t *testing.T) {
			target, work, _ := coreTransactionFixture(t)
			p := filepath.Join(t.TempDir(), "panel.db")
			s, e := core.OpenStore(p)
			if e != nil {
				t.Fatal(e)
			}
			s.DB.Close()
			raw, e := os.ReadFile(p)
			if e != nil {
				t.Fatal(e)
			}
			v := coreTransactionInputs()
			v.files["var/lib/panel/panel.db"] = raw
			if _, e = transactRecoveryCore(v, target, work, 0, 0, false, nil); e != nil {
				t.Fatal(e)
			}
			name := "credential-key"
			if kind == "database-inode" {
				name = "panel.db"
			}
			if kind == "directory-inode" {
				if e = os.Rename(target, target+".original"); e != nil {
					t.Fatal(e)
				}
				if e = os.Mkdir(target, 0750); e != nil {
					t.Fatal(e)
				}
				for _, n := range []string{"panel.db", "credential-key"} {
					b, _ := os.ReadFile(filepath.Join(target+".original", n))
					if e = os.WriteFile(filepath.Join(target, n), b, 0600); e != nil {
						t.Fatal(e)
					}
				}
			} else {
				b, _ := os.ReadFile(filepath.Join(target, name))
				if kind == "key-bytes" {
					b = bytes.Repeat([]byte{4}, 32)
				} else {
					if e = os.Rename(filepath.Join(target, name), filepath.Join(work, "retained-"+name)); e != nil {
						t.Fatal(e)
					}
				}
				if e = os.WriteFile(filepath.Join(target, name), b, 0600); e != nil {
					t.Fatal(e)
				}
			}
			if e = verifyRecoveryCoreCompletedAt(context.Background(), v, target, work, 0, 0); e == nil {
				t.Fatal("changed Core pair accepted")
			}
		})
	}
}
