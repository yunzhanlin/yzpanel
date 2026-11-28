//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func TestMariaDBReplacementHeldDescriptors(t *testing.T) {
	for _, scenario := range []string{"source_name_replaced", "rollback_name_replaced", "cancelled_before_drop", "closed_safety_before_drop"} {
		t.Run(scenario, func(t *testing.T) {
			dir := t.TempDir()
			sourceName, safetyName := filepath.Join(dir, "source.sql"), filepath.Join(dir, "safety.sql")
			sourceBytes, safetyBytes := []byte("SELECT 'original restore';\n"), []byte("SELECT 'original rollback';\n")
			for name, b := range map[string][]byte{sourceName: sourceBytes, safetyName: safetyBytes} {
				if err := os.WriteFile(name, b, 0600); err != nil {
					t.Fatal(err)
				}
			}
			source, err := os.Open(sourceName)
			if err != nil {
				t.Fatal(err)
			}
			defer source.Close()
			safety, err := os.Open(safetyName)
			if err != nil {
				t.Fatal(err)
			}
			defer safety.Close()
			// Like verification, consume the whole source; replacement must rewind it.
			if _, err = io.Copy(io.Discard, source); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if scenario == "cancelled_before_drop" {
				cancel()
			}
			if scenario == "closed_safety_before_drop" {
				safety.Close()
			}
			drops, imports := 0, 0
			err = replaceMariaDBData(ctx, source, safety, func(callCtx context.Context) error {
				drops++
				if callCtx.Err() != nil {
					t.Fatal("cancelled context reached destructive command")
				}
				if drops == 1 {
					for _, name := range []string{sourceName, safetyName} {
						if e := os.Remove(name); e != nil {
							t.Fatal(e)
						}
						if e := os.WriteFile(name, []byte("SELECT 'replacement';\n"), 0600); e != nil {
							t.Fatal(e)
						}
					}
				}
				return nil
			}, func(callCtx context.Context, input io.Reader) error {
				imports++
				got, e := io.ReadAll(input)
				if e != nil {
					t.Fatal(e)
				}
				want := sourceBytes
				if imports == 2 {
					want = safetyBytes
					deadline, ok := callCtx.Deadline()
					if !ok || deadline.IsZero() {
						t.Fatal("rollback has no deadline")
					}
				}
				if string(got) != string(want) {
					t.Fatalf("client saw replaced or exhausted descriptor: %q", got)
				}
				if scenario == "rollback_name_replaced" && imports == 1 {
					cancel()
					return errors.New("injected client failure")
				}
				return nil
			})
			switch scenario {
			case "source_name_replaced":
				if err != nil || drops != 1 || imports != 1 {
					t.Fatal(err, drops, imports)
				}
			case "rollback_name_replaced":
				if err == nil || !strings.Contains(err.Error(), "已用安全备份回滚") || drops != 2 || imports != 2 {
					t.Fatal(err, drops, imports)
				}
			default:
				if err == nil || drops != 0 || imports != 0 {
					t.Fatal("preflight failure changed database", err, drops, imports)
				}
			}
		})
	}
}

func TestMariaDBBackupExistingVerifiedRetry(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires isolated Linux root")
	}
	base := t.TempDir()
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	old := mariadbBackupsRoot
	mariadbBackupsRoot = base
	t.Cleanup(func() { mariadbBackupsRoot = old })
	iid, id, did := core.ID(), core.ID(), core.ID()
	dir := filepath.Join(base, iid)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	payload := []byte("SELECT 'completed backup';\n")
	sum := sha256.Sum256(payload)
	b := core.MariaDBBackup{ID: id, DatabaseID: did, InstanceID: iid, DatabaseName: "retry_probe", Version: "11.4.13", Bytes: int64(len(payload)), SHA256: hex.EncodeToString(sum[:]), CreatedAt: core.Now()}
	raw, _ := json.Marshal(b)
	for n, p := range map[string][]byte{id + ".sql": payload, id + ".json": raw} {
		if err := os.WriteFile(filepath.Join(dir, n), p, 0600); err != nil {
			t.Fatal(err)
		}
	}
	sqlBefore, _ := os.Stat(filepath.Join(dir, id+".sql"))
	metaBefore, _ := os.Stat(filepath.Join(dir, id+".json"))
	instance := core.MariaDBInstance{ID: iid, Name: "retry probe", ReleaseID: "mariadb-11.4.13", Port: 13887, MemoryMB: 128}
	manifest := mariaDBDatabaseManifest{Database: core.MariaDBDatabase{ID: did, InstanceID: iid, Name: "retry_probe", Username: "mdb_0123456789abcdef0123", CreatedAt: core.Now()}}
	got, err := createMariaDBBackupFor(context.Background(), manifest, instance, id)
	if err != nil || got != b {
		t.Fatal(got, err)
	}
	sqlAfter, _ := os.Stat(filepath.Join(dir, id+".sql"))
	metaAfter, _ := os.Stat(filepath.Join(dir, id+".json"))
	if !os.SameFile(sqlBefore, sqlAfter) || !os.SameFile(metaBefore, metaAfter) {
		t.Fatal("completed retry rewrote artifacts")
	}
}

func TestMariaDBOperationLockPrivateAndExclusive(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires isolated Linux root")
	}
	for _, kind := range []string{"exclusive", "linked_lock", "public_lock"} {
		t.Run(kind, func(t *testing.T) {
			base := t.TempDir()
			if err := os.Chmod(base, 0700); err != nil {
				t.Fatal(err)
			}
			old := mariadbBackupsRoot
			mariadbBackupsRoot = base
			t.Cleanup(func() { mariadbBackupsRoot = old })
			id := core.ID()
			dir, unlock, err := lockMariaDBBackupOperations(context.Background(), id)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "exclusive" {
				if _, un, e := lockMariaDBBackupOperations(context.Background(), id); e == nil {
					un()
					t.Fatal("concurrent operation acquired lock")
				}
				unlock()
				if d, u, e := lockMariaDBBackupOperations(context.Background(), id); e != nil {
					t.Fatal(e)
				} else {
					_ = d
					u()
				}
				return
			}
			unlock()
			name := filepath.Join(base, id, "operations.lock")
			if kind == "public_lock" {
				if err = os.Chmod(name, 0644); err != nil {
					t.Fatal(err)
				}
			} else {
				if err = os.Rename(name, name+".original"); err != nil {
					t.Fatal(err)
				}
				if err = os.Symlink("operations.lock.original", name); err != nil {
					t.Fatal(err)
				}
			}
			if _, un, e := lockMariaDBBackupOperations(context.Background(), id); e == nil {
				un()
				t.Fatal("unsafe operation lock accepted")
			}
			_ = dir
		})
	}
}
