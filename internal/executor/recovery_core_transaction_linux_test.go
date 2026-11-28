//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func coreTransactionInputs() verifiedSystemBundle {
	return verifiedSystemBundle{digest: strings.Repeat("a", 64), files: map[string][]byte{
		"var/lib/panel/panel.db":       []byte("new authenticated database"),
		"var/lib/panel/credential-key": bytes.Repeat([]byte{2}, 32),
	}}
}

func coreTransactionFixture(t *testing.T) (string, string, coreRecoveryDirectory) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root-owned offline Core transaction")
	}
	base := t.TempDir()
	target := filepath.Join(base, "panel")
	work := filepath.Join(base, "work")
	for _, p := range []string{target, work} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(target, 0750); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string][]byte{"panel.db": []byte("old committed database"), "credential-key": bytes.Repeat([]byte{1}, 32), "panel.db-wal": []byte("old committed WAL"), "panel.db-shm": []byte("old WAL index")} {
		if err := os.WriteFile(filepath.Join(target, name), b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	f, err := coreRecoveryOpenDirectory(target)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	old, err := coreRecoverySnapshot(f, 0, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	return target, work, old
}

func checkCoreTransactionDirectory(t *testing.T, path string, want coreRecoveryDirectory) {
	t.Helper()
	f, err := coreRecoveryOpenDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, err := coreRecoverySnapshot(f, want.UID, want.GID, true)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("directory identity/content differs: %v", err)
	}
}

func TestRecoveryCoreAtomicPairRollbackAndReplay(t *testing.T) {
	target, work, old := coreTransactionFixture(t)
	v := coreTransactionInputs()
	r, err := transactRecoveryCore(v, target, work, 0, 0, false, nil)
	if err != nil || r.Phase != "applied" || !r.CoreMetadataApplied || r.WholeMachineRestored {
		t.Fatalf("apply: %+v %v", r, err)
	}
	checkCoreTransactionDirectory(t, filepath.Join(work, "replacement"), old)
	for _, name := range []string{"panel.db", "credential-key"} {
		b, e := os.ReadFile(filepath.Join(target, name))
		if e != nil || !bytes.Equal(b, v.files["var/lib/panel/"+name]) {
			t.Fatalf("pair mismatch: %s %v", name, e)
		}
	}
	for _, name := range []string{"panel.db-wal", "panel.db-shm"} {
		if _, err = os.Lstat(filepath.Join(target, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("old WAL attached to new DB")
		}
	}
	journalBefore, err := os.Stat(filepath.Join(work, "core-recovery.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = transactRecoveryCore(v, target, work, 0, 0, false, nil); err != nil {
		t.Fatal(err)
	}
	journalAfter, err := os.Stat(filepath.Join(work, "core-recovery.json"))
	if err != nil || !os.SameFile(journalBefore, journalAfter) || !journalBefore.ModTime().Equal(journalAfter.ModTime()) {
		t.Fatal("completed replay wrote the journal")
	}
	r, err = transactRecoveryCore(v, target, work, 0, 0, true, nil)
	if err != nil || r.Phase != "rolled-back" || r.CoreMetadataApplied || r.WholeMachineRestored {
		t.Fatalf("rollback: %+v %v", r, err)
	}
	checkCoreTransactionDirectory(t, target, old)
	if _, err = transactRecoveryCore(v, target, work, 0, 0, true, nil); err != nil {
		t.Fatal(err)
	}
	if _, err = transactRecoveryCore(v, target, work, 0, 0, false, nil); err == nil {
		t.Fatal("rolled-back transaction applied twice")
	}
}

func TestRecoveryCoreMapsTargetAccountWithoutSourceNumericIDs(t *testing.T) {
	target, work, _ := coreTransactionFixture(t)
	const uid, gid = 65533, 65532
	entries, err := os.ReadDir(target)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if err = os.Chown(filepath.Join(target, e.Name()), uid, gid); err != nil {
			t.Fatal(err)
		}
	}
	if err = os.Chown(target, uid, gid); err != nil {
		t.Fatal(err)
	}
	f, err := coreRecoveryOpenDirectory(target)
	if err != nil {
		t.Fatal(err)
	}
	old, err := coreRecoverySnapshot(f, uid, gid, true)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = transactRecoveryCore(coreTransactionInputs(), target, work, uid, gid, false, nil); err != nil {
		t.Fatal(err)
	}
	f, err = coreRecoveryOpenDirectory(target)
	if err != nil {
		t.Fatal(err)
	}
	got, err := coreRecoverySnapshot(f, uid, gid, true)
	f.Close()
	if err != nil || got.UID != uid || got.GID != gid {
		t.Fatalf("target account was not retained: %v", err)
	}
	if _, err = transactRecoveryCore(coreTransactionInputs(), target, work, uid, gid, true, nil); err != nil {
		t.Fatal(err)
	}
	checkCoreTransactionDirectory(t, target, old)
}

func TestRecoveryCoreProcessHelper(t *testing.T) {
	if os.Getenv("PANEL_CORE_TRANSACTION_HELPER") != "1" {
		return
	}
	target, work := os.Getenv("PANEL_CORE_TRANSACTION_TARGET"), os.Getenv("PANEL_CORE_TRANSACTION_WORK")
	_, err := transactRecoveryCore(coreTransactionInputs(), target, work, 0, 0, os.Getenv("PANEL_CORE_TRANSACTION_ROLLBACK") == "1", func(phase string) error {
		if phase == os.Getenv("PANEL_CORE_TRANSACTION_KILL_AT") {
			return syscall.Kill(os.Getpid(), syscall.SIGKILL)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Fatal("child did not reach requested interruption point")
}

func TestRecoveryCoreSurvivesProcessInterruption(t *testing.T) {
	for _, phase := range []string{"preparing", "written-panel.db", "written-credential-key", "prepared", "applying", "exchanged", "rolling-back", "rollback-exchanged"} {
		t.Run(phase, func(t *testing.T) {
			target, work, old := coreTransactionFixture(t)
			v := coreTransactionInputs()
			rollback := phase == "rolling-back" || phase == "rollback-exchanged"
			if rollback {
				if _, err := transactRecoveryCore(v, target, work, 0, 0, false, nil); err != nil {
					t.Fatal(err)
				}
			}
			kill := phase
			if phase == "rollback-exchanged" {
				kill = "exchanged"
			}
			child := exec.Command(os.Args[0], "-test.run=^TestRecoveryCoreProcessHelper$", "-test.timeout=20s")
			child.Env = append(os.Environ(), "PANEL_CORE_TRANSACTION_HELPER=1", "PANEL_CORE_TRANSACTION_TARGET="+target, "PANEL_CORE_TRANSACTION_WORK="+work, "PANEL_CORE_TRANSACTION_KILL_AT="+kill)
			if rollback {
				child.Env = append(child.Env, "PANEL_CORE_TRANSACTION_ROLLBACK=1")
			}
			output, err := child.CombinedOutput()
			exit, ok := err.(*exec.ExitError)
			if !ok || !exit.ProcessState.Sys().(syscall.WaitStatus).Signaled() || exit.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatalf("not SIGKILL: %v %s", err, output)
			}
			if _, err = transactRecoveryCore(v, target, work, 0, 0, rollback, nil); err != nil {
				t.Fatal(err)
			}
			if !rollback {
				if _, err = transactRecoveryCore(v, target, work, 0, 0, true, nil); err != nil {
					t.Fatal(err)
				}
			}
			checkCoreTransactionDirectory(t, target, old)
		})
	}
}

func TestRecoveryCoreRefusesUntrustedTargetWithoutExchange(t *testing.T) {
	for _, kind := range []string{"directory_link", "file_link", "hard_link", "fifo", "foreign_file", "mode", "missing_key", "key_length", "foreign_owner", "parent_writable", "workspace_link", "workspace_inside_target", "invalid_digest"} {
		t.Run(kind, func(t *testing.T) {
			target, work, _ := coreTransactionFixture(t)
			v := coreTransactionInputs()
			key := filepath.Join(target, "credential-key")
			switch kind {
			case "directory_link":
				if err := os.Rename(target, target+"-saved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target+"-saved", target); err != nil {
					t.Fatal(err)
				}
			case "file_link":
				if err := os.Rename(key, key+"-saved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(key+"-saved", key); err != nil {
					t.Fatal(err)
				}
			case "hard_link":
				if err := os.Link(key, filepath.Join(work, "key-link")); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := os.Remove(key); err != nil {
					t.Fatal(err)
				}
				if err := unix.Mkfifo(key, 0600); err != nil {
					t.Fatal(err)
				}
			case "foreign_file":
				if err := os.WriteFile(filepath.Join(target, "external"), []byte("retain me"), 0600); err != nil {
					t.Fatal(err)
				}
			case "mode":
				if err := os.Chmod(key, 0644); err != nil {
					t.Fatal(err)
				}
			case "missing_key":
				if err := os.Remove(key); err != nil {
					t.Fatal(err)
				}
			case "key_length":
				if err := os.WriteFile(key, []byte("invalid"), 0600); err != nil {
					t.Fatal(err)
				}
			case "foreign_owner":
				if err := os.Chown(key, 65534, 65534); err != nil {
					t.Fatal(err)
				}
			case "parent_writable":
				if err := os.Chmod(filepath.Dir(target), 0777); err != nil {
					t.Fatal(err)
				}
			case "workspace_link":
				if err := os.Rename(work, work+"-saved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(work+"-saved", work); err != nil {
					t.Fatal(err)
				}
			case "workspace_inside_target":
				work = filepath.Join(target, "work")
				if err := os.Mkdir(work, 0700); err != nil {
					t.Fatal(err)
				}
			case "invalid_digest":
				v.digest = strings.Repeat("z", 64)
			}
			before, err := os.Lstat(target)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := transactRecoveryCore(v, target, work, 0, 0, false, nil); err == nil {
				t.Fatal("unsafe target accepted")
			}
			after, err := os.Lstat(target)
			if err != nil || !os.SameFile(before, after) {
				t.Fatal("target exchanged on refusal")
			}
		})
	}
}

func TestRecoveryCorePreservesChangedDataAndConflictingJournal(t *testing.T) {
	for _, kind := range []string{"new_content", "new_inode", "old_content", "journal_input", "journal_unknown", "replacement_link", "partial_changed", "different_source"} {
		t.Run(kind, func(t *testing.T) {
			target, work, _ := coreTransactionFixture(t)
			v := coreTransactionInputs()
			if kind == "partial_changed" {
				if _, err := transactRecoveryCore(v, target, work, 0, 0, false, func(p string) error {
					if p == "written-panel.db" {
						return errors.New("interrupted")
					}
					return nil
				}); err == nil {
					t.Fatal("interruption missing")
				}
			} else {
				if _, err := transactRecoveryCore(v, target, work, 0, 0, false, nil); err != nil {
					t.Fatal(err)
				}
			}
			journal := filepath.Join(work, "core-recovery.json")
			switch kind {
			case "new_content":
				if err := os.WriteFile(filepath.Join(target, "panel.db"), []byte("externally edited"), 0600); err != nil {
					t.Fatal(err)
				}
			case "new_inode":
				key := filepath.Join(target, "credential-key")
				if err := os.Rename(key, key+"-saved"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(key, v.files["var/lib/panel/credential-key"], 0600); err != nil {
					t.Fatal(err)
				}
			case "old_content":
				if err := os.WriteFile(filepath.Join(work, "replacement", "panel.db-wal"), []byte("retain changed original"), 0600); err != nil {
					t.Fatal(err)
				}
			case "journal_input", "journal_unknown":
				raw, err := os.ReadFile(journal)
				if err != nil {
					t.Fatal(err)
				}
				var j map[string]any
				if err = json.Unmarshal(raw, &j); err != nil {
					t.Fatal(err)
				}
				if kind == "journal_input" {
					j["target"] = target + "-other"
				} else {
					j["unknown"] = true
				}
				raw, err = json.Marshal(j)
				if err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(journal, raw, 0600); err != nil {
					t.Fatal(err)
				}
			case "replacement_link":
				p := filepath.Join(work, "replacement")
				if err := os.Rename(p, p+"-saved"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(p+"-saved", p); err != nil {
					t.Fatal(err)
				}
			case "partial_changed":
				if err := os.WriteFile(filepath.Join(work, "replacement", "panel.db"), []byte("partial foreign data"), 0600); err != nil {
					t.Fatal(err)
				}
			case "different_source":
				v.files["var/lib/panel/panel.db"] = []byte("different source with same forged identity")
			}
			before, err := os.Lstat(target)
			if err != nil {
				t.Fatal(err)
			}
			_, err = transactRecoveryCore(v, target, work, 0, 0, kind != "partial_changed", nil)
			if err == nil {
				t.Fatal("conflict accepted")
			}
			after, err := os.Lstat(target)
			if err != nil || !os.SameFile(before, after) {
				t.Fatal("conflict exchanged target")
			}
		})
	}
}

func TestRecoveryCoreSerializesDifferentWorkspaces(t *testing.T) {
	target, work, _ := coreTransactionFixture(t)
	second := work + "-second"
	if err := os.Mkdir(second, 0700); err != nil {
		t.Fatal(err)
	}
	_, err := transactRecoveryCore(coreTransactionInputs(), target, work, 0, 0, false, func(phase string) error {
		if phase == "prepared" {
			if _, e := transactRecoveryCore(coreTransactionInputs(), target, second, 0, 0, false, nil); e == nil {
				return errors.New("second workspace bypassed fixed parent lock")
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = os.Lstat(filepath.Join(second, "replacement")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("second workspace reserved a replacement")
	}
}
