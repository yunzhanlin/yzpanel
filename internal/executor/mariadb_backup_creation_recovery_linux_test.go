//go:build linux

package executor

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

func creationTestBackup() core.MariaDBBackup {
	return core.MariaDBBackup{ID: core.ID(), InstanceID: uploadTestInstance, DatabaseID: uploadTestDatabase, DatabaseName: "creation_probe", Version: "11.4.13", CreatedAt: core.Now()}
}

func creationTestNew(t *testing.T, dir *os.File, reserveOnly bool) *mariaDBCreation {
	t.Helper()
	var u *mariaDBCreation
	var e error
	if reserveOnly {
		u, e = reserveMariaDBCreationAt(dir, creationTestBackup())
	} else {
		u, e = newMariaDBCreationAt(dir, creationTestBackup())
	}
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { u.File.Close(); u.Records.Close() })
	return u
}

func creationTestSeal(t *testing.T, dir *os.File, u *mariaDBCreation) []byte {
	t.Helper()
	raw := []byte("-- complete private archive\nSELECT 'creation_probe';\n")
	if _, e := u.File.Write(raw); e != nil {
		t.Fatal(e)
	}
	h := sha256.Sum256(raw)
	if e := u.seal(context.Background(), dir, int64(len(raw)), hex.EncodeToString(h[:])); e != nil {
		t.Fatal(e)
	}
	return raw
}

func TestMariaDBBackupCreationRecordsBlockUpdateAdmission(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires isolated Linux root")
	}
	base := t.TempDir()
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	iid := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	path := filepath.Join(base, iid, "creations")
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.json"), []byte("unverified record"), 0600); err != nil {
		t.Fatal(err)
	}
	old := mariadbBackupsRoot
	mariadbBackupsRoot = base
	t.Cleanup(func() { mariadbBackupsRoot = old })
	if err := CheckMariaDBOverwrites(); err == nil {
		t.Fatal("unverified backup creation record admitted an update")
	}
}

func TestMariaDBCreationCrashBoundaries(t *testing.T) {
	for _, cut := range []string{"before_link", "after_link", "dumping", "after_unlink", "sealed", "renamed", "metadata"} {
		t.Run(cut, func(t *testing.T) {
			dir := uploadTestDirectory(t)
			u := creationTestNew(t, dir, cut == "before_link" || cut == "after_link")
			id := u.Journal.Backup.ID
			part := id + ".sql.part"
			if cut == "after_link" {
				if e := unix.Linkat(int(u.File.Fd()), "", int(dir.Fd()), part, unix.AT_EMPTY_PATH); e != nil {
					t.Fatal(e)
				}
			}
			var raw []byte
			sealed := cut == "sealed" || cut == "renamed" || cut == "metadata"
			if sealed {
				raw = creationTestSeal(t, dir, u)
				if cut != "sealed" {
					if e := unix.Renameat2(int(dir.Fd()), part, int(dir.Fd()), id+".sql", unix.RENAME_NOREPLACE); e != nil {
						t.Fatal(e)
					}
				}
				if cut == "metadata" {
					if e := publishMariaDBBackupMetadataAt(dir, u.Journal.Backup); e != nil {
						t.Fatal(e)
					}
				}
			} else if cut == "dumping" {
				if _, e := u.File.Write([]byte("unfinished SQL")); e != nil {
					t.Fatal(e)
				}
			} else if cut == "after_unlink" {
				if e := os.Remove(filepath.Join(dir.Name(), part)); e != nil {
					t.Fatal(e)
				}
			}
			u.File.Close() // The original writer no longer exists.
			if e := scanMariaDBCreationsAt(dir, uploadTestInstance, false, context.Background()); e == nil {
				t.Fatal("pending creation admitted an update")
			}
			if e := scanMariaDBCreationsAt(dir, uploadTestInstance, true, context.Background()); e != nil {
				t.Fatal(e)
			}
			j, f, e := readMariaDBCreationAt(u.Records, id)
			if f != nil {
				f.Close()
			}
			want := "aborted"
			if sealed {
				want = "completed"
			}
			if e != nil || j.Phase != want || !sameMariaDBCreationIdentity(j, u.Journal) {
				t.Fatalf("wrong receipt: %s %v", j.Phase, e)
			}
			if _, e = os.Lstat(filepath.Join(dir.Name(), part)); !os.IsNotExist(e) {
				t.Fatalf("partial still present: %v", e)
			}
			if sealed {
				actual, e := readMariaDBBackupMetadataAt(dir, uploadTestInstance, id)
				data, re := os.ReadFile(filepath.Join(dir.Name(), id+".sql"))
				if e != nil || re != nil || actual != u.Journal.Backup || string(data) != string(raw) {
					t.Fatal("forward recovery changed original sealed archive")
				}
				requested := actual
				requested.CreatedAt = "new attempt must retain original time"
				got, found, e := resumeMariaDBCreationAt(context.Background(), dir, requested)
				if e != nil || !found || got != actual {
					t.Fatal("retry did not retain exact original archive and time", e)
				}
			}
			if e = scanMariaDBCreationsAt(dir, uploadTestInstance, false, context.Background()); e != nil {
				t.Fatal("terminal receipt blocked update", e)
			}
			// A later scan must not inspect or erase reused terminal names.
			later := []byte("later independent file")
			if e = os.WriteFile(filepath.Join(dir.Name(), part), later, 0600); e != nil {
				t.Fatal(e)
			}
			before, _ := os.Stat(filepath.Join(dir.Name(), part))
			if e = scanMariaDBCreationsAt(dir, uploadTestInstance, true, context.Background()); e != nil {
				t.Fatal(e)
			}
			got, e := os.ReadFile(filepath.Join(dir.Name(), part))
			after, se := os.Stat(filepath.Join(dir.Name(), part))
			if e != nil || se != nil || string(got) != string(later) || !os.SameFile(before, after) {
				t.Fatal("terminal recovery changed a later file")
			}
		})
	}
}

func TestMariaDBCreationRecoveryPreservesUnverifiedFiles(t *testing.T) {
	for _, kind := range []string{"replacement", "symlink", "hardlink", "public", "special_mode", "missing_marker", "wrong_marker", "wrong_directory", "changed_journal", "wrong_instance", "oversized", "sealed_corrupt", "sealed_size", "two_names", "foreign_metadata", "foreign_final"} {
		t.Run(kind, func(t *testing.T) {
			dir := uploadTestDirectory(t)
			u := creationTestNew(t, dir, false)
			if strings.HasPrefix(kind, "sealed_") || kind == "two_names" || kind == "foreign_metadata" {
				creationTestSeal(t, dir, u)
			} else {
				u.File.Write([]byte("original unfinished archive"))
			}
			name := filepath.Join(dir.Name(), u.Journal.Backup.ID+".sql.part")
			journal := filepath.Join(dir.Name(), "creations", u.Journal.Backup.ID+".json")
			var e error
			switch kind {
			case "replacement", "symlink":
				e = os.Rename(name, name+".preserved")
				if e == nil && kind == "replacement" {
					e = os.WriteFile(name, []byte("foreign replacement"), 0600)
				} else if e == nil {
					e = os.Symlink(name+".preserved", name)
				}
			case "hardlink":
				e = os.Link(name, name+".foreign-link")
			case "public":
				e = u.File.Chmod(0644)
			case "special_mode":
				e = u.File.Chmod(0600 | os.ModeSetuid)
			case "missing_marker":
				e = unix.Fremovexattr(int(u.File.Fd()), mariaDBCreationAttribute)
			case "wrong_marker":
				e = unix.Fsetxattr(int(u.File.Fd()), mariaDBCreationAttribute, []byte(core.ID()), 0)
			case "wrong_directory":
				dir.Chmod(0755)
			case "changed_journal", "wrong_instance":
				j := u.Journal
				if kind == "changed_journal" {
					j.FileIno++
				} else {
					j.Backup.InstanceID = core.ID()
				}
				raw, _ := json.Marshal(j)
				e = os.WriteFile(journal, raw, 0600)
			case "oversized":
				e = u.File.Truncate(4*1024*1024*1024 + 1)
			case "sealed_corrupt":
				_, e = u.File.WriteAt([]byte("X"), 0)
			case "sealed_size":
				e = u.File.Truncate(u.Journal.Backup.Bytes + 1)
			case "two_names", "foreign_final":
				e = os.WriteFile(filepath.Join(dir.Name(), u.Journal.Backup.ID+".sql"), []byte("foreign final archive"), 0600)
			case "foreign_metadata":
				e = os.WriteFile(filepath.Join(dir.Name(), u.Journal.Backup.ID+".json"), []byte("foreign manifest"), 0600)
			}
			if e != nil {
				t.Fatal(e)
			}
			// The actual original descriptor remains open even after its name moves.
			originalInfo, _ := u.File.Stat()
			beforeJournal, _ := os.ReadFile(journal)
			if e = scanMariaDBCreationsAt(dir, uploadTestInstance, true, context.Background()); e == nil {
				t.Fatal("unverified ownership accepted")
			}
			afterJournal, _ := os.ReadFile(journal)
			afterInfo, _ := u.File.Stat()
			if string(beforeJournal) != string(afterJournal) || !os.SameFile(originalInfo, afterInfo) || originalInfo.Size() != afterInfo.Size() || originalInfo.Mode() != afterInfo.Mode() {
				t.Fatal("recovery changed unverified original or receipt")
			}
			if kind == "foreign_metadata" {
				got, _ := os.ReadFile(filepath.Join(dir.Name(), u.Journal.Backup.ID+".json"))
				if string(got) != "foreign manifest" {
					t.Fatal("foreign manifest replaced")
				}
			}
		})
	}
}

func TestMariaDBCreationJournalAndCancellationBoundaries(t *testing.T) {
	for _, kind := range []string{"unknown_field", "trailing_json", "oversized", "public", "special_mode", "hardlink", "symlink", "cancelled", "regression", "different_nonce", "aborted_retry"} {
		t.Run(kind, func(t *testing.T) {
			dir := uploadTestDirectory(t)
			u := creationTestNew(t, dir, false)
			name := filepath.Join(dir.Name(), "creations", u.Journal.Backup.ID+".json")
			raw, e := os.ReadFile(name)
			if e != nil {
				t.Fatal(e)
			}
			ctx := context.Background()
			switch kind {
			case "unknown_field":
				e = os.WriteFile(name, append([]byte("{\"untrusted\":true,"), raw[1:]...), 0600)
			case "trailing_json":
				e = os.WriteFile(name, append(raw, []byte("{}")...), 0600)
			case "oversized":
				e = os.WriteFile(name, []byte(strings.Repeat(" ", 8193)), 0600)
			case "public":
				e = os.Chmod(name, 0644)
			case "special_mode":
				e = os.Chmod(name, 0600|os.ModeSetgid)
			case "hardlink":
				e = os.Link(name, name+".preserved")
			case "symlink":
				e = os.Rename(name, name+".preserved")
				if e == nil {
					e = os.Symlink(name+".preserved", name)
				}
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "regression", "different_nonce":
				next := u.Journal
				if kind == "regression" {
					next.Phase = "reserved"
				} else {
					next.Nonce = core.ID()
					next.Phase = "aborted"
				}
				if e = saveMariaDBCreationAt(u.Records, next, &u.Journal); e == nil {
					t.Fatal("invalid identity/phase transition accepted")
				}
				got, _ := os.ReadFile(name)
				if string(got) != string(raw) {
					t.Fatal("invalid transition changed receipt")
				}
				return
			case "aborted_retry":
				if e = reconcileMariaDBCreationAt(ctx, dir, u.Records, &u.Journal); e != nil {
					t.Fatal(e)
				}
				_, found, e := resumeMariaDBCreationAt(ctx, dir, u.Journal.Backup)
				if e == nil || !found {
					t.Fatal("aborted identifier admitted a new dump")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			before, _ := os.ReadFile(name)
			if e = scanMariaDBCreationsAt(dir, uploadTestInstance, true, ctx); e == nil {
				t.Fatal("unverified record or cancelled recovery accepted")
			}
			after, _ := os.ReadFile(name)
			if string(before) != string(after) {
				t.Fatal("unverified receipt changed")
			}
			if e = sameBackupMemberAt(dir, u.Journal.Backup.ID+".sql.part", u.File); e != nil {
				t.Fatal("unverified record recovery changed SQL file", e)
			}
		})
	}
}

func TestMariaDBCreationDeletionPrecedesPublication(t *testing.T) {
	for _, state := range []string{"pending", "deleted", "wrong_identity", "malformed"} {
		t.Run(state, func(t *testing.T) {
			dir := uploadTestDirectory(t)
			u := creationTestNew(t, dir, false)
			creationTestSeal(t, dir, u)
			backup := u.Journal.Backup
			r := mariaDBDeletionReceipt{Backup: backup, State: "deleted"}
			if state == "pending" {
				r.State = state
			} else if state == "wrong_identity" {
				r.Backup.CreatedAt = "foreign time"
			}
			raw, _ := json.Marshal(r)
			if state == "malformed" {
				raw = []byte("foreign receipt")
			}
			name := filepath.Join(dir.Name(), ".deleted-"+backup.ID+".json")
			if e := os.WriteFile(name, raw, 0600); e != nil {
				t.Fatal(e)
			}
			e := reconcileMariaDBCreationAt(context.Background(), dir, u.Records, &u.Journal)
			valid := state == "pending" || state == "deleted"
			if (e == nil) != valid || valid && u.Journal.Phase != "completed" {
				t.Fatal("wrong deletion precedence", e)
			}
			for _, ext := range []string{".sql", ".json"} {
				if _, e := os.Lstat(filepath.Join(dir.Name(), backup.ID+ext)); !os.IsNotExist(e) {
					t.Fatal("deleted backup resurrected")
				}
			}
			got, _ := os.ReadFile(name)
			if string(got) != string(raw) {
				t.Fatal("deletion receipt changed")
			}
		})
	}
}

func TestMariaDBCreationDeathChild(t *testing.T) {
	path, cut := os.Getenv("PANEL_M217_CREATION_PATH"), os.Getenv("PANEL_M217_CREATION_CUT")
	if path == "" {
		t.Skip("requires a parent-owned isolated process fixture")
	}
	if os.Geteuid() != 0 {
		t.Fatal("child must be root")
	}
	dir, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	u := creationTestNew(t, dir, cut == "reserved")
	if cut != "reserved" && cut != "dumping" {
		creationTestSeal(t, dir, u)
	} else if cut == "dumping" {
		if _, e = u.File.WriteString("actual interrupted private SQL"); e != nil {
			t.Fatal(e)
		}
	}
	if cut == "renamed" || cut == "metadata" {
		id := u.Journal.Backup.ID
		if e = unix.Renameat2(int(dir.Fd()), id+".sql.part", int(dir.Fd()), id+".sql", unix.RENAME_NOREPLACE); e != nil {
			t.Fatal(e)
		}
		if cut == "metadata" {
			if e = publishMariaDBBackupMetadataAt(dir, u.Journal.Backup); e != nil {
				t.Fatal(e)
			}
		}
	}
	if e = u.File.Sync(); e == nil {
		e = dir.Sync()
	}
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(u.Journal)
	fmt.Println(string(raw))
	time.Sleep(45 * time.Second)
	t.Fatal("parent did not interrupt fixture")
}

func TestMariaDBCreationActualProcessDeathRecovery(t *testing.T) {
	for _, cut := range []string{"reserved", "dumping", "sealed", "renamed", "metadata"} {
		t.Run(cut, func(t *testing.T) {
			dir := uploadTestDirectory(t)
			unknown := filepath.Join(dir.Name(), core.ID()+".sql.part")
			if e := os.WriteFile(unknown, []byte("untracked original"), 0600); e != nil {
				t.Fatal(e)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestMariaDBCreationDeathChild$", "-test.v")
			cmd.Env = append(os.Environ(), "PANEL_M217_CREATION_PATH="+dir.Name(), "PANEL_M217_CREATION_CUT="+cut)
			out, e := cmd.StdoutPipe()
			if e != nil || cmd.Start() != nil {
				t.Fatal("cannot start fixture child")
			}
			t.Cleanup(func() { _ = cmd.Process.Kill() })
			ready := make(chan mariaDBCreationJournal, 1)
			go func() {
				s := bufio.NewScanner(out)
				for s.Scan() {
					var j mariaDBCreationJournal
					if json.Unmarshal(s.Bytes(), &j) == nil && validMariaDBCreation(j) {
						ready <- j
						return
					}
				}
			}()
			var j mariaDBCreationJournal
			select {
			case j = <-ready:
			case <-time.After(10 * time.Second):
				cmd.Process.Kill()
				cmd.Wait()
				t.Fatal("no actual creation phase observation")
			}
			want := cut
			if cut == "renamed" || cut == "metadata" {
				want = "sealed"
			}
			if j.Phase != want {
				t.Fatal("wrong observed phase", j.Phase)
			}
			if e = cmd.Process.Kill(); e != nil {
				t.Fatal(e)
			}
			if e = cmd.Wait(); e == nil {
				t.Fatal("child exited normally instead of SIGKILL")
			}
			if e = scanMariaDBCreationsAt(dir, uploadTestInstance, true, context.Background()); e != nil {
				t.Fatal(e)
			}
			records, e := mariaDBCreationDirectoryAt(dir, false)
			if e != nil {
				t.Fatal(e)
			}
			actual, f, e := readMariaDBCreationAt(records, j.Backup.ID)
			records.Close()
			if f != nil {
				f.Close()
			}
			terminal := "completed"
			if cut == "reserved" || cut == "dumping" {
				terminal = "aborted"
			}
			if e != nil || actual.Phase != terminal || !sameMariaDBCreationIdentity(actual, j) {
				t.Fatal("wrong recovery receipt", e)
			}
			if terminal == "completed" {
				meta, e := readMariaDBBackupMetadataAt(dir, j.Backup.InstanceID, j.Backup.ID)
				f, ve := openVerifiedBackupContentAt(context.Background(), dir, j.Backup.ID+".sql", j.Backup.Bytes, j.Backup.SHA256)
				if f != nil {
					f.Close()
				}
				if e != nil || ve != nil || meta != j.Backup {
					t.Fatal("original sealed archive not published", e, ve)
				}
			}
			original, _ := os.ReadFile(unknown)
			if string(original) != "untracked original" {
				t.Fatal("untracked original changed")
			}
		})
	}
}
