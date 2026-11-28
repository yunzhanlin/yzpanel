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
)

const uploadTestInstance = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const uploadTestDatabase = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

func uploadTestDirectory(t *testing.T) *os.File {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires isolated Linux root")
	}
	base := t.TempDir()
	if e := os.Chmod(base, 0700); e != nil {
		t.Fatal(e)
	}
	dir, e := os.Open(base)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { dir.Close() })
	return dir
}

func uploadTestNew(t *testing.T, dir *os.File) *mariaDBUpload {
	t.Helper()
	u, e := newMariaDBUploadAt(dir, uploadTestInstance, uploadTestDatabase, 64)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { u.File.Close(); u.Records.Close() })
	return u
}

func TestMariaDBUploadCleanupBoundaries(t *testing.T) {
	for _, kind := range []string{"partial", "oversized", "replacement", "missing_marker", "wrong_marker", "hardlink", "public", "symlink", "directory", "missing", "wrong_directory", "wrong_instance", "journal_changed"} {
		t.Run(kind, func(t *testing.T) {
			dir := uploadTestDirectory(t)
			u := uploadTestNew(t, dir)
			name := filepath.Join(dir.Name(), u.Journal.Name)
			if _, e := u.File.Write([]byte("original partial SQL")); e != nil {
				t.Fatal(e)
			}
			var e error
			switch kind {
			case "oversized":
				e = u.File.Truncate(66)
			case "replacement", "symlink", "directory":
				e = os.Rename(name, name+".preserved")
				if e == nil {
					switch kind {
					case "replacement":
						e = os.WriteFile(name, []byte("foreign replacement"), 0600)
					case "symlink":
						e = os.Symlink(name+".preserved", name)
					case "directory":
						e = os.Mkdir(name, 0700)
					}
				}
			case "missing_marker":
				e = unix.Fremovexattr(int(u.File.Fd()), mariaDBUploadAttribute)
			case "wrong_marker":
				e = unix.Fsetxattr(int(u.File.Fd()), mariaDBUploadAttribute, []byte(strings.Repeat("c", 32)), 0)
			case "hardlink":
				e = os.Link(name, name+".foreign-link")
			case "public":
				e = u.File.Chmod(0644)
			case "missing":
				e = os.Remove(name)
			case "wrong_instance":
				j := u.Journal
				j.InstanceID = strings.Repeat("c", 32)
				raw, _ := json.Marshal(j)
				e = os.WriteFile(filepath.Join(dir.Name(), "uploads", j.ID+".json"), raw, 0600)
			case "journal_changed":
				j := u.Journal
				j.FileIno++
				raw, _ := json.Marshal(j)
				e = os.WriteFile(filepath.Join(dir.Name(), "uploads", j.ID+".json"), raw, 0600)
			}
			if e != nil {
				t.Fatal(e)
			}
			actual := dir
			if kind == "wrong_directory" {
				actual = uploadTestDirectory(t)
			}
			if kind == "wrong_instance" {
				e = scanMariaDBUploadsAt(dir, uploadTestInstance, true, context.Background())
			} else {
				e = cleanupMariaDBUploadAt(context.Background(), actual, u.Records, &u.Journal)
			}
			wantSuccess := kind == "partial" || kind == "missing"
			if (e == nil) != wantSuccess {
				t.Fatalf("cleanup success=%v want=%v: %v", e == nil, wantSuccess, e)
			}
			_, statErr := os.Lstat(name)
			if wantSuccess && !os.IsNotExist(statErr) || !wantSuccess && statErr != nil {
				t.Fatalf("wrong file preservation: %v", statErr)
			}
			if kind == "replacement" {
				raw, _ := os.ReadFile(name)
				if string(raw) != "foreign replacement" {
					t.Fatal("foreign replacement changed")
				}
			}
		})
	}
}

func TestMariaDBUploadJournalAndTerminalBoundaries(t *testing.T) {
	for _, kind := range []string{"normal", "unknown_field", "extra_json", "oversized", "wrong_id", "phase", "public", "hardlink", "symlink", "directory", "changed_identity", "stale_phase", "changed_receipt_digest"} {
		t.Run(kind, func(t *testing.T) {
			dir := uploadTestDirectory(t)
			u := uploadTestNew(t, dir)
			path := filepath.Join(dir.Name(), "uploads", u.Journal.ID+".json")
			raw, _ := os.ReadFile(path)
			var e error
			switch kind {
			case "unknown_field":
				raw = append(raw[:len(raw)-1], []byte(",\"password\":\"unexpected\"}")...)
			case "extra_json":
				raw = append(raw, []byte("\n{}")...)
			case "oversized":
				raw = []byte(strings.Repeat("x", 4097))
			case "wrong_id":
				j := u.Journal
				j.ID = strings.Repeat("c", 32)
				raw, _ = json.Marshal(j)
			case "phase":
				j := u.Journal
				j.Phase = "unknown"
				raw, _ = json.Marshal(j)
			case "public":
				e = os.Chmod(path, 0644)
			case "hardlink":
				e = os.Link(path, path+".foreign")
			case "symlink", "directory":
				e = os.Rename(path, path+".preserved")
				if e == nil && kind == "symlink" {
					e = os.Symlink(path+".preserved", path)
				} else if e == nil {
					e = os.Mkdir(path, 0700)
				}
			case "changed_identity", "stale_phase", "changed_receipt_digest":
				previous, next := u.Journal, u.Journal
				next.Phase = "cleaned"
				if kind == "changed_identity" {
					next.FileIno++
				} else if kind == "stale_phase" {
					previous.Phase = "reserved"
				} else {
					next.Bytes, next.SHA256 = next.ExpectedBytes, strings.Repeat("c", 64)
				}
				if saveMariaDBUploadAt(u.Records, next, &previous) == nil {
					t.Fatal("changed journal accepted")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			if kind == "unknown_field" || kind == "extra_json" || kind == "oversized" || kind == "wrong_id" || kind == "phase" {
				if e = os.WriteFile(path, raw, 0600); e != nil {
					t.Fatal(e)
				}
			}
			e = cleanupMariaDBUploadAt(context.Background(), dir, u.Records, &u.Journal)
			if kind != "normal" {
				if e == nil {
					t.Fatal("untrusted record authorized cleanup")
				}
				if _, e = os.Lstat(filepath.Join(dir.Name(), u.Journal.Name)); e != nil {
					t.Fatal("untrusted record lost upload")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(filepath.Join(dir.Name(), u.Journal.Name), []byte("later foreign file"), 0600); e != nil {
				t.Fatal(e)
			}
			if e = scanMariaDBUploadsAt(dir, uploadTestInstance, true, context.Background()); e != nil {
				t.Fatal(e)
			}
			later, _ := os.ReadFile(filepath.Join(dir.Name(), u.Journal.Name))
			if string(later) != "later foreign file" {
				t.Fatal("terminal journal removed later file")
			}
		})
	}
}

func TestMariaDBUploadReadyDigestAndUpdateGuard(t *testing.T) {
	for _, changed := range []bool{false, true} {
		t.Run(fmt.Sprint(changed), func(t *testing.T) {
			dir := uploadTestDirectory(t)
			u := uploadTestNew(t, dir)
			body := strings.Repeat("s", 64)
			u.File.WriteString(body)
			u.File.Sync()
			sum := sha256.Sum256([]byte(body))
			if e := u.ready(context.Background(), dir, 64, hex.EncodeToString(sum[:])); e != nil {
				t.Fatal(e)
			}
			if e := checkMariaDBUploadsAt(dir, uploadTestInstance); e == nil {
				t.Fatal("unfinished upload allowed an update/new import")
			}
			if changed {
				if _, e := u.File.WriteAt([]byte("x"), 0); e != nil {
					t.Fatal(e)
				}
			}
			e := cleanupMariaDBUploadAt(context.Background(), dir, u.Records, &u.Journal)
			if (e != nil) != changed {
				t.Fatalf("changed=%v cleanup=%v", changed, e)
			}
			if !changed && checkMariaDBUploadsAt(dir, uploadTestInstance) != nil {
				t.Fatal("completed receipt still blocks update")
			}
		})
	}
}

func TestMariaDBUploadDeathChild(t *testing.T) {
	path, phase := os.Getenv("PANEL_M213_UPLOAD_DEATH_PATH"), os.Getenv("PANEL_M213_UPLOAD_DEATH_PHASE")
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
	var u *mariaDBUpload
	if phase == "reserved" {
		u, e = reserveMariaDBUploadAt(dir, uploadTestInstance, uploadTestDatabase, 64)
	} else {
		u, e = newMariaDBUploadAt(dir, uploadTestInstance, uploadTestDatabase, 64)
	}
	if e != nil {
		t.Fatal(e)
	}
	if phase != "reserved" {
		body := strings.Repeat("s", 64)
		if phase == "receiving" {
			body = "actual partial"
		}
		if _, e = u.File.WriteString(body); e == nil {
			e = u.File.Sync()
		}
		if e == nil && phase == "ready" {
			sum := sha256.Sum256([]byte(body))
			e = u.ready(context.Background(), dir, 64, hex.EncodeToString(sum[:]))
		}
		if e != nil {
			t.Fatal(e)
		}
	}
	raw, _ := json.Marshal(u.Journal)
	fmt.Println(string(raw))
	time.Sleep(45 * time.Second) // Parent kills this exact independent child.
	t.Fatal("parent did not interrupt fixture")
}

func TestMariaDBUploadActualProcessDeathRecovery(t *testing.T) {
	for _, phase := range []string{"reserved", "receiving", "ready"} {
		t.Run(phase, func(t *testing.T) {
			dir := uploadTestDirectory(t)
			unknown := filepath.Join(dir.Name(), "import-cccccccccccccccccccccccccccccccc.sql.part")
			if e := os.WriteFile(unknown, []byte("untracked original"), 0600); e != nil {
				t.Fatal(e)
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestMariaDBUploadDeathChild$", "-test.v")
			cmd.Env = append(os.Environ(), "PANEL_M213_UPLOAD_DEATH_PATH="+dir.Name(), "PANEL_M213_UPLOAD_DEATH_PHASE="+phase)
			out, e := cmd.StdoutPipe()
			if e != nil || cmd.Start() != nil {
				t.Fatal("cannot start fixture child")
			}
			t.Cleanup(func() { _ = cmd.Process.Kill() })
			ready := make(chan mariaDBUploadJournal, 1)
			go func() {
				s := bufio.NewScanner(out)
				for s.Scan() {
					var j mariaDBUploadJournal
					if json.Unmarshal(s.Bytes(), &j) == nil && validMariaDBUpload(j) {
						ready <- j
						return
					}
				}
			}()
			var j mariaDBUploadJournal
			select {
			case j = <-ready:
			case <-time.After(10 * time.Second):
				cmd.Process.Kill()
				cmd.Wait()
				t.Fatal("no actual child upload observation")
			}
			if j.Phase != phase {
				t.Fatal("wrong observed phase")
			}
			if e = cmd.Process.Kill(); e != nil {
				t.Fatal(e)
			}
			if e = cmd.Wait(); e == nil {
				t.Fatal("child exited normally instead of SIGKILL")
			}
			if e = scanMariaDBUploadsAt(dir, uploadTestInstance, true, context.Background()); e != nil {
				t.Fatal(e)
			}
			if _, e = os.Lstat(filepath.Join(dir.Name(), j.Name)); !os.IsNotExist(e) {
				t.Fatal("owned interrupted upload remains")
			}
			original, _ := os.ReadFile(unknown)
			if string(original) != "untracked original" {
				t.Fatal("untracked file changed")
			}
			records, e := mariaDBUploadDirectoryAt(dir, false)
			if e != nil {
				t.Fatal(e)
			}
			defer records.Close()
			got, f, e := readMariaDBUploadAt(records, j.ID)
			if f != nil {
				f.Close()
			}
			if e != nil || got.Phase != "cleaned" || !sameMariaDBUploadIdentity(j, got) {
				t.Fatal("missing durable cleanup receipt")
			}
		})
	}
}
