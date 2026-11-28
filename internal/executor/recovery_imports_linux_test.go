//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"local/panel/internal/core"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func recoveryImportFixture(t *testing.T) (*Service, core.RecoveryImport) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root private recovery import")
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "var/lib/panel-executor"), 0750); err != nil {
		t.Fatal(err)
	}
	s := New(Config{SystemRoot: root})
	v := core.RecoveryImport{ID: core.ID(), Name: "original.prset.age", Bytes: 12, SHA256: core.Hash("abcdefghijkl"), State: "receiving"}
	if _, err := s.reserveRecoveryImport(v); err != nil {
		t.Fatal(err)
	}
	return s, v
}

func awaitImportVerified(t *testing.T, s *Service, id string) core.RecoveryImport {
	t.Helper()
	// Emulated Debian acceptance can be CPU constrained while scrypt fixtures
	// are running. Keep waiting on the same authoritative digest task.
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		v, err := s.recoveryImportStatus(id)
		if err != nil {
			t.Fatal(err)
		}
		if v.State == "uploaded" {
			return v
		}
		if v.State == "verify_failed" {
			t.Fatal("verification failed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("verification did not complete")
	return core.RecoveryImport{}
}

func TestRecoveryImportSIGKILLOriginalPartialChunkAndLock(t *testing.T) {
	if os.Getenv("PANEL_IMPORT_KILL_CHILD") == "1" {
		s := New(Config{SystemRoot: os.Getenv("PANEL_IMPORT_KILL_ROOT")})
		w, err := s.openRecoveryImport(os.Getenv("PANEL_IMPORT_KILL_ID"), false)
		if err != nil {
			t.Fatal(err)
		}
		defer w.close()
		j, err := w.read()
		if err != nil {
			t.Fatal(err)
		}
		f, err := w.file(j)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err = f.WriteAt([]byte("abc"), 0); err != nil {
			t.Fatal(err)
		}
		if err = f.Sync(); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(os.Getenv("PANEL_IMPORT_KILL_READY"), []byte("ready"), 0600)
		select {}
	}
	s, v := recoveryImportFixture(t)
	ready := filepath.Join(t.TempDir(), "ready")
	cmd := exec.Command(os.Args[0], "-test.run=^TestRecoveryImportSIGKILLOriginalPartialChunkAndLock$")
	cmd.Env = append(os.Environ(), "PANEL_IMPORT_KILL_CHILD=1", "PANEL_IMPORT_KILL_ROOT="+s.Config.SystemRoot, "PANEL_IMPORT_KILL_ID="+v.ID, "PANEL_IMPORT_KILL_READY="+ready)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("child preparation timeout")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := s.recoveryImportStatus(v.ID); err == nil {
		t.Fatal("live child lock bypass")
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	cmd.Wait()
	restarted := New(s.Config)
	got, err := restarted.receiveRecoveryImport(context.Background(), v.ID, 0, 6, core.Hash("abcdef"), strings.NewReader("abcdef"))
	if err != nil || got.ID != v.ID || got.Received != 6 {
		t.Fatal(got, err)
	}
}
func TestRecoveryImportChunkRestartReplayAndComplete(t *testing.T) {
	s, v := recoveryImportFixture(t)
	got, err := s.receiveRecoveryImport(context.Background(), v.ID, 0, 6, core.Hash("abcdef"), strings.NewReader("abcdef"))
	if err != nil || got.Received != 6 || got.State != "receiving" {
		t.Fatal(got, err)
	}
	restarted := New(s.Config)
	w, err := s.openRecoveryImport(v.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(w.path, "journal.json"))
	idBefore, _ := os.Lstat(filepath.Join(w.path, "journal.json"))
	w.close()
	got, err = restarted.receiveRecoveryImport(context.Background(), v.ID, 0, 6, core.Hash("abcdef"), strings.NewReader("abcdef"))
	if err != nil || got.Received != 6 {
		t.Fatal("original replay", got, err)
	}
	w, _ = s.openRecoveryImport(v.ID, false)
	after, _ := os.ReadFile(filepath.Join(w.path, "journal.json"))
	idAfter, _ := os.Lstat(filepath.Join(w.path, "journal.json"))
	w.close()
	if string(before) != string(after) || idBefore.Sys().(*syscall.Stat_t).Ino != idAfter.Sys().(*syscall.Stat_t).Ino {
		t.Fatal("replay changed receipt")
	}
	if _, err = s.receiveRecoveryImport(context.Background(), v.ID, 0, 6, core.Hash("xxxxxx"), strings.NewReader("xxxxxx")); err == nil {
		t.Fatal("different replay accepted")
	}
	got, err = s.receiveRecoveryImport(context.Background(), v.ID, 6, 6, core.Hash("ghijkl"), strings.NewReader("ghijkl"))
	if err != nil || (got.State != "verifying" && got.State != "uploaded") || got.Received != 12 {
		t.Fatal(got, err)
	}
	awaitImportVerified(t, s, v.ID)
	got, err = restarted.recoveryImportStatus(v.ID)
	if err != nil || got.State != "uploaded" {
		t.Fatal(got, err)
	}
	if got, err = s.reserveRecoveryImport(v); err != nil || got.State != "uploaded" {
		t.Fatal("same reservation", got, err)
	}
	v.SHA256 = core.Hash("different")
	if _, err = s.reserveRecoveryImport(v); err == nil {
		t.Fatal("changed operation accepted")
	}
}
func TestRecoveryImportUnreceiptedPartialWriteRequiresExactOriginalChunk(t *testing.T) {
	s, v := recoveryImportFixture(t)
	w, err := s.openRecoveryImport(v.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	j, _ := w.read()
	f, _ := w.file(j)
	if _, err = f.WriteAt([]byte("abc"), 0); err != nil {
		t.Fatal(err)
	}
	f.Sync()
	f.Close()
	w.close()
	if _, err = s.receiveRecoveryImport(context.Background(), v.ID, 0, 6, core.Hash("xxxdef"), strings.NewReader("xxxdef")); err == nil {
		t.Fatal("partial suffix overwritten")
	}
	got, err := s.receiveRecoveryImport(context.Background(), v.ID, 0, 6, core.Hash("abcdef"), strings.NewReader("abcdef"))
	if err != nil || got.Received != 6 {
		t.Fatal(got, err)
	}
}
func TestRecoveryImportPrivateIdentityUnknownContentsAndCompleteTamper(t *testing.T) {
	s, v := recoveryImportFixture(t)
	w, _ := s.openRecoveryImport(v.ID, false)
	base := w.path
	w.close()
	os.WriteFile(filepath.Join(base, "unknown"), []byte("keep"), 0600)
	if _, err := s.recoveryImportStatus(v.ID); err == nil {
		t.Fatal("unknown material accepted")
	}
	os.Remove(filepath.Join(base, "unknown"))
	if _, err := s.receiveRecoveryImport(context.Background(), v.ID, 0, 12, v.SHA256, strings.NewReader("abcdefghijkl")); err != nil {
		t.Fatal(err)
	}
	awaitImportVerified(t, s, v.ID)
	os.WriteFile(filepath.Join(base, "collection.prset.age"), []byte("xxxxxxxxxxxx"), 0600)
	if _, err := s.recoveryImportStatus(v.ID); err == nil {
		t.Fatal("complete ciphertext tamper accepted")
	}
	raw, _ := os.ReadFile(filepath.Join(base, "journal.json"))
	var j recoveryImportJournal
	json.Unmarshal(raw, &j)
	j.Status.Name = "../../etc/passwd"
	raw, _ = json.Marshal(j)
	os.WriteFile(filepath.Join(base, "journal.json"), raw, 0600)
	if _, err := s.recoveryImportStatus(v.ID); err == nil {
		t.Fatal("unsafe receipt accepted")
	}
}

func TestRecoveryImportAsyncVerifyInterruptedSameCipherAndBadDigest(t *testing.T) {
	s, v := recoveryImportFixture(t)
	if _, err := s.receiveRecoveryImport(context.Background(), v.ID, 0, 12, v.SHA256, strings.NewReader("abcdefghijkl")); err != nil {
		t.Fatal(err)
	}
	awaitImportVerified(t, s, v.ID)
	w, err := s.openRecoveryImport(v.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	j, _ := w.read()
	j.Completed = nil
	j.Status.State = "verifying"
	if err = w.save(j); err != nil {
		t.Fatal(err)
	}
	w.close()
	got, err := s.recoveryImportStatus(v.ID)
	if err != nil || got.State != "verify_interrupted" {
		t.Fatal(got, err)
	}
	if _, err = s.resumeImportVerification(v.ID); err != nil {
		t.Fatal(err)
	}
	awaitImportVerified(t, s, v.ID)
	bad := v
	bad.ID = core.ID()
	bad.SHA256 = core.Hash("different ciphertext")
	if _, err = s.reserveRecoveryImport(bad); err != nil {
		t.Fatal(err)
	}
	if _, err = s.receiveRecoveryImport(context.Background(), bad.ID, 0, 12, v.SHA256, strings.NewReader("abcdefghijkl")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		got, err = s.recoveryImportStatus(bad.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.State == "verify_failed" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("wrong completeSHA was accepted")
}

func TestRecoveryImportInventoryLimitPreservesOriginalAndAllowsResume(t *testing.T) {
	s, v := recoveryImportFixture(t)
	base := filepath.Join(s.Config.SystemRoot, strings.TrimPrefix(recoveryImportBase, "/"))
	for i := 0; i < 99; i++ {
		if err := os.Mkdir(filepath.Join(base, core.ID()), 0700); err != nil {
			t.Fatal(err)
		}
	}
	extra := v
	extra.ID = core.ID()
	if _, err := s.reserveRecoveryImport(extra); err == nil {
		t.Fatal("inventory overflow accepted")
	}
	if _, err := os.Stat(filepath.Join(base, extra.ID)); !os.IsNotExist(err) {
		t.Fatal("overflow created workspace")
	}
	if got, err := s.reserveRecoveryImport(v); err != nil || got.ID != v.ID {
		t.Fatal("original resume refused", got, err)
	}
}
