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

func uploadedRecoveryImportFixture(t *testing.T) (*Service, core.RecoveryImport, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root staging import")
	}
	_, pass, cipher, _, _, _ := recoveryStageFixture(t)
	password, err := os.ReadFile(pass)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "var/lib/panel-executor"), 0750)
	s := New(Config{SystemRoot: root})
	v := core.RecoveryImport{ID: core.ID(), Name: "portable.prset.age", Bytes: int64(len(cipher)), SHA256: core.Hash(string(cipher)), State: "receiving"}
	if _, err = s.reserveRecoveryImport(v); err != nil {
		t.Fatal(err)
	}
	if _, err = s.receiveRecoveryImport(context.Background(), v.ID, 0, v.Bytes, v.SHA256, strings.NewReader(string(cipher))); err != nil {
		t.Fatal(err)
	}
	awaitImportVerified(t, s, v.ID)
	return s, v, strings.TrimRight(string(password), "\r\n")
}

func TestRecoveryImportStageSIGKILLBeforePublishKeepsOriginalScratch(t *testing.T) {
	if os.Getenv("PANEL_STAGE_KILL_CHILD") == "1" {
		s := New(Config{SystemRoot: os.Getenv("PANEL_STAGE_KILL_ROOT")})
		w, err := s.openRecoveryImport(os.Getenv("PANEL_STAGE_KILL_ID"), false)
		if err != nil {
			t.Fatal(err)
		}
		defer w.close()
		in, _ := w.read()
		lock, err := w.stageLock()
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
		if err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			t.Fatal(err)
		}
		j := recoveryImportStageJournal{Format: "panel-recovery-import-stage-v1", Status: core.RecoveryImportStage{ID: in.Status.ID, State: "running", Phase: "staging", UpdatedAt: core.Now()}, CipherSHA256: in.Status.SHA256, CipherIdentity: *in.Completed, Directory: w.identity}
		workspace := filepath.Join(w.path, "stage-work")
		os.Mkdir(workspace, 0700)
		d, _ := openPrivateBackupRoot(workspace)
		identity, _ := nativeLogDirectoryIdentity(d)
		d.Close()
		j.Workspace = &identity
		if err = w.saveStage(j); err != nil {
			t.Fatal(err)
		}
		pass, _ := os.ReadFile(os.Getenv("PANEL_STAGE_KILL_PASSWORD"))
		_, err = stageRecoverySetPasswordCheckpoint(context.Background(), filepath.Join(w.path, "collection.prset.age"), strings.TrimRight(string(pass), "\r\n"), filepath.Join(workspace, "staged"), func(name string, id recoveryWAFDirectory) error {
			if strings.HasPrefix(name, "before_publish:") {
				raw, _ := json.Marshal(j)
				os.WriteFile(os.Getenv("PANEL_STAGE_KILL_READY"), raw, 0600)
				select {}
			}
			j.ScratchName = name
			j.Scratch = &id
			return w.saveStage(j)
		})
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	s, v, password := uploadedRecoveryImportFixture(t)
	private := t.TempDir()
	passFile := filepath.Join(private, "password")
	os.WriteFile(passFile, []byte(password), 0600)
	ready := filepath.Join(private, "ready")
	cmd := exec.Command(os.Args[0], "-test.run=^TestRecoveryImportStageSIGKILLBeforePublishKeepsOriginalScratch$")
	cmd.Env = append(os.Environ(), "PANEL_STAGE_KILL_CHILD=1", "PANEL_STAGE_KILL_ROOT="+s.Config.SystemRoot, "PANEL_STAGE_KILL_ID="+v.ID, "PANEL_STAGE_KILL_PASSWORD="+passFile, "PANEL_STAGE_KILL_READY="+ready)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	deadline := time.Now().Add(90 * time.Second)
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("publication child timeout")
		}
		time.Sleep(20 * time.Millisecond)
	}
	raw, _ := os.ReadFile(ready)
	var receipt recoveryImportStageJournal
	json.Unmarshal(raw, &receipt)
	w, err := s.openRecoveryImportLock(v.ID, false, false)
	if err != nil {
		t.Fatal(err)
	}
	scratch := filepath.Join(w.path, "stage-work", receipt.ScratchName)
	before, _ := os.Lstat(scratch)
	w.close()
	if err = cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	cmd.Wait()
	interrupted, err := s.importStageStatus(v.ID)
	if err != nil || interrupted.State != "interrupted" {
		t.Fatal(interrupted, err)
	}
	if _, err = s.startRecoveryImportStage(v.ID, password); err != nil {
		t.Fatal(err)
	}
	done := awaitImportStage(t, s, v.ID)
	if done.State != "verified" {
		t.Fatal(done)
	}
	w, _ = s.openRecoveryImport(v.ID, false)
	defer w.close()
	after, _ := os.Lstat(filepath.Join(w.path, "stage-work/staged"))
	if before.Sys().(*syscall.Stat_t).Ino != after.Sys().(*syscall.Stat_t).Ino {
		t.Fatal("published scratch replaced")
	}
}
func awaitImportStage(t *testing.T, s *Service, id string) core.RecoveryImportStage {
	t.Helper()
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		v, err := s.importStageStatus(id)
		if err != nil {
			t.Fatal(err)
		}
		if v.State != "running" {
			return v
		}
		time.Sleep(30 * time.Millisecond)
	}
	t.Fatal("stage did not finish")
	return core.RecoveryImportStage{}
}
func TestRecoveryImportAsyncStageAuthenticationAndSameDirectoryReplay(t *testing.T) {
	s, v, password := uploadedRecoveryImportFixture(t)
	started, err := s.startRecoveryImportStage(v.ID, password)
	if err != nil || started.State != "running" {
		t.Fatal(started, err)
	}
	done := awaitImportStage(t, s, v.ID)
	if done.State != "verified" || done.Members != 1 || done.StagedFiles != 3 || done.DestinationApplied {
		t.Fatal(done)
	}
	w, err := s.openRecoveryImport(v.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(w.path, "stage-work", "staged")
	before, _ := os.Lstat(dir)
	plainBefore, _ := os.ReadFile(filepath.Join(dir, "control.pbackup"))
	w.close()
	if _, err = s.startRecoveryImportStage(v.ID, "wrong-password-long"); err != nil {
		t.Fatal(err)
	}
	bad := awaitImportStage(t, s, v.ID)
	if bad.State != "failed" || strings.Contains(bad.Error, "wrong-password-long") {
		t.Fatal("wrong password returned success", bad)
	}
	if _, err = s.startRecoveryImportStage(v.ID, password); err != nil {
		t.Fatal(err)
	}
	again := awaitImportStage(t, s, v.ID)
	if again.State != "verified" || again.CollectionID != done.CollectionID {
		t.Fatal(again)
	}
	after, _ := os.Lstat(dir)
	plainAfter, _ := os.ReadFile(filepath.Join(dir, "control.pbackup"))
	if before.Sys().(*syscall.Stat_t).Ino != after.Sys().(*syscall.Stat_t).Ino || string(plainBefore) != string(plainAfter) {
		t.Fatal("completed staging replaced")
	}
	w, _ = s.openRecoveryImport(v.ID, false)
	defer w.close()
	journal, _ := os.ReadFile(filepath.Join(w.path, "stage.json"))
	if strings.Contains(string(journal), password) || strings.Contains(string(journal), "passphrase") {
		t.Fatal("password persisted")
	}
}
func TestRecoveryImportStageInterruptedOriginalReceiptAndUnknownMaterial(t *testing.T) {
	s, v, password := uploadedRecoveryImportFixture(t)
	w, _ := s.openRecoveryImport(v.ID, false)
	in, _ := w.read()
	j := recoveryImportStageJournal{Format: "panel-recovery-import-stage-v1", Status: core.RecoveryImportStage{ID: v.ID, State: "running", Phase: "authenticate", UpdatedAt: core.Now()}, CipherSHA256: v.SHA256, CipherIdentity: *in.Completed, Directory: w.identity}
	if err := w.saveStage(j); err != nil {
		t.Fatal(err)
	}
	w.close()
	got, err := s.importStageStatus(v.ID)
	if err != nil || got.State != "interrupted" {
		t.Fatal(got, err)
	}
	if _, err = s.startRecoveryImportStage(v.ID, password); err != nil {
		t.Fatal(err)
	}
	done := awaitImportStage(t, s, v.ID)
	if done.State != "verified" {
		t.Fatal(done)
	}
	w, _ = s.openRecoveryImport(v.ID, false)
	dir := filepath.Join(w.path, "stage-work", "staged")
	w.close()
	os.WriteFile(filepath.Join(dir, "unknown"), []byte("keep"), 0600)
	if _, err = s.startRecoveryImportStage(v.ID, password); err == nil {
		t.Fatal("unknown stage adopted")
	}
	keep, _ := os.ReadFile(filepath.Join(dir, "unknown"))
	if string(keep) != "keep" {
		t.Fatal("unknown removed")
	}
}
