//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

func recoveryJobFixture(t *testing.T) (*Service, *recoveryExportWork, recoveryExportJournal) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root recovery work identity")
	}
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "var/backups/panel"), 0700); err != nil {
		t.Fatal(err)
	}
	s := New(Config{SystemRoot: root})
	w, err := s.openRecoveryExportWork(core.ID(), true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.close)
	if locked, err := w.lockExclusive(); err != nil || !locked {
		t.Fatal(locked, err)
	}
	backup := core.SystemBackup{ID: core.ID(), Format: "panel-backup-v1", SHA256: core.Hash("control"), Bytes: 100, Files: 2, Schema: 54, Arch: "amd64", CreatedAt: core.Now()}
	j := recoveryExportJournal{Format: "panel-recovery-export-job-v1", Status: core.RecoveryExport{ID: filepath.Base(w.path), Backup: backup, State: "running", Phase: "control", CreatedAt: core.Now(), UpdatedAt: core.Now()}, Directory: w.identity, ControlSHA: backup.SHA256, Artifacts: map[string]recoveryExportArtifact{}}
	if err = w.save(j); err != nil {
		t.Fatal(err)
	}
	return s, w, j
}
func TestRecoveryExportLiveLockAndInterruptedOriginalID(t *testing.T) {
	s, w, j := recoveryJobFixture(t)
	status, err := s.recoveryExportStatus(j.Status.ID)
	if err != nil || status.State != "running" {
		t.Fatal(status, err)
	}
	w.lock.Close()
	w.lock = nil
	status, err = s.recoveryExportStatus(j.Status.ID)
	if err != nil || status.State != "interrupted" || status.ID != j.Status.ID {
		t.Fatal(status, err)
	}
	got, err := w.read()
	if err != nil || got.Status.State != "interrupted" || got.Directory != j.Directory {
		t.Fatal(got, err)
	}
	raw, _ := os.ReadFile(filepath.Join(w.path, "journal.json"))
	if strings.Contains(string(raw), "passphrase") {
		t.Fatal("password stored")
	}
}

func TestRecoveryExportGlobalResourceLockSeparateJobs(t *testing.T) {
	s, w, _ := recoveryJobFixture(t)
	locked, err := w.lockGlobal()
	if err != nil || !locked {
		t.Fatal(locked, err)
	}
	other, err := s.openRecoveryExportWork(core.ID(), true)
	if err != nil {
		t.Fatal(err)
	}
	defer other.close()
	if locked, err := other.lockGlobal(); err != nil || locked {
		t.Fatal("another ID concurrently acquired export resources", locked, err)
	}
	w.globalLock.Close()
	w.globalLock = nil
	if locked, err := other.lockGlobal(); err != nil || !locked {
		t.Fatal("released global lock inaccessible", locked, err)
	}
}

func TestRecoveryExportPublicReadOnlyBackupParentKeepsPrivateChild(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root backup ancestor")
	}
	root := t.TempDir()
	base := filepath.Join(root, "var/backups/panel")
	if err := os.MkdirAll(base, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(base, 0755); err != nil {
		t.Fatal(err)
	}
	s := New(Config{SystemRoot: root})
	work, err := s.openRecoveryExportWork(core.ID(), true)
	if err != nil {
		t.Fatal("installed standard parent refused", err)
	}
	work.close()
	info, _ := os.Stat(s.recoveryExportBasePath())
	parent, _ := os.Stat(base)
	if info.Mode().Perm() != 0700 || parent.Mode().Perm() != 0755 {
		t.Fatal("ancestor or private child modes changed")
	}
	if err := os.Chmod(base, 0777); err != nil {
		t.Fatal(err)
	}
	if work, err := s.openRecoveryExportWork(core.ID(), true); err == nil {
		work.close()
		t.Fatal("writable ancestor accepted")
	}
}
func TestRecoveryExportClosedWorkAndOriginalArtifactIdentity(t *testing.T) {
	_, w, j := recoveryJobFixture(t)
	name := "control.pbackup"
	path := filepath.Join(w.path, name)
	if err := os.WriteFile(path, []byte("original encrypted fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := w.recordArtifact(context.Background(), &j, name); err != nil {
		t.Fatal(err)
	}
	if err := w.validateContents(j); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(path, []byte("original encrypted fixture"), 0600)
	if err := w.recordArtifact(context.Background(), &j, name); err == nil {
		t.Fatal("same bytes replacement accepted")
	}
	if err := w.validateContents(j); err == nil {
		t.Fatal("unknown old file accepted")
	}
	if err := os.Remove(path + ".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w.path, "full.prset.age"), []byte("unknown"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := w.validateContents(j); err == nil {
		t.Fatal("set with no publication phase accepted")
	}
}
func TestRecoveryExportReceiptRejectsWorkspaceReplacement(t *testing.T) {
	s, w, j := recoveryJobFixture(t)
	j.Status.State = "interrupted"
	if err := w.save(j); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(filepath.Join(w.path, "journal.json"))
	old := w.path + ".old"
	if err := os.Rename(w.path, old); err != nil {
		t.Fatal(err)
	}
	os.Mkdir(w.path, 0700)
	os.WriteFile(filepath.Join(w.path, "journal.json"), raw, 0600)
	if _, err := s.recoveryExportStatus(j.Status.ID); err == nil {
		t.Fatal("foreign workspace adopted")
	}
}
func TestRecoveryExportDownloadFixedMetadataAndTamper(t *testing.T) {
	s, w, j := recoveryJobFixture(t)
	data := []byte("encrypted portable fixture")
	os.WriteFile(filepath.Join(w.path, "full.prset.age"), data, 0600)
	j.Status.State, j.Status.Phase, j.Status.Bytes, j.Status.SHA256, j.Status.Format = "succeeded", "complete", int64(len(data)), core.Hash(string(data)), recoverySetFormat
	if err := w.recordArtifact(context.Background(), &j, "full.prset.age"); err != nil {
		t.Fatal(err)
	}
	if err := w.save(j); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"valid", "extra", "hash", "size", "tamper"} {
		t.Run(kind, func(t *testing.T) {
			query := "?bytes=" + jsonNumber(int64(len(data))) + "&sha256=" + j.Status.SHA256
			switch kind {
			case "extra":
				query += "&path=/etc/passwd"
			case "hash":
				query = strings.ReplaceAll(query, j.Status.SHA256, core.Hash("other"))
			case "size":
				query = "?bytes=1&sha256=" + j.Status.SHA256
			case "tamper":
				os.WriteFile(filepath.Join(w.path, "full.prset.age"), []byte(strings.Repeat("x", len(data))), 0600)
			}
			r := httptest.NewRequest(http.MethodGet, "/v1/recovery-exports/"+j.Status.ID+"/download"+query, nil)
			r.SetPathValue("id", j.Status.ID)
			out := httptest.NewRecorder()
			s.downloadRecoveryExport(out, r)
			if kind == "valid" {
				if out.Code != 200 || out.Body.String() != string(data) || out.Header().Get("X-Content-SHA256") != j.Status.SHA256 {
					t.Fatal(out.Code, out.Body.String())
				}
			} else if out.Code != 409 {
				t.Fatal("invalid download accepted", kind, out.Code)
			}
		})
	}
	// Closed receipt decoder rejects invented fields even for a completed job.
	raw, _ := json.Marshal(j)
	raw = append([]byte(`{"unexpected":true,`), raw[1:]...)
	os.WriteFile(filepath.Join(w.path, "journal.json"), raw, 0600)
	if _, err := w.read(); err == nil {
		t.Fatal("unknown receipt field accepted")
	}
}

func TestRecoveryExportAsyncMetadataCompletesAndReplayPreserves(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root asynchronous portable recovery")
	}
	root := t.TempDir()
	base := filepath.Join(root, strings.TrimPrefix(systemBackupDir, "/"))
	if err := os.MkdirAll(base, 0700); err != nil {
		t.Fatal(err)
	}
	s := New(Config{SystemRoot: root})
	v := recoveryTestSnapshot(t, "DELETE FROM sites; DELETE FROM mysql_databases;")
	control := recoverySetTestControl(t, v)
	verified, err := verifySystemBundle(control, restoreTestPass)
	if err != nil {
		t.Fatal(err)
	}
	backup := core.SystemBackup{ID: core.ID(), Format: verified.manifest.Format, Bytes: int64(len(control)), SHA256: verified.digest, Files: len(verified.manifest.Entries), Schema: verified.manifest.Schema, Arch: verified.manifest.Arch, CreatedAt: verified.manifest.CreatedAt}
	if err = os.WriteFile(filepath.Join(base, backup.ID+".pbackup"), control, 0600); err != nil {
		t.Fatal(err)
	}
	in := core.RecoveryExportRequest{ID: core.ID(), Backup: backup, Passphrase: restoreTestPass}
	first, err := s.startRecoveryExport(in)
	if err != nil || first.State != "running" {
		t.Fatal(first, err)
	}
	again, err := s.startRecoveryExport(in)
	if err != nil || again.ID != first.ID {
		debug, e := s.openRecoveryExportWork(in.ID, false)
		if e == nil {
			state, readErr := debug.read()
			t.Log("private original journal", state.Status.State, state.Status.Phase, readErr)
			debug.close()
		}
		t.Fatal("running duplicate", again, err)
	}
	deadline := time.Now().Add(2 * time.Minute)
	var status core.RecoveryExport
	for time.Now().Before(deadline) {
		status, err = s.recoveryExportStatus(in.ID)
		if err != nil {
			t.Fatal(err)
		}
		if status.State != "running" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if status.State != "succeeded" || status.Format != recoverySetFormat || status.Components != 0 || status.Bytes < 1 {
		t.Fatal(status)
	}
	work, err := s.openRecoveryExportWork(in.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	defer work.close()
	receipt, _ := os.ReadFile(filepath.Join(work.path, "journal.json"))
	product, _ := os.ReadFile(filepath.Join(work.path, "full.prset.age"))
	before, _ := os.Stat(filepath.Join(work.path, "full.prset.age"))
	replayed, err := s.startRecoveryExport(in)
	if err != nil || replayed != status {
		t.Fatal(replayed, err)
	}
	after, _ := os.Stat(filepath.Join(work.path, "full.prset.age"))
	nowReceipt, _ := os.ReadFile(filepath.Join(work.path, "journal.json"))
	if !os.SameFile(before, after) || string(receipt) != string(nowReceipt) || core.Hash(string(product)) != status.SHA256 {
		t.Fatal("completed replay changed original")
	}
	if strings.Contains(string(receipt), restoreTestPass) {
		t.Fatal("password retained")
	}
	bad := in
	bad.NativeWAF = true
	if _, err := s.startRecoveryExport(bad); err == nil {
		t.Fatal("same ID different scope accepted")
	}
}

func TestRecoveryExportSIGKILLOriginalWorkspace(t *testing.T) {
	if os.Getenv("PANEL_RECOVERY_EXPORT_CHILD") == "1" {
		root, id := os.Getenv("PANEL_RECOVERY_EXPORT_ROOT"), os.Getenv("PANEL_RECOVERY_EXPORT_ID")
		s := New(Config{SystemRoot: root})
		w, err := s.openRecoveryExportWork(id, false)
		if err != nil {
			t.Fatal(err)
		}
		defer w.close()
		locked, err := w.lockExclusive()
		if err != nil || !locked {
			t.Fatal(locked, err)
		}
		if err = os.WriteFile(filepath.Join(root, "child-ready"), []byte("locked"), 0600); err != nil {
			t.Fatal(err)
		}
		select {}
	}
	if os.Geteuid() != 0 {
		t.Skip("root recovery job process death")
	}
	s, w, j := recoveryJobFixture(t)
	w.lock.Close()
	w.lock = nil
	root := s.Config.SystemRoot
	child := exec.Command(os.Args[0], "-test.run=^TestRecoveryExportSIGKILLOriginalWorkspace$")
	child.Env = append(os.Environ(), "PANEL_RECOVERY_EXPORT_CHILD=1", "PANEL_RECOVERY_EXPORT_ROOT="+root, "PANEL_RECOVERY_EXPORT_ID="+j.Status.ID)
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer child.Process.Kill()
	deadline := time.Now().Add(10 * time.Second)
	ready := false
	for time.Now().Before(deadline) {
		if _, err := os.Stat(filepath.Join(root, "child-ready")); err == nil {
			ready = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !ready {
		t.Fatal("child did not hold original workspace")
	}
	status, err := s.recoveryExportStatus(j.Status.ID)
	if err != nil || status.State != "running" {
		t.Fatal(status, err)
	}
	if err = child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err = child.Wait(); err == nil {
		t.Fatal("child survived SIGKILL")
	}
	status, err = s.recoveryExportStatus(j.Status.ID)
	if err != nil || status.State != "interrupted" {
		t.Fatal(status, err)
	}
	got, err := w.read()
	if err != nil || got.Directory != j.Directory || got.Status.ID != j.Status.ID {
		t.Fatal("original workspace identity lost", got, err)
	}
	t.Log("actual child SIGKILL; same workspace and ID marked interrupted")
}
