//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

func TestRecoveryExportSIGKILLPublishedSetResumesSameCipher(t *testing.T) {
	if os.Getenv("PANEL_EXPORT_PUBLISH_CHILD") == "1" {
		root, id := os.Getenv("PANEL_EXPORT_PUBLISH_ROOT"), os.Getenv("PANEL_EXPORT_PUBLISH_ID")
		s := New(Config{SystemRoot: root})
		w, err := s.openRecoveryExportWork(id, false)
		if err != nil {
			t.Fatal(err)
		}
		defer w.close()
		if locked, err := w.lockExclusive(); err != nil || !locked {
			t.Fatal(locked, err)
		}
		if locked, err := w.lockGlobal(); err != nil || !locked {
			t.Fatal(locked, err)
		}
		j, err := w.read()
		if err != nil {
			t.Fatal(err)
		}
		control, err := os.ReadFile(filepath.Join(root, "var/backups/panel/system", j.Status.Backup.ID+".pbackup"))
		if err != nil {
			t.Fatal(err)
		}
		v, err := verifySystemBundle(control, restoreTestPass)
		if err != nil {
			t.Fatal(err)
		}
		if err = recoveryBackupPublish(context.Background(), w.anchor, "control.pbackup", bytes.NewReader(control), int64(len(control)), v.digest, nil); err != nil {
			t.Fatal(err)
		}
		if err = w.recordArtifact(context.Background(), &j, "control.pbackup"); err != nil {
			t.Fatal(err)
		}
		if err = w.phase(&j, "set"); err != nil {
			t.Fatal(err)
		}
		if _, err = exportRecoveryVerified(context.Background(), v, control, restoreTestPass, filepath.Join(w.path, "control.pbackup"), filepath.Join(w.path, "full.prset.age"), recoverySetScope, RecoveryNativeInputs{}); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(root, "published-ready"), []byte("original ciphertext published before receipt"), 0600); err != nil {
			t.Fatal(err)
		}
		select {}
	}
	if os.Geteuid() != 0 {
		t.Skip("root actual publication interruption")
	}
	root := t.TempDir()
	base := filepath.Join(root, strings.TrimPrefix(systemBackupDir, "/"))
	if err := os.MkdirAll(base, 0700); err != nil {
		t.Fatal(err)
	}
	s := New(Config{SystemRoot: root})
	v := recoveryTestSnapshot(t, "DELETE FROM sites; DELETE FROM mysql_databases;")
	control := recoverySetTestControl(t, v)
	v, err := verifySystemBundle(control, restoreTestPass)
	if err != nil {
		t.Fatal(err)
	}
	b := core.SystemBackup{ID: core.ID(), Format: v.manifest.Format, Bytes: int64(len(control)), SHA256: v.digest, Files: len(v.manifest.Entries), Schema: v.manifest.Schema, Arch: v.manifest.Arch, CreatedAt: v.manifest.CreatedAt}
	os.WriteFile(filepath.Join(base, b.ID+".pbackup"), control, 0600)
	id := core.ID()
	w, err := s.openRecoveryExportWork(id, true)
	if err != nil {
		t.Fatal(err)
	}
	j := recoveryExportJournal{Format: "panel-recovery-export-job-v1", Status: core.RecoveryExport{ID: id, Backup: b, State: "running", Phase: "control", CreatedAt: core.Now(), UpdatedAt: core.Now()}, Directory: w.identity, ControlSHA: b.SHA256, Artifacts: map[string]recoveryExportArtifact{}}
	if err = w.save(j); err != nil {
		t.Fatal(err)
	}
	w.close()
	child := exec.Command(os.Args[0], "-test.run=^TestRecoveryExportSIGKILLPublishedSetResumesSameCipher$")
	child.Env = append(os.Environ(), "PANEL_EXPORT_PUBLISH_CHILD=1", "PANEL_EXPORT_PUBLISH_ROOT="+root, "PANEL_EXPORT_PUBLISH_ID="+id)
	var logs bytes.Buffer
	child.Stdout, child.Stderr = &logs, &logs
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	defer child.Process.Kill()
	deadline := time.Now().Add(2 * time.Minute)
	ready := false
	for time.Now().Before(deadline) {
		if _, err = os.Stat(filepath.Join(root, "published-ready")); err == nil {
			ready = true
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !ready {
		child.Process.Kill()
		child.Wait()
		t.Fatal("original publication not observed", logs.String())
	}
	workPath := filepath.Join(s.recoveryExportBasePath(), id)
	product := filepath.Join(workPath, "full.prset.age")
	before, err := os.Stat(product)
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := os.ReadFile(product)
	if err != nil {
		t.Fatal(err)
	}
	if err = child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err = child.Wait(); err == nil {
		t.Fatal("child not killed")
	}
	status, err := s.recoveryExportStatus(id)
	if err != nil || status.State != "interrupted" || status.Phase != "set" {
		t.Fatal(status, err)
	}
	in := core.RecoveryExportRequest{ID: id, Backup: b, Passphrase: restoreTestPass}
	if _, err = s.startRecoveryExport(in); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(2 * time.Minute)
	for time.Now().Before(deadline) {
		status, err = s.recoveryExportStatus(id)
		if err != nil {
			t.Fatal(err)
		}
		if status.State != "running" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	after, err := os.Stat(product)
	if err != nil || status.State != "succeeded" || !os.SameFile(before, after) || status.SHA256 != core.Hash(string(cipher)) {
		t.Fatal("original published ciphertext was not resumed", status, err)
	}
	raw, _ := os.ReadFile(filepath.Join(workPath, "journal.json"))
	var receipt recoveryExportJournal
	if json.Unmarshal(raw, &receipt) != nil || receipt.Artifacts["full.prset.age"].Inode == 0 {
		t.Fatal("publication identity not recorded")
	}
	t.Log("actual SIGKILL after ciphertext publication; same inode, bytes and ID verified on resume")
}
