//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

func TestRecoveryExportActualNativeOriginalControl(t *testing.T) {
	if os.Getenv("PANEL_RECOVERY_EXPORT_ACTUAL") != "1" {
		t.Skip("explicit actual original input acceptance")
	}
	if os.Geteuid() != 0 {
		t.Fatal("root required")
	}
	const qa = "/var/lib/panel-m266-qa"
	root := filepath.Join(qa, "actual-native-export-root")
	if _, err := os.Lstat(root); !os.IsNotExist(err) {
		t.Fatal("one-time actual workspace already exists", err)
	}
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	control, err := os.ReadFile("/var/lib/panel-m262-qa/control.pbackup")
	if err != nil {
		t.Fatal(err)
	}
	pass, err := readPrivateSystemRestoreFile("/var/lib/panel-m262-qa/passphrase", 258)
	if err != nil {
		t.Fatal(err)
	}
	password := strings.TrimRight(string(pass), "\r\n")
	v, err := verifySystemBundle(control, password)
	if err != nil {
		t.Fatal(err)
	}
	const sourceID = "7caf8a9385cef0657aac78d37ed09f63"
	backup := core.SystemBackup{ID: sourceID, Format: v.manifest.Format, Bytes: int64(len(control)), SHA256: v.digest, Files: len(v.manifest.Entries), Schema: v.manifest.Schema, Arch: v.manifest.Arch, CreatedAt: v.manifest.CreatedAt}
	base := filepath.Join(root, "var/backups/panel/system")
	if err = os.MkdirAll(base, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(base, sourceID+".pbackup"), control, 0600); err != nil {
		t.Fatal(err)
	}
	s := New(Config{SystemRoot: root})
	id := core.ID()
	input := core.RecoveryExportRequest{ID: id, Backup: backup, NativeWAF: true, Passphrase: password}
	status, err := s.startRecoveryExport(input)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(8 * time.Minute)
	for time.Now().Before(deadline) {
		status, err = s.recoveryExportStatus(id)
		if err != nil {
			t.Fatal(err)
		}
		if status.State != "running" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if status.State != "succeeded" || status.Format != recoverySetNativeFormat || status.Components != 2 || status.Members != 1 {
		t.Fatal(status)
	}
	work, err := s.openRecoveryExportWork(id, false)
	if err != nil {
		t.Fatal(err)
	}
	defer work.close()
	before, err := work.read()
	if err != nil {
		t.Fatal(err)
	}
	journal, _ := os.ReadFile(filepath.Join(work.path, "journal.json"))
	if replay, err := s.startRecoveryExport(input); err != nil || replay != status {
		t.Fatal(replay, err)
	}
	after, _ := os.ReadFile(filepath.Join(work.path, "journal.json"))
	if string(after) != string(journal) {
		t.Fatal("completed real native replay changed receipt")
	}
	report, err := inspectRecoverySetPassword(context.Background(), filepath.Join(work.path, "full.prset.age"), password)
	if err != nil || report.CipherSHA256 != status.SHA256 {
		t.Fatal(report, err)
	}
	raw, _ := json.Marshal(map[string]any{"stage": "passed_scope_actual_native_async", "status": status, "artifacts": before.Artifacts, "root": root, "whole_machine_restored": false})
	if err = os.WriteFile(filepath.Join(qa, "actual-native-export-result.json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	t.Log("actual original control native-engine/history/set async complete; original ID", id, "cipherSHA", status.SHA256)
}
