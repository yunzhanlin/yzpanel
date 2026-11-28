//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

// Exercise the real export worker, HTTP handlers and portable consumers with
// private source files/SQLite. Service observation and source boot are explicit
// fixtures; this is not an installed panel, native migration or offsite test.
func TestSystemIntrusionHistoryAsyncExportOfflineStageAndEvidence(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root private portable recovery journey")
	}
	ctx := context.Background()
	source, original := systemIntrusionHistoryFixture(t)
	if err := os.WriteFile(filepath.Join(source.Config.SecurityDir, intrusionMutationLockName), nil, 0600); err != nil {
		t.Fatal(err)
	}
	v := recoveryTestSnapshot(t, "DELETE FROM sites; DELETE FROM mysql_databases;")
	files := []systemSource{}
	for name, data := range map[string][]byte{"panel.db": v.files["var/lib/panel/panel.db"], "credential-key": bytes.Repeat([]byte{42}, 32)} {
		p := filepath.Join(source.Config.SystemRoot, name)
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
		files = append(files, systemSource{"var/lib/panel/" + name, p})
	}
	history, err := source.captureSystemIntrusionHistory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	files, err = appendSystemIntrusionHistorySources(files, history)
	if err != nil {
		t.Fatal(err)
	}
	plain, _, err := makeSystemArchiveWithIntrusionHistory(files, 52, history.History, func([]systemServiceSpec) (systemServiceObservation, error) {
		return serviceTestObservation(t, map[string][]byte{}), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	control, err := encryptSystemBundle(plain, restoreTestPass)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := verifySystemBundle(control, restoreTestPass)
	if err != nil || verified.manifest.Format != "panel-backup-v2" {
		t.Fatal("v2 source", err)
	}
	s := New(Config{SystemRoot: t.TempDir()})
	backupDir := filepath.Join(s.Config.SystemRoot, strings.TrimPrefix(systemBackupDir, "/"))
	if err = os.MkdirAll(backupDir, 0700); err != nil {
		t.Fatal(err)
	}
	b := core.SystemBackup{ID: core.ID(), Format: verified.manifest.Format, Bytes: int64(len(control)), SHA256: verified.digest, Files: len(verified.manifest.Entries), Schema: verified.manifest.Schema, Arch: verified.manifest.Arch, CreatedAt: verified.manifest.CreatedAt}
	backupPath := filepath.Join(backupDir, b.ID+".pbackup")
	if err = os.WriteFile(backupPath, control, 0600); err != nil {
		t.Fatal(err)
	}
	request := core.RecoveryExportRequest{ID: core.ID(), Backup: b, Passphrase: restoreTestPass}
	mux := http.NewServeMux()
	s.recoveryExportRoutes(mux)
	post := func(in core.RecoveryExportRequest) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(in)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("POST", "/v1/recovery-exports", bytes.NewReader(raw)))
		return w
	}
	if w := post(request); w.Code != http.StatusAccepted {
		t.Fatal("start original export", w.Code, w.Body.String())
	}
	var status core.RecoveryExport
	deadline := time.Now().Add(45 * time.Second)
	for {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest("GET", "/v1/recovery-exports/"+request.ID, nil))
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &status) != nil {
			t.Fatal("observe original job", w.Code, w.Body.String())
		}
		if status.State != "running" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("original worker observation deadline; no resubmission", request.ID)
		}
		time.Sleep(25 * time.Millisecond)
	}
	if status.State != "succeeded" || status.Backup != b || status.Components != 0 {
		t.Fatal("worker did not retain v2 identity", status)
	}
	work := filepath.Join(s.recoveryExportBasePath(), request.ID)
	journal, err := os.ReadFile(filepath.Join(work, "journal.json"))
	if err != nil || bytes.Contains(journal, []byte(restoreTestPass)) {
		t.Fatal("original journal or password retention", err)
	}
	product := filepath.Join(work, "full.prset.age")
	before, err := os.Lstat(product)
	if err != nil {
		t.Fatal(err)
	}
	w := post(request)
	var replay core.RecoveryExport
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &replay) != nil || replay != status {
		t.Fatal("same original completed job", w.Code, w.Body.String())
	}
	after, err := os.Lstat(product)
	laterJournal, readErr := os.ReadFile(filepath.Join(work, "journal.json"))
	if err != nil || readErr != nil || !os.SameFile(before, after) || !bytes.Equal(journal, laterJournal) {
		t.Fatal("completed job replay changed original", err, readErr)
	}
	// The authenticated download is the input to a separate offline consumer.
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest("GET", fmt.Sprintf("/v1/recovery-exports/%s/download?bytes=%d&sha256=%s", request.ID, status.Bytes, status.SHA256), nil))
	if w.Code != 200 || int64(w.Body.Len()) != status.Bytes || hardeningJournalDigest(w.Body.Bytes()) != status.SHA256 || bytes.Contains(w.Body.Bytes(), []byte("retained unknown source bytes")) {
		t.Fatal("authenticated encrypted download", w.Code, w.Body.Len())
	}
	offline := t.TempDir()
	if err = os.Chmod(offline, 0700); err != nil {
		t.Fatal(err)
	}
	bundle, pass := filepath.Join(offline, "offline.prset.age"), filepath.Join(offline, "pass")
	for n, data := range map[string][]byte{bundle: w.Body.Bytes(), pass: []byte(restoreTestPass)} {
		if err = os.WriteFile(n, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	originalBytes, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	afterHistory, err := source.captureSystemIntrusionHistory(ctx)
	if err != nil || !sameSystemIntrusionHistory(history, afterHistory) {
		t.Fatal("export changed source history", err)
	}
	// Remove only this test's own source. No exporter state or native history is
	// recreated to make the offline consumer pass.
	if err = os.RemoveAll(source.Config.SystemRoot); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(backupPath); err != nil {
		t.Fatal(err)
	}
	report, err := InspectRecoverySet(ctx, bundle, pass)
	if err != nil || report.CipherSHA256 != status.SHA256 || report.RestoreDestinationWritten || report.WholeMachineRestored {
		t.Fatal("offline inspection", report, err)
	}
	stage := filepath.Join(offline, "staged")
	staged, err := StageRecoverySet(ctx, bundle, pass, stage)
	if err != nil || !staged.StagingPublished || staged.StagedFiles != 2 || staged.RestoreDestinationWritten || staged.WholeMachineRestored {
		t.Fatal("offline stage", staged, err)
	}
	raw, err := os.ReadFile(filepath.Join(stage, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	outer, err := decodeRecoverySetManifest(raw)
	if err != nil || outer.Snapshot.Format != b.Format || outer.Snapshot.SHA256 != b.SHA256 {
		t.Fatal("outer v2 identity", err)
	}
	stagedControl, err := os.ReadFile(filepath.Join(stage, "control.pbackup"))
	if err != nil || !bytes.Equal(stagedControl, control) {
		t.Fatal("staged original cipher", err)
	}
	restored, err := verifySystemBundle(stagedControl, restoreTestPass)
	if err != nil || !reflect.DeepEqual(restored.manifest.IntrusionHistory, history.History) {
		t.Fatal("source provenance changed offline", err)
	}
	evidence, manifest, err := buildRecoveryEvidencePlan(ctx, restored)
	if err != nil {
		t.Fatal(err)
	}
	destination, _ := backupRecoveryDirectory(t)
	if err = publishRecoveryEvidence(ctx, destination, evidence, manifest); err != nil {
		t.Fatal(err)
	}
	if err = verifyRecoveryEvidenceFiles(ctx, destination, evidence, manifest); err != nil {
		t.Fatal(err)
	}
	name := systemIntrusionHistoryPrefix + "state/" + intrusionFactoryRetiredDirectory + "/original-unknown/original.json"
	if !bytes.Equal(evidence[name], originalBytes) {
		t.Fatal("original opaque history lost")
	}
	if _, err = verifyExistingRecoveryStage(ctx, bundle, restoreTestPass, stage); err != nil {
		t.Fatal("read-only stage replay", err)
	}
	for _, format := range []string{"panel-backup-v1", "panel-backup-v3"} {
		t.Run("outer_"+format, func(t *testing.T) {
			wrong := outer
			wrong.Snapshot.Format = format
			var malformed bytes.Buffer
			if err := streamRecoverySet(ctx, &malformed, wrong, control, nil, restoreTestPass); err != nil {
				t.Fatal(err)
			}
			if _, err := inspectRecoverySetStream(ctx, bytes.NewReader(malformed.Bytes()), restoreTestPass); err == nil {
				t.Fatal("outer/inner format conflict accepted")
			}
		})
	}
}
