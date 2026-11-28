//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"testing"
)

func preservationJournalFixture(t *testing.T, phase string) (mysqlWholeRestoreDataFS, mysqlOverwriteJournal) {
	t.Helper()
	fs, j := wholeDataJournalFixture(t)
	j.Phase, j.Imported = phase, mysqlFingerprint{}
	if phase != "backup_ready" {
		j.Backup = core.DatabaseBackup{}
	}
	if e := writeJSON(filepath.Join(fs.Authority.Config, j.Operation.Server.ID, "databases", j.Operation.Database.ID+".json"), *j.Operation.PreviousDatabase); e != nil {
		t.Fatal(e)
	}
	if !validOverwriteJournal(j) {
		t.Fatal("invalid original pre-replacement fixture")
	}
	if e := writeJSON(filepath.Join(fs.Authority.Overwrites, j.Operation.JobID+".json"), j); e != nil {
		t.Fatal(e)
	}
	return fs, j
}

func TestMySQLWholePreservationDurableBeforeAbortAndImmutable(t *testing.T) {
	for _, phase := range []string{"prepared", "secured", "backup_ready", "aborting"} {
		t.Run(phase, func(t *testing.T) {
			fs, j := preservationJournalFixture(t, phase)
			base := fs.Authority.Overwrites
			path := filepath.Join(base, j.Operation.JobID+".json")
			original, _ := json.Marshal(j)
			if e := preserveMySQLWholeBeforeReplaceAt(base, &j); e != nil {
				t.Fatal(e)
			}
			proof := *j.Restore.Data.Preservation
			if proof.JournalSHA256 != core.Hash(string(original)) || proof.FromPhase != phase || !validOverwriteJournal(j) {
				t.Fatal("not the exact original phase/journal")
			}
			raw, _ := os.ReadFile(path)
			if e := preserveMySQLWholeBeforeReplaceAt(base, &j); e != nil {
				t.Fatal(e)
			}
			again, _ := os.ReadFile(path)
			if string(raw) != string(again) {
				t.Fatal("same original preservation was refreshed")
			}
			if phase != "aborting" {
				if e := transitionOverwrite(base, &j, "aborting"); e != nil {
					t.Fatal(e)
				}
			}
			for _, to := range []string{"restored", "rolled_back"} {
				if e := transitionOverwrite(base, &j, to); e != nil {
					t.Fatal(e)
				}
			}
			a, e := readMySQLMaintenanceClosedDataAt(fs.Authority, j.Operation)
			if e != nil || a.Decision.Outcome != "original_preserved" || a.Decision.Revision != j.Operation.PreviousDatabase.Revision || !core.SameDatabaseBackup(a.JobBackup, j.Backup) || !mysqlWholeRestoreDataPreserved(j) {
				t.Fatal("original data preservation did not close", e)
			}
		})
	}
}

func TestMySQLWholePreservationRejectsUnprovedImportOrChangedJournal(t *testing.T) {
	fs, sealed := preservationJournalFixture(t, "backup_ready")
	if e := preserveMySQLWholeBeforeReplaceAt(fs.Authority.Overwrites, &sealed); e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"importing", "completed", "partial-import-image", "forward-repair", "rollback-repair", "backup-removed", "backup-changed", "before-image", "context", "operation", "from-phase", "original-time", "binding", "proof-time"} {
		t.Run(kind, func(t *testing.T) {
			raw, _ := json.Marshal(sealed)
			var j mysqlOverwriteJournal
			_ = json.Unmarshal(raw, &j)
			switch kind {
			case "importing", "completed":
				j.Phase = kind
			case "partial-import-image":
				j.Imported = mysqlWholeImageFingerprint(*j.Restore.Validation)
			case "forward-repair":
				j.Restore.Data.Forward = &mysqlWholeRestoreRepair{SQLSHA: core.Hash("SQL"), Phase: "applying"}
			case "rollback-repair":
				j.Restore.Data.Rollback = &mysqlWholeRestoreRepair{SQLSHA: core.Hash("SQL"), Phase: "applied"}
			case "backup-removed":
				j.Backup = core.DatabaseBackup{}
			case "backup-changed":
				j.Backup.SHA256 = core.Hash("other archive")
			case "before-image":
				j.Restore.Data.Before.RowSum = core.Hash("other rows")
				j.Before = mysqlWholeImageFingerprint(j.Restore.Data.Before)
			case "context":
				j.Restore.Data.ContextBinding = core.Hash("other context")
			case "operation":
				j.Operation.Database.Revision++
			case "from-phase":
				j.Restore.Data.Preservation.FromPhase = "rolling_back"
			case "original-time":
				j.Restore.Data.Preservation.OriginalUpdatedAt = "not-time"
			case "binding":
				j.Restore.Data.Preservation.Binding = core.Hash("other proof")
			case "proof-time":
				j.Restore.Data.Preservation.CreatedAt = "not-time"
			}
			if validOverwriteJournal(j) || validMySQLWholeRestorePreservation(j) {
				t.Fatal("ambiguous or altered preservation accepted")
			}
		})
	}
	for _, kind := range []string{"remove", "rebind"} {
		t.Run("saved-"+kind, func(t *testing.T) {
			raw, _ := json.Marshal(sealed)
			var j mysqlOverwriteJournal
			_ = json.Unmarshal(raw, &j)
			if kind == "remove" {
				j.Restore.Data.Preservation = nil
			} else {
				j.Restore.Data.Preservation.FromPhase = "aborting"
				j.Restore.Data.Preservation.JournalSHA256 = mysqlWholePreservationJournalSHA(j, *j.Restore.Data.Preservation)
				j.Restore.Data.Preservation.Binding = mysqlWholePreservationBinding(*j.Restore.Data.Preservation)
			}
			if e := saveOverwriteJournal(fs.Authority.Overwrites, j); e == nil {
				t.Fatal("original preservation replaced or removed")
			}
		})
	}
}

// Fixture setup uses the real durable journal transition helpers. It does not
// claim that the SQL image/quiescence checks ran against a native MySQL server.
func preservationPendingFixture(t *testing.T) (mysqlMaintenanceAuthorityFS, core.DatabaseOperation, *maintenanceAdminModel) {
	t.Helper()
	return cleanupPendingAuthorityFixtureWithJournal(t, "rolled_back", nil, func(fs mysqlMaintenanceAuthorityFS, j *mysqlOverwriteJournal) {
		before := *j.Restore.Validation
		r, e := readMySQLMaintenanceAdminAt(fs.Guards, j.Operation.JobID)
		if e != nil {
			t.Fatal(e)
		}
		g, e := readMySQLRestoreMaintenanceAt(fs.Guards, j.Operation.JobID)
		if e != nil {
			t.Fatal(e)
		}
		j.Restore.Data = &mysqlWholeRestoreData{Format: 1, ContextBinding: j.Restore.Plan.Request.Privileges.ContextBinding, AdministratorBinding: r.Binding, MaintenanceBinding: g.Binding, Before: before}
		j.Before, j.Imported, j.Backup, j.Grants = mysqlWholeImageFingerprint(before), mysqlFingerprint{}, core.DatabaseBackup{}, nil
		j.Charset, j.Collation, j.Phase = before.CharacterSet, before.Collation, "prepared"
		if e := writeJSON(filepath.Join(fs.Overwrites, j.Operation.JobID+".json"), j); e != nil {
			t.Fatal(e)
		}
		if e := preserveMySQLWholeBeforeReplaceAt(fs.Overwrites, j); e != nil {
			t.Fatal(e)
		}
		for _, phase := range []string{"aborting", "restored", "rolled_back"} {
			if e := transitionOverwrite(fs.Overwrites, j, phase); e != nil {
				t.Fatal(e)
			}
		}
	})
}

func TestMySQLWholePreservationCleanupWithoutInventedBackup(t *testing.T) {
	fs, op, m := preservationPendingFixture(t)
	r, e := publishMySQLRestoreCleanupPendingAt(fs, op)
	if e != nil || r.RestoreCleanup == nil || r.RestoreCleanup.Outcome != "original_preserved" || !core.SameDatabaseBackup(r.Backup, core.DatabaseBackup{}) || core.ValidateDatabaseRestoreCleanup(op, r) != nil {
		t.Fatal("original unchanged data cannot reach cleanup", e)
	}
	a, e := readMySQLMaintenanceAuthorityAt(fs, op)
	if e != nil {
		t.Fatal(e)
	}
	files, e := holdMySQLMaintenanceArchives(t.Context(), fs.Backups, a)
	if e != nil || len(files) != 1 {
		t.Fatal("must hold the selected real archive only", e)
	}
	for _, f := range files {
		f.Close()
	}
	m.keepDrop = false
	if e := resumeMySQLMaintenanceAdminRetirementAt(t.Context(), fs.Guards, op.JobID, core.ID(), a.Decision, m.bootstrap, func(context.Context) error { return nil }); e != nil {
		t.Fatal(e)
	}
	done, e := observeMySQLRestoreCleanupResultAt(t.Context(), fs, op)
	if e != nil || done.State != "failed" || done.DatabaseStatus != "ready" || done.Error == "" || done.RestoreCleanup.State != "completed" || done.RestoreCleanup.Outcome != "original_preserved" || core.ValidateDatabaseRestoreCleanup(op, done) != nil || m.record().Secret != "" {
		t.Fatal("unstarted replacement falsely succeeded or stayed locked", e)
	}
	// Removing a missing archive requirement from every old rollback would be
	// unsafe. A closed old journal with no explicit preservation still fails.
	j, e := readOverwriteJournal(fs.Overwrites, op.JobID)
	if e != nil {
		t.Fatal(e)
	}
	j.Restore.Data.Preservation = nil
	a.Journal = &j
	if mysqlMaintenanceAuthorityDecision(a).Outcome != "original_restored" {
		t.Fatal("empty backup alone was treated as preservation")
	}
}

func TestMySQLWholePreservationFencesForwardAndClosedReadDoesNotRescan(t *testing.T) {
	fs, j := preservationJournalFixture(t, "backup_ready")
	if e := preserveMySQLWholeBeforeReplaceAt(fs.Authority.Overwrites, &j); e != nil {
		t.Fatal(e)
	}
	if e := transitionOverwrite(fs.Authority.Overwrites, &j, "importing"); e == nil {
		t.Fatal("preservation intent reopened forward import")
	}
	client := mysqlBackupClient{query: func(string) (string, error) { t.Fatal("unexpected SQL scan"); return "", nil }, command: func(string, []string, io.Reader, io.Writer) error { t.Fatal("archive replay"); return nil }}
	if e := runMySQLWholeRestoreDataAt(t.Context(), fs, j.Operation, client); e == nil {
		t.Fatal("fixture has no execution context, must fail without importing")
	}
	for _, phase := range []string{"aborting", "restored", "rolled_back"} {
		if e := transitionOverwrite(fs.Authority.Overwrites, &j, phase); e != nil {
			t.Fatal(e)
		}
	}
	path := filepath.Join(fs.Authority.Overwrites, j.Operation.JobID+".json")
	before, _ := os.ReadFile(path)
	if e := recoverMySQLWholeRestoreDataAt(t.Context(), fs, &j, client); e != nil {
		t.Fatal(e)
	}
	after, _ := os.ReadFile(path)
	if string(before) != string(after) {
		t.Fatal("closed proof changed while reading later business state")
	}
}
