//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func wholeCandidateFixture(t *testing.T) (mysqlWholeRestoreLifecycleFS, mysqlOverwriteJournal, mysqlRehearsalRecord) {
	t.Helper()
	data, j := wholeDataJournalFixture(t)
	fs := mysqlWholeRestoreLifecycleFS{Data: data, Registry: privateFixtureDir(t)}
	p := j.Restore.Plan
	record := mysqlRehearsalRecord{Format: 2, RunIsolationFormat: 1, Request: p.Request, Binding: mysqlRehearsalBinding(p.Request), BinarySHA256: core.Hash("fixture binary"), CredentialSHA256: core.Hash("fixture credential"), Phase: "validated", AdministratorPhase: "ready", AdministratorIntentSHA256: core.Hash("fixture private administrator"), Validation: j.Restore.Validation, CreatedAt: core.Now(), UpdatedAt: core.Now()}
	dir := filepath.Join(fs.Registry, p.Request.AttemptID)
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if e := writeJSON(filepath.Join(dir, "record.json"), record); e != nil {
		t.Fatal(e)
	}
	digest, e := saveMySQLWholeRestoreCandidateAt(data.Plans, fs.Registry, p, record)
	if e != nil {
		t.Fatal(e)
	}
	j.Restore.Data.Format, j.Restore.Data.CandidateSHA = 2, digest
	if !validOverwriteJournal(j) {
		t.Fatal("bound candidate fixture invalid")
	}
	if e = writeJSON(filepath.Join(data.Authority.Overwrites, j.Operation.JobID+".json"), j); e != nil {
		t.Fatal(e)
	}
	return fs, j, record
}

func TestMySQLWholeCandidateSnapshotBoundOriginalAndDrift(t *testing.T) {
	fs, j, record := wholeCandidateFixture(t)
	p := j.Restore.Plan
	name := filepath.Join(fs.Data.Plans, j.Operation.JobID+".candidate.json")
	old, _ := os.ReadFile(name)
	if digest, e := saveMySQLWholeRestoreCandidateAt(fs.Data.Plans, fs.Registry, p, record); e != nil || digest != j.Restore.Data.CandidateSHA {
		t.Fatal("same candidate", e)
	}
	now, _ := os.ReadFile(name)
	if !reflect.DeepEqual(old, now) {
		t.Fatal("candidate refreshed")
	}
	if e := verifyMySQLWholeRestoreCandidateAt(fs.Data.Plans, j); e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"record-image", "record-attempt", "record-phase", "snapshot-image", "snapshot-plan", "snapshot-field", "missing-snapshot"} {
		t.Run(kind, func(t *testing.T) {
			raw, _ := json.Marshal(record)
			var changed mysqlRehearsalRecord
			_ = json.Unmarshal(raw, &changed)
			if kind == "record-image" {
				changed.Validation.Rows++
			}
			if kind == "record-attempt" {
				changed.Request.AttemptID = core.ID()
			}
			if kind == "record-phase" {
				changed.Phase = "ready"
			}
			if kind[:6] == "record" {
				if _, e := saveMySQLWholeRestoreCandidateAt(fs.Data.Plans, fs.Registry, p, changed); e == nil {
					t.Fatal("changed original record accepted")
				}
				return
			}
			var c mysqlWholeRestoreCandidate
			_ = json.Unmarshal(old, &c)
			switch kind {
			case "snapshot-image":
				c.Record.Validation.Rows++
			case "snapshot-plan":
				c.PlanBinding = core.Hash("other plan")
			case "snapshot-field":
				c.Record.BinarySHA256 = core.Hash("other binary")
			}
			if kind == "missing-snapshot" {
				_ = os.Remove(name)
			} else {
				if e := writeJSON(name, c); e != nil {
					t.Fatal(e)
				}
			}
			if verifyMySQLWholeRestoreCandidateAt(fs.Data.Plans, j) == nil {
				t.Fatal("changed/missing published candidate accepted")
			}
			_ = os.WriteFile(name, old, 0600)
		})
	}
}

func TestMySQLWholeLifecycleOriginalJournalNeverStartsAnotherCandidate(t *testing.T) {
	for _, kind := range []string{"importing", "backup_ready", "legacy-private-data"} {
		t.Run(kind, func(t *testing.T) {
			fs, j, _ := wholeCandidateFixture(t)
			a := fs.Data.Authority
			j.Phase = "importing"
			j.Imported = mysqlFingerprint{}
			if kind == "backup_ready" {
				j.Phase = "backup_ready"
			}
			if kind == "legacy-private-data" {
				j.Restore.Data.Format = 1
				j.Restore.Data.CandidateSHA = ""
			}
			if e := writeJSON(filepath.Join(a.Overwrites, j.Operation.JobID+".json"), j); e != nil {
				t.Fatal(e)
			}
			if e := writeJSON(filepath.Join(a.Config, j.Operation.Server.ID, "databases", j.Operation.Database.ID+".json"), *j.Operation.PreviousDatabase); e != nil {
				t.Fatal(e)
			}
			client := mysqlBackupClient{query: func(string) (string, error) { t.Fatal("unpublished original context executed SQL"); return "", nil }, command: func(string, []string, io.Reader, io.Writer) error { t.Fatal("selected archive replay"); return nil }, maintenance: &mysqlMaintenancePrivilegeProjection{}}
			if e := runMySQLWholeRestoreLifecycleAt(t.Context(), fs, j.Operation, client, nil); e == nil {
				t.Fatal("unknown original context accepted")
			}
			entries, e := os.ReadDir(fs.Registry)
			if e != nil || len(entries) != 1 || entries[0].Name() != j.Restore.Plan.Request.AttemptID {
				t.Fatal("new candidate attempt created", e)
			}
		})
	}
}

func TestMySQLWholeLifecycleClosedDecisionIgnoresRetiredCandidateAndClient(t *testing.T) {
	fs, j, _ := wholeCandidateFixture(t)
	a := fs.Data.Authority
	if e := os.Remove(filepath.Join(fs.Data.Plans, j.Operation.JobID+".candidate.json")); e != nil {
		t.Fatal(e)
	}
	before, _ := os.ReadFile(filepath.Join(a.Overwrites, j.Operation.JobID+".json"))
	if e := reconcileMySQLWholeRestoreDataAt(t.Context(), fs, j.Operation); e != nil {
		t.Fatal("closed result tried to open a client or re-import", e)
	}
	after, _ := os.ReadFile(filepath.Join(a.Overwrites, j.Operation.JobID+".json"))
	if !reflect.DeepEqual(before, after) {
		t.Fatal("closed original rewritten")
	}
}

func TestMySQLWholeInstanceUseSurvivesFailedWorkerAndReleasesOnlyRetired(t *testing.T) {
	for _, kind := range []string{"failed-attention", "orphan-administrator", "same-original", "other-instance", "retired-pending", "retired-later-revision", "retired-receipt-tamper", "corrupt-job"} {
		t.Run(kind, func(t *testing.T) {
			fs, op, _, _, bootstrap, ownQuery := wholeRestoreFinishFixture(t, "completed", "quiescent")
			own, server := core.ID(), op.Server.ID
			switch kind {
			case "failed-attention":
				_ = writeJSON(filepath.Join(fs.Jobs, op.JobID+".json"), mysqlJob{Operation: op, Result: core.DatabaseResult{State: "failed", DatabaseStatus: "needs_attention"}})
			case "orphan-administrator":
				_ = os.Remove(filepath.Join(fs.Jobs, op.JobID+".json"))
			case "same-original":
				own = op.JobID
			case "other-instance":
				server = core.ID()
			case "retired-pending", "retired-later-revision", "retired-receipt-tamper":
				if e := finishMySQLWholeRestoreJobAt(t.Context(), fs, op, nil, func(c context.Context) (core.DatabaseResult, error) {
					return finishMySQLWholeRestoreAt(c, fs, op, bootstrap, ownQuery, func(context.Context, mysqlRestoreMaintenance) error { return nil })
				}); e != nil {
					t.Fatal(e)
				}
				if kind == "retired-later-revision" {
					later := op.Database
					later.Revision++
					later.LastJobID = core.ID()
					if e := writeJSON(filepath.Join(fs.Config, op.Server.ID, "databases", op.Database.ID+".json"), later); e != nil {
						t.Fatal(e)
					}
				}
				if kind == "retired-receipt-tamper" {
					var changed mysqlJob
					if e := mysqlMaintenancePrivateJSON(fs.Jobs, op.JobID+".json", 2<<20, &changed); e != nil {
						t.Fatal(e)
					}
					changed.Result.RestoreCleanup.DataBinding = core.Hash("other closure")
					if e := writeJSON(filepath.Join(fs.Jobs, op.JobID+".json"), changed); e != nil {
						t.Fatal(e)
					}
				}
			case "corrupt-job":
				_ = os.Remove(filepath.Join(fs.Guards, op.JobID+".administrator.json"))
				_ = os.WriteFile(filepath.Join(fs.Jobs, op.JobID+".json"), []byte(`{"operation":`), 0600)
			}
			e := checkMySQLWholeRestoreInstanceUseAt(t.Context(), fs, server, own)
			allowed := kind == "same-original" || kind == "other-instance" || kind == "retired-pending" || kind == "retired-later-revision"
			if (e == nil) != allowed {
				t.Fatal(kind, e)
			}
		})
	}
}
