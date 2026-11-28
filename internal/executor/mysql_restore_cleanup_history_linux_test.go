//go:build linux

package executor

import (
	"context"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"testing"
)

func TestMySQLWholeRetiredHistoryIgnoresLaterTargetAndRetainedArchives(t *testing.T) {
	for _, phase := range []string{"completed", "rolled_back", "preserved", "premaintenance"} {
		t.Run(phase, func(t *testing.T) {
			var fs mysqlMaintenanceAuthorityFS
			var op core.DatabaseOperation
			if phase == "premaintenance" {
				life, original, model := preMaintenanceFixture(t, "creating")
				fs, op = life.Data.Authority, original
				if _, e := closeMySQLWholePreMaintenanceAt(t.Context(), life, op, func(context.Context) error { return nil }, model.bootstrap, model.own); e != nil {
					t.Fatal(e)
				}
			} else {
				f, original, model := cleanupPendingAuthorityFixture(t, phase)
				fs, op = f, original
				if _, e := publishMySQLRestoreCleanupPendingAt(fs, op); e != nil {
					t.Fatal(e)
				}
				a, e := readMySQLMaintenanceClosedDataAt(fs, op)
				if e != nil {
					t.Fatal(e)
				}
				model.keepDrop = false
				if e = resumeMySQLMaintenanceAdminRetirementAt(t.Context(), fs.Guards, op.JobID, core.ID(), a.Decision, model.bootstrap, func(context.Context) error { return nil }); e != nil {
					t.Fatal(e)
				}
			}
			var job mysqlJob
			path := filepath.Join(fs.Jobs, op.JobID+".json")
			if e := mysqlMaintenancePrivateJSON(fs.Jobs, op.JobID+".json", 2<<20, &job); e != nil {
				t.Fatal(e)
			}
			before, _ := os.ReadFile(path)
			// These are later accepted state, not missing recovery evidence. No reader
			// of an immutable old completion may rescan or replace them.
			if e := os.RemoveAll(fs.Config); e != nil {
				t.Fatal(e)
			}
			if e := os.RemoveAll(fs.Backups); e != nil {
				t.Fatal(e)
			}
			result, closed, e := observeMySQLWholeRestoreRetiredHistoryAt(t.Context(), fs, op, job)
			if e != nil || !closed || result.DatabaseStatus != "ready" || result.RestoreCleanup.State != "completed" {
				t.Fatal("old receipt rescanned later target", result, closed, e)
			}
			if e = finishMySQLWholeRestoreJobAt(t.Context(), fs, op, nil, func(context.Context) (core.DatabaseResult, error) {
				t.Fatal("old timer relaunched closure or SQL")
				return core.DatabaseResult{}, nil
			}); e != nil {
				t.Fatal(e)
			}
			view, e := observeMySQLRestoreCleanupResultAt(t.Context(), fs, op)
			if e != nil || view.DatabaseStatus != "ready" || view.RestoreCleanup.State != "completed" {
				t.Fatal("historical GET required current revision", view, e)
			}
			after, _ := os.ReadFile(path)
			if string(after) != string(before) {
				t.Fatal("old history rewritten")
			}
		})
	}
}

func TestMySQLWholeRetiredHistoryRejectsIncompleteOrChangedOriginalProof(t *testing.T) {
	for _, kind := range []string{"not-retired", "missing-receipt", "different-receipt", "changed-guard", "changed-journal", "missing-journal", "changed-administrator", "different-operation"} {
		t.Run(kind, func(t *testing.T) {
			fs, op, model := cleanupPendingAuthorityFixture(t, "completed")
			if _, e := publishMySQLRestoreCleanupPendingAt(fs, op); e != nil {
				t.Fatal(e)
			}
			a, e := readMySQLMaintenanceClosedDataAt(fs, op)
			if e != nil {
				t.Fatal(e)
			}
			if kind != "not-retired" {
				model.keepDrop = false
				if e = resumeMySQLMaintenanceAdminRetirementAt(t.Context(), fs.Guards, op.JobID, core.ID(), a.Decision, model.bootstrap, func(context.Context) error { return nil }); e != nil {
					t.Fatal(e)
				}
			}
			var job mysqlJob
			path := filepath.Join(fs.Jobs, op.JobID+".json")
			if e = mysqlMaintenancePrivateJSON(fs.Jobs, op.JobID+".json", 2<<20, &job); e != nil {
				t.Fatal(e)
			}
			switch kind {
			case "missing-receipt":
				_ = os.Remove(filepath.Join(fs.Guards, op.JobID+".cleanup-pending.json"))
			case "different-receipt":
				job.Result.RestoreCleanup.ReceiptBinding = core.Hash("other")
			case "changed-guard":
				_ = os.WriteFile(filepath.Join(fs.Guards, op.JobID+".maintenance.json"), []byte("{}"), 0600)
			case "changed-journal":
				_ = os.WriteFile(filepath.Join(fs.Overwrites, op.JobID+".json"), []byte("{}"), 0600)
			case "missing-journal":
				_ = os.Remove(filepath.Join(fs.Overwrites, op.JobID+".json"))
			case "changed-administrator":
				_ = os.WriteFile(filepath.Join(fs.Guards, op.JobID+".administrator.json"), []byte("{}"), 0600)
			case "different-operation":
				op.Database.Revision++
			}
			before, _ := os.ReadFile(path)
			if _, closed, e := observeMySQLWholeRestoreRetiredHistoryAt(t.Context(), fs, op, job); closed || kind != "not-retired" && e == nil {
				t.Fatal("unproved old closure accepted", kind, closed, e)
			}
			if kind == "not-retired" {
				if e = os.RemoveAll(fs.Config); e != nil {
					t.Fatal(e)
				}
				if _, e = observeMySQLRestoreCleanupResultAt(t.Context(), fs, op); e == nil {
					t.Fatal("pending administrator bypassed current-target verification")
				}
			}
			after, _ := os.ReadFile(path)
			if string(after) != string(before) {
				t.Fatal("rejected proof rewrote history")
			}
		})
	}
}
