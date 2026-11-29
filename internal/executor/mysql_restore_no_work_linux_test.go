//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func wholeNoWorkFixture(t *testing.T) (mysqlWholeRestoreLifecycleFS, core.DatabaseOperation) {
	return wholeNoWorkFixtureWithRuntime(t, nil)
}

func wholeNoWorkFixtureWithRuntime(t *testing.T, rt *core.DatabaseRestoreRuntime) (mysqlWholeRestoreLifecycleFS, core.DatabaseOperation) {
	t.Helper()
	a, j := maintenanceAuthorityFixtureWithRuntime(t, "rolled_back", rt)
	op := j.Operation
	c := *op.Restore
	c.Format = 2
	c.DisconnectInstanceClients = true
	c.LockInstanceAccounts = true
	op.Restore = &c
	if !validDatabaseRestoreOperation(op) {
		t.Fatal("invalid no-work fixture operation")
	}
	for _, name := range []string{filepath.Join(a.Overwrites, op.JobID+".json"), filepath.Join(a.Backups, op.Server.ID, op.JobID+".json"), filepath.Join(a.Backups, op.Server.ID, op.JobID+".sql")} {
		if e := os.Remove(name); e != nil {
			t.Fatal(e)
		}
	}
	job := mysqlJob{Operation: op, Result: core.DatabaseResult{State: "failed", DatabaseStatus: "needs_attention", Error: "original dispatch interrupted", Steps: []core.Step{{Time: core.Now(), Message: "original operation retained"}}}}
	if e := writeJSON(filepath.Join(a.Jobs, op.JobID+".json"), job); e != nil {
		t.Fatal(e)
	}
	return mysqlWholeRestoreLifecycleFS{Data: mysqlWholeRestoreDataFS{Authority: a, Plans: privateFixtureDir(t), Environments: privateFixtureDir(t)}, Registry: privateFixtureDir(t)}, op
}
func noWorkProofPath(fs mysqlWholeRestoreLifecycleFS, op core.DatabaseOperation) string {
	return filepath.Join(fs.Data.Authority.Guards, op.JobID+".no-work.json")
}

func TestMySQLWholeNoWorkFencedClosureAndOriginalFailure(t *testing.T) {
	fs, op := wholeNoWorkFixture(t)
	a := fs.Data.Authority
	calls := 0
	before, _ := os.ReadFile(filepath.Join(a.Config, op.Server.ID, "databases", op.Database.ID+".json"))
	if e := closeMySQLWholeNoWorkAt(t.Context(), fs, op, func(context.Context) error { calls++; return nil }); e != nil || calls != 2 {
		t.Fatal(e, calls)
	}
	view, e := observeMySQLWholeNoWorkAt(a, op)
	if e != nil || core.ValidateDatabaseRestoreNoWork(op, view) != nil || view.RestoreNoWork == nil {
		t.Fatal("missing original proof", e)
	}
	if view.Error[:len("original dispatch interrupted")] != "original dispatch interrupted" {
		t.Fatal("original failure lost")
	}
	after, _ := os.ReadFile(filepath.Join(a.Config, op.Server.ID, "databases", op.Database.ID+".json"))
	if !reflect.DeepEqual(before, after) {
		t.Fatal("no-work changed original database manifest")
	}
	if e = checkMySQLWholeRestoreInstanceUseAt(t.Context(), a, op.Server.ID, core.ID()); e != nil {
		t.Fatal("proved no-work did not release reservation", e)
	}
}

func TestMySQLWholeNoWorkRejectsAnyPartialOrUnsafeState(t *testing.T) {
	for _, kind := range []string{"administrator", "maintenance", "overwrite", "plan", "candidate", "capture-intent", "before-sql", "before-metadata", "dangling-admin", "unsafe-parent", "own-private-record", "unknown-private-directory", "admission-link", "changed-revision", "legacy-confirmation"} {
		t.Run(kind, func(t *testing.T) {
			fs, op := wholeNoWorkFixture(t)
			a := fs.Data.Authority
			var path string
			switch kind {
			case "administrator":
				path = filepath.Join(a.Guards, op.JobID+".administrator.json")
			case "maintenance":
				path = filepath.Join(a.Guards, op.JobID+".maintenance.json")
			case "overwrite":
				path = filepath.Join(a.Overwrites, op.JobID+".json")
			case "plan":
				path = filepath.Join(fs.Data.Plans, op.JobID+".json")
			case "candidate":
				path = filepath.Join(fs.Data.Plans, op.JobID+".candidate.json")
			case "capture-intent":
				path = filepath.Join(fs.Data.Plans, op.JobID+".capture-intent.json")
			case "before-sql":
				path = filepath.Join(a.Backups, op.Server.ID, op.JobID+".sql")
			case "before-metadata":
				path = filepath.Join(a.Backups, op.Server.ID, op.JobID+".json")
			case "dangling-admin":
				_ = os.Symlink(filepath.Join(privateFixtureDir(t), "absent"), filepath.Join(a.Guards, op.JobID+".administrator.json"))
			case "unsafe-parent":
				_ = os.Chmod(fs.Data.Plans, 0777)
			case "own-private-record":
				req := mysqlRehearsalRequest{JobID: op.JobID, AttemptID: core.ID(), Server: op.Server, Database: op.Database, Backup: op.Backup}
				dir := filepath.Join(fs.Registry, req.AttemptID)
				_ = os.Mkdir(dir, 0700)
				r := mysqlRehearsalRecord{Format: 1, Request: req, Binding: mysqlRehearsalBinding(req), BinarySHA256: core.Hash("fixture program"), CredentialSHA256: core.Hash("fixture credential"), Phase: "stopped"}
				_ = writeJSON(filepath.Join(dir, "record.json"), r)
			case "unknown-private-directory":
				_ = os.Mkdir(filepath.Join(fs.Registry, core.ID()), 0700)
			case "admission-link":
				_ = os.Symlink(filepath.Join(privateFixtureDir(t), "absent"), filepath.Join(fs.Registry, "admission.lock"))
			case "changed-revision":
				d := *op.PreviousDatabase
				d.Revision++
				_ = writeJSON(filepath.Join(a.Config, op.Server.ID, "databases", op.Database.ID+".json"), d)
			case "legacy-confirmation":
				c := *op.Restore
				c.Format = 1
				c.DisconnectInstanceClients = false
				c.LockInstanceAccounts = false
				op.Restore = &c
			}
			if path != "" {
				if e := os.WriteFile(path, []byte("incomplete original state"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			original, _ := os.ReadFile(filepath.Join(a.Jobs, op.JobID+".json"))
			if e := closeMySQLWholeNoWorkAt(t.Context(), fs, op, func(context.Context) error { return nil }); e == nil {
				t.Fatal("partial/unsafe state became ready", kind)
			}
			if _, e := os.Lstat(noWorkProofPath(fs, op)); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("refusal published proof")
			}
			after, _ := os.ReadFile(filepath.Join(a.Jobs, op.JobID+".json"))
			if !reflect.DeepEqual(original, after) {
				t.Fatal("refusal changed original result")
			}
		})
	}
}

func TestMySQLWholeNoWorkFencesBothWindows(t *testing.T) {
	for _, kind := range []string{"live-first", "live-second", "state-appeared", "revision-appeared"} {
		t.Run(kind, func(t *testing.T) {
			fs, op := wholeNoWorkFixture(t)
			calls := 0
			fence := func(context.Context) error {
				calls++
				if kind == "live-first" || kind == "live-second" && calls == 2 {
					return errors.New("original producer/cgroup still live")
				}
				if calls == 2 && kind == "state-appeared" {
					_ = os.WriteFile(filepath.Join(fs.Data.Plans, op.JobID+".capture-intent.json"), []byte("partial"), 0600)
				}
				if calls == 2 && kind == "revision-appeared" {
					d := *op.PreviousDatabase
					d.Revision++
					_ = writeJSON(filepath.Join(fs.Data.Authority.Config, op.Server.ID, "databases", op.Database.ID+".json"), d)
				}
				return nil
			}
			if e := closeMySQLWholeNoWorkAt(t.Context(), fs, op, fence); e == nil {
				t.Fatal("moving/live producer became ready")
			}
			if _, e := os.Lstat(noWorkProofPath(fs, op)); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("raced proof published")
			}
		})
	}
}

func TestMySQLWholeNoWorkReceiptFirstAndLateWorkerDoNotRescan(t *testing.T) {
	fs, op := wholeNoWorkFixture(t)
	a := fs.Data.Authority
	if e := closeMySQLWholeNoWorkAt(t.Context(), fs, op, func(context.Context) error { return nil }); e != nil {
		t.Fatal(e)
	}
	proof, _ := os.ReadFile(noWorkProofPath(fs, op))
	var job mysqlJob
	_ = mysqlMaintenancePrivateJSON(a.Jobs, op.JobID+".json", 2<<20, &job)
	originalResult := job.Result
	// Simulate death after receipt rename, before publishing the outer result.
	job.Result = core.DatabaseResult{State: "running", Steps: originalResult.Steps}
	_ = writeJSON(filepath.Join(a.Jobs, op.JobID+".json"), job)
	rawBefore, _ := os.ReadFile(filepath.Join(a.Jobs, op.JobID+".json"))
	view, e := observeMySQLWholeNoWorkAt(a, op)
	if e != nil || !reflect.DeepEqual(view, originalResult) {
		t.Fatal("receipt-first observation", e)
	}
	rawAfter, _ := os.ReadFile(filepath.Join(a.Jobs, op.JobID+".json"))
	if !reflect.DeepEqual(rawBefore, rawAfter) {
		t.Fatal("GET mutated original")
	}
	if e = publishMySQLWholeNoWorkAt(a, op); e != nil {
		t.Fatal(e)
	}
	later := op.Database
	later.Revision++
	later.LastJobID = core.ID()
	_ = writeJSON(filepath.Join(a.Config, op.Server.ID, "databases", op.Database.ID+".json"), later)
	if e = closeMySQLWholeNoWorkAt(t.Context(), fs, op, func(context.Context) error { t.Fatal("closed original rescanned later process/data"); return nil }); e != nil {
		t.Fatal(e)
	}
	if e = finishMySQLWholeRestoreJobAt(t.Context(), a, op, errors.New("old producer failure"), func(context.Context) (core.DatabaseResult, error) {
		t.Fatal("late finalizer reopened original")
		return core.DatabaseResult{}, nil
	}); e != nil {
		t.Fatal(e)
	}
	if e = checkMySQLWholeRestoreInstanceUseAt(t.Context(), a, op.Server.ID, core.ID()); e != nil {
		t.Fatal("old no-work blocked later revision", e)
	}
	final, _ := os.ReadFile(noWorkProofPath(fs, op))
	if !reflect.DeepEqual(proof, final) {
		t.Fatal("original proof refreshed")
	}
}

func TestMySQLWholeNoWorkRejectsChangedProofOrOuterResult(t *testing.T) {
	for _, kind := range []string{"proof-byte", "job-payload", "mixed-cleanup", "outer-success", "result-byte"} {
		t.Run(kind, func(t *testing.T) {
			fs, op := wholeNoWorkFixture(t)
			a := fs.Data.Authority
			if e := closeMySQLWholeNoWorkAt(t.Context(), fs, op, func(context.Context) error { return nil }); e != nil {
				t.Fatal(e)
			}
			var job mysqlJob
			_ = mysqlMaintenancePrivateJSON(a.Jobs, op.JobID+".json", 2<<20, &job)
			switch kind {
			case "proof-byte":
				var p mysqlWholeRestoreNoWork
				raw, _ := os.ReadFile(noWorkProofPath(fs, op))
				_ = json.Unmarshal(raw, &p)
				p.OriginalError = "changed"
				_ = writeJSON(noWorkProofPath(fs, op), p)
			case "job-payload":
				job.Operation.Server.Port++
			case "mixed-cleanup":
				job.Result.RestoreCleanup = &core.DatabaseRestoreCleanup{}
			case "outer-success":
				job.Result.State = "succeeded"
			case "result-byte":
				job.Result.Error = "changed original result"
			}
			if kind != "proof-byte" {
				_ = writeJSON(filepath.Join(a.Jobs, op.JobID+".json"), job)
			}
			if _, e := observeMySQLWholeNoWorkAt(a, op); e == nil {
				t.Fatal("changed proof or result accepted")
			}
		})
	}
}

func TestMySQLWholeNoWorkRealEmptyDispatchFence(t *testing.T) {
	if os.Getenv("PANEL_M440_NO_WORK_REAL_FENCE") != "1" {
		t.Skip("explicit owned Debian empty canonical dispatch/cgroup check")
	}
	fs, op := wholeNoWorkFixture(t)
	calls := 0
	if e := closeMySQLWholeNoWorkAt(t.Context(), fs, op, func(c context.Context) error { calls++; return fenceMySQLMaintenanceDispatch(c, op.JobID) }); e != nil || calls != 2 {
		t.Fatal("actual empty dispatch fence", e, calls)
	}
}

func TestMySQLWholePreparationExistingGuardUsesOriginalAccessClosure(t *testing.T) {
	for _, kind := range []string{"guarded-preserved", "live-producer", "closed-later-revision"} {
		t.Run(kind, func(t *testing.T) {
			a, op, _, _, bootstrap, own := wholeRestoreFinishFixture(t, "preserved", "quiescent")
			fs := mysqlWholeRestoreLifecycleFS{Data: mysqlWholeRestoreDataFS{Authority: a, Plans: privateFixtureDir(t), Environments: privateFixtureDir(t)}, Registry: privateFixtureDir(t)}
			calls := 0
			fence := func(context.Context) error {
				calls++
				if kind == "live-producer" {
					return errors.New("original producer is live")
				}
				return nil
			}
			closeOriginal := func(c context.Context) (core.DatabaseResult, error) {
				if kind == "live-producer" {
					t.Fatal("live producer ran access recovery")
				}
				return finishMySQLWholeRestoreAt(c, a, op, bootstrap, own, func(context.Context, mysqlRestoreMaintenance) error { return nil })
			}
			e := recoverMySQLWholePreparationAt(t.Context(), fs, op, fence, closeOriginal)
			if kind == "live-producer" {
				if e == nil {
					t.Fatal("live producer closed")
				}
				return
			}
			if e != nil || calls != 1 {
				t.Fatal("guarded original closure", e, calls)
			}
			if _, e = os.Lstat(noWorkProofPath(fs, op)); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("real maintenance was relabeled no-work")
			}
			var job mysqlJob
			_ = mysqlMaintenancePrivateJSON(a.Jobs, op.JobID+".json", 2<<20, &job)
			if job.Result.State != core.DatabaseRestoreCleanupPending || job.Result.RestoreNoWork != nil {
				t.Fatal("guarded closure lost typed cleanup")
			}
			if kind == "closed-later-revision" {
				d := op.Database
				d.Revision++
				_ = writeJSON(filepath.Join(a.Config, op.Server.ID, "databases", op.Database.ID+".json"), d)
				if e = recoverMySQLWholePreparationAt(t.Context(), fs, op, func(context.Context) error { t.Fatal("closed original re-fenced"); return nil }, func(context.Context) (core.DatabaseResult, error) {
					t.Fatal("closed original reopened source")
					return core.DatabaseResult{}, nil
				}); e != nil {
					t.Fatal(e)
				}
			}
		})
	}
}

func TestMySQLWholePreparationCreatesOnlyMissingPrivateInstanceLock(t *testing.T) {
	for _, kind := range []string{"missing", "existing", "linked", "foreign-mode"} {
		t.Run(kind, func(t *testing.T) {
			fs, op := wholeNoWorkFixture(t)
			a := fs.Data.Authority
			name := filepath.Join(a.Jobs, op.Server.ID+".lock")
			if kind == "missing" {
				_ = os.Remove(name)
			}
			var target string
			if kind == "linked" {
				_ = os.Remove(name)
				target = filepath.Join(privateFixtureDir(t), "foreign")
				_ = os.WriteFile(target, []byte("keep foreign bytes"), 0600)
				_ = os.Symlink(target, name)
			}
			if kind == "foreign-mode" {
				_ = os.Chmod(name, 0644)
			}
			release, e := lockMySQLWholePreparationAt(a, op.Server.ID)
			if kind == "linked" || kind == "foreign-mode" {
				if e == nil {
					release()
					t.Fatal("unsafe lock adopted")
				}
				if target != "" {
					raw, _ := os.ReadFile(target)
					if string(raw) != "keep foreign bytes" {
						t.Fatal("foreign lock target changed")
					}
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			if second, e := lockMySQLWholePreparationAt(a, op.Server.ID); e == nil {
				second()
				release()
				t.Fatal("active original instance lock bypassed")
			}
			release()
			info, e := os.Lstat(name)
			if e != nil || privateBackupEntry(info, false) != nil {
				t.Fatal("missing lock not safely created", e)
			}
		})
	}
}

func TestMySQLWholePreparationTimerDefersOnlyAnOccupiedInstance(t *testing.T) {
	fs, op := wholeNoWorkFixture(t)
	authority := fs.Data.Authority
	job := filepath.Join(authority.Jobs, op.JobID+".json")
	original, err := os.ReadFile(job)
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := lockMySQLWholePreparationAt(authority, op.Server.ID)
	if err != nil {
		t.Fatal(err)
	}
	fenceCalls := 0
	fence := func(context.Context) error {
		fenceCalls++
		return nil
	}
	err = recoverIdleMySQLWholePreparationAt(t.Context(), fs, op, fence, nil)
	unlock()
	if err != nil || fenceCalls != 0 {
		t.Fatalf("timer interfered with active restore: %v, %d calls", err, fenceCalls)
	}
	if data, err := os.ReadFile(job); err != nil || string(data) != string(original) {
		t.Fatalf("active restore result changed: %v", err)
	}
	if _, err := os.Lstat(noWorkProofPath(fs, op)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("active restore acquired a no-work proof: %v", err)
	}
	lock := filepath.Join(authority.Jobs, op.Server.ID+".lock")
	if err := os.Chmod(lock, 0644); err != nil {
		t.Fatal(err)
	}
	if err := recoverIdleMySQLWholePreparationAt(t.Context(), fs, op, fence, nil); err == nil || fenceCalls != 0 {
		t.Fatalf("timer accepted an unsafe lock: %v, %d calls", err, fenceCalls)
	}
	if err := os.Chmod(lock, 0600); err != nil {
		t.Fatal(err)
	}
	if err := recoverIdleMySQLWholePreparationAt(t.Context(), fs, op, fence, nil); err != nil || fenceCalls != 2 {
		t.Fatalf("next tick did not fence and reconcile the idle restore: %v, %d calls", err, fenceCalls)
	}
	if _, err := readMySQLWholeNoWorkAt(authority, op); err != nil {
		t.Fatalf("next tick did not preserve a verified result: %v", err)
	}
}
