//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

func cleanupPendingAuthorityFixture(t *testing.T, phase string) (mysqlMaintenanceAuthorityFS, core.DatabaseOperation, *maintenanceAdminModel) {
	return cleanupPendingAuthorityFixtureWithRuntime(t, phase, nil)
}

func cleanupPendingAuthorityFixtureWithRuntime(t *testing.T, phase string, rt *core.DatabaseRestoreRuntime) (mysqlMaintenanceAuthorityFS, core.DatabaseOperation, *maintenanceAdminModel) {
	return cleanupPendingAuthorityFixtureWithJournal(t, phase, rt, nil)
}

func cleanupPendingAuthorityFixtureWithJournal(t *testing.T, phase string, rt *core.DatabaseRestoreRuntime, afterJournal func(mysqlMaintenanceAuthorityFS, *mysqlOverwriteJournal)) (mysqlMaintenanceAuthorityFS, core.DatabaseOperation, *maintenanceAdminModel) {
	t.Helper()
	storedPhase := phase
	if phase == "preserved" {
		storedPhase = "rolled_back"
	}
	fs, j := maintenanceAuthorityFixtureWithRuntime(t, storedPhase, rt)
	op := j.Operation
	c := *op.Restore
	c.Format = 2
	c.DisconnectInstanceClients, c.LockInstanceAccounts = true, true
	op.Restore = &c
	j.Operation = op
	j.Restore.Plan.Operation = op
	p := &j.Restore.Plan
	p.Format = 3
	p.CurrentTargetAuthorization = &mysqlRestoreAuthorization{Format: 1, Basis: mysqlRestoreAuthorizationBasis, ObservedAt: core.Now(), Mode: mysqlAuthorizationDependencyInventory, Roots: []core.DatabaseBackupDefiner{}, Nodes: 1, SHA256: core.Hash("fixture complete dependency authorization")}
	p.Request.Privileges = &mysqlRehearsalPrivilegeReference{Format: 1, ContextBinding: core.Hash("fixture context"), GraphSHA256: core.Hash("fixture graph"), Administrator: "pr_" + core.ID()[:24]}
	p.Binding = restoreRehearsalPlanBinding(*p)
	if !validOverwriteJournal(j) {
		t.Fatal("whole-instance closed-journal fixture invalid")
	}
	if e := writeJSON(filepath.Join(fs.Overwrites, op.JobID+".json"), j); e != nil {
		t.Fatal(e)
	}
	if phase == "preserved" {
		if e := os.Remove(filepath.Join(fs.Overwrites, op.JobID+".json")); e != nil {
			t.Fatal(e)
		}
	}
	if e := writeJSON(filepath.Join(fs.Jobs, op.JobID+".json"), mysqlJob{Operation: op, Result: core.DatabaseResult{State: "running"}}); e != nil {
		t.Fatal(e)
	}
	m := maintenanceAdminFixture(t)
	m.base, m.op = fs.Guards, op
	m.consent.JobID, m.consent.ServerID = op.JobID, op.Server.ID
	m.prepare()
	if e := ensureMySQLMaintenanceAdminSourceAt(context.Background(), m.base, op.JobID, m.bootstrap, m.own); e != nil {
		t.Fatal(e)
	}
	r := m.record()
	original := r.Original
	original.Actor = r.Administrator.User + "@localhost"
	original.Accounts = append(append([]mysqlMaintenanceAccount{}, original.Accounts...), mysqlMaintenanceAccount{Account: r.Administrator, Locked: "N", AuthSHA: r.ReadyAuthSHA})
	sort.Slice(original.Accounts, func(i, j int) bool {
		return mysqlAuthorizationLess(original.Accounts[i].Account, original.Accounts[j].Account)
	})
	g := mysqlRestoreMaintenance{Format: 1, Operation: op, Consent: m.consent, Administrator: r.Administrator, Original: original, CreatedAt: core.Now(), Phase: "prepared"}
	g.Binding = mysqlMaintenanceBinding(g)
	if e := saveMySQLRestoreMaintenanceAt(fs.Guards, g); e != nil {
		t.Fatal(e)
	}
	if afterJournal != nil {
		afterJournal(fs, &j)
	}
	a, e := readMySQLMaintenanceClosedDataAt(fs, op)
	if e != nil {
		t.Fatal(e)
	}
	g.Phase, g.Decision = "releasing", &a.Decision
	if e = saveMySQLRestoreMaintenanceAt(fs.Guards, g); e != nil {
		t.Fatal(e)
	}
	g.Phase = "released"
	if e = saveMySQLRestoreMaintenanceAt(fs.Guards, g); e != nil {
		t.Fatal(e)
	}
	m.keepDrop = true
	if e = retireMySQLMaintenanceAdminSourceAt(context.Background(), m.base, op.JobID, a.Decision, m.bootstrap, m.own); e == nil {
		t.Fatal("expected explicit model unknown DROP")
	}
	return fs, op, m
}

func TestMySQLRestoreCleanupPendingDurableDataBeforeOuterJob(t *testing.T) {
	for _, phase := range []string{"completed", "rolled_back", "preserved"} {
		t.Run(phase, func(t *testing.T) {
			fs, op, m := cleanupPendingAuthorityFixture(t, phase)
			r, e := publishMySQLRestoreCleanupPendingAt(fs, op)
			if e != nil {
				t.Fatal(e)
			}
			if r.State != core.DatabaseRestoreCleanupPending || r.DatabaseStatus != core.DatabaseRestoreCleanupPending || r.RestoreCleanup == nil {
				t.Fatal("falsely ready or missing closure")
			}
			a, e := readMySQLMaintenanceAuthorityAt(fs, op)
			if e != nil || a.CleanupBinding != r.RestoreCleanup.ReceiptBinding || a.Decision.Revision != r.RestoreCleanup.Revision {
				t.Fatal("original pending task cannot authorize cleanup", e)
			}
			paths := []string{filepath.Join(fs.Jobs, op.JobID+".json"), filepath.Join(fs.Guards, op.JobID+".cleanup-pending.json")}
			kept := map[string][]byte{}
			for _, p := range paths {
				kept[p], _ = os.ReadFile(p)
			}
			if _, e = publishMySQLRestoreCleanupPendingAt(fs, op); e != nil {
				t.Fatal(e)
			}
			for p, b := range kept {
				after, _ := os.ReadFile(p)
				if string(after) != string(b) {
					t.Fatal("same original decision rewritten")
				}
			}
			// Simulate the death window after the data/access receipt's atomic rename
			// and before the outer result. Only that exact immutable receipt is reused.
			job := mysqlJob{Operation: op, Result: core.DatabaseResult{State: "running"}}
			if e = writeJSON(paths[0], job); e != nil {
				t.Fatal(e)
			}
			again, e := publishMySQLRestoreCleanupPendingAt(fs, op)
			if e != nil || again.RestoreCleanup.ReceiptBinding != r.RestoreCleanup.ReceiptBinding {
				t.Fatal("receipt recreated after original publish window", e)
			}
			after, _ := os.ReadFile(paths[1])
			if string(after) != string(kept[paths[1]]) {
				t.Fatal("receipt timestamp refreshed")
			}
			view, e := observeMySQLRestoreCleanupResultAt(context.Background(), fs, op)
			if e != nil || view.State != core.DatabaseRestoreCleanupPending || view.RestoreCleanup.WorkerState != "not_dispatched" {
				t.Fatal("pending observed as success", e)
			}
			m.keepDrop = false
			if e = resumeMySQLMaintenanceAdminRetirementAt(context.Background(), fs.Guards, op.JobID, core.ID(), a.Decision, m.bootstrap, func(c context.Context) error { return fenceMySQLMaintenanceDispatch(c, op.JobID) }); e != nil {
				t.Fatal(e)
			}
			done, e := observeMySQLRestoreCleanupResultAt(context.Background(), fs, op)
			if e != nil || done.RestoreCleanup.State != "completed" || done.DatabaseStatus != "ready" {
				t.Fatal("retired original not closed", e)
			}
			want := "succeeded"
			if phase != "completed" {
				want = "failed"
			}
			if done.State != want || m.record().Secret != "" {
				t.Fatal("wrong original outcome or remaining secret")
			}
			// GET returns a verified view; it preserves the original pending history.
			stored, e := readMySQLMaintenancePendingAuthorityAt(fs, op, mysqlJob{Operation: op, Result: again})
			if e != nil || stored.JobState != core.DatabaseRestoreCleanupPending {
				t.Fatal(e)
			}
		})
	}
}

func TestMySQLRestoreCleanupPendingInitialWorkerNoSQLReplay(t *testing.T) {
	fs, op, _ := cleanupPendingAuthorityFixture(t, "completed")
	if _, e := publishMySQLRestoreCleanupPendingAt(fs, op); e != nil {
		t.Fatal(e)
	}
	program, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	submits := 0
	submit := func(context.Context, mysqlMaintenanceWorkController, mysqlMaintenanceWorkAttempt) error {
		submits++
		return errors.New("explicit fixture submission response unknown; no native process started")
	}
	first, e := startMySQLMaintenanceWorkerAt(context.Background(), fs, op.JobID, false, program, submit)
	if e != nil || submits != 1 {
		t.Fatal(e, submits)
	}
	again, e := startMySQLMaintenanceWorkerAt(context.Background(), fs, op.JobID, false, program, submit)
	if e != nil || again.WorkerID != first.WorkerID || submits != 1 {
		t.Fatal("unknown original worker resubmitted", e, submits)
	}
	view, e := observeMySQLRestoreCleanupResultAt(context.Background(), fs, op)
	if e != nil || view.State != core.DatabaseRestoreCleanupPending || view.RestoreCleanup.WorkerState != "dispatch_unconfirmed" {
		t.Fatal("unknown submission promoted to completion", e)
	}
}

func TestMySQLRestoreCleanupPendingRejectsDrift(t *testing.T) {
	for _, kind := range []string{"database-revision", "data-phase", "outer-state", "outer-reference", "guard-unreleased", "administrator-decision", "legacy-confirmation", "missing-receipt"} {
		t.Run(kind, func(t *testing.T) {
			fs, op, _ := cleanupPendingAuthorityFixture(t, "completed")
			if _, e := publishMySQLRestoreCleanupPendingAt(fs, op); e != nil {
				t.Fatal(e)
			}
			var job mysqlJob
			_ = mysqlMaintenancePrivateJSON(fs.Jobs, op.JobID+".json", 2<<20, &job)
			switch kind {
			case "database-revision":
				db := op.Database
				db.Revision++
				_ = writeJSON(filepath.Join(fs.Config, op.Server.ID, "databases", db.ID+".json"), db)
			case "data-phase":
				j, e := readOverwriteJournal(fs.Overwrites, op.JobID)
				if e != nil {
					t.Fatal(e)
				}
				j.Phase = "imported"
				_ = writeJSON(filepath.Join(fs.Overwrites, op.JobID+".json"), j)
			case "outer-state":
				job.Result.DatabaseStatus = "ready"
				_ = writeJSON(filepath.Join(fs.Jobs, op.JobID+".json"), job)
			case "outer-reference":
				job.Result.RestoreCleanup.ReceiptBinding = core.Hash("other")
				_ = writeJSON(filepath.Join(fs.Jobs, op.JobID+".json"), job)
			case "guard-unreleased":
				g, _ := readMySQLRestoreMaintenanceAt(fs.Guards, op.JobID)
				g.Phase = "releasing"
				_ = writeJSON(filepath.Join(fs.Guards, op.JobID+".maintenance.json"), g)
			case "administrator-decision":
				r, _ := readMySQLMaintenanceAdminAt(fs.Guards, op.JobID)
				r.Retirement.Decision.ImageSHA = core.Hash("other")
				_ = writeJSON(filepath.Join(fs.Guards, op.JobID+".administrator.json"), r)
			case "legacy-confirmation":
				op.Restore.Format = 1
				op.Restore.DisconnectInstanceClients, op.Restore.LockInstanceAccounts = false, false
			case "missing-receipt":
				_ = os.Remove(filepath.Join(fs.Guards, op.JobID+".cleanup-pending.json"))
			}
			if _, e := readMySQLMaintenanceAuthorityAt(fs, op); e == nil {
				t.Fatal("uncertain authority accepted", kind)
			}
		})
	}
}

func TestMySQLWholeRestoreRejectsUnboundInstalledProtocol(t *testing.T) {
	_, op, _ := cleanupPendingAuthorityFixture(t, "completed")
	raw, _ := json.Marshal(op)
	mux := http.NewServeMux()
	mysqlRoutes(mux)
	req := httptest.NewRequest("POST", "/v1/databases/jobs", strings.NewReader(string(raw)))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != 409 || !strings.Contains(w.Body.String(), "同一安装包") {
		t.Fatal("unimplemented whole restore entered SQL", w.Code, w.Body.String())
	}
	req = httptest.NewRequest("POST", "/v1/databases/jobs/"+op.JobID+"/restore-cleanup", strings.NewReader(`{"path":"/tmp/foreign"}`))
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	if w.Code != 400 {
		t.Fatal("cleanup route accepted arbitrary payload", w.Code)
	}
}
