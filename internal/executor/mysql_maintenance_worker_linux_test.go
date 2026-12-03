//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func maintenanceWorkFixture(t *testing.T) (*maintenanceAdminModel, mysqlMaintenanceAdminRecord, mysqlMaintenanceWorkController) {
	t.Helper()
	ctx := context.Background()
	m := maintenanceAdminFixture(t)
	m.prepare()
	if e := ensureMySQLMaintenanceAdminSourceAt(ctx, m.base, m.op.JobID, m.bootstrap, m.own); e != nil {
		t.Fatal(e)
	}
	m.keepDrop = true
	d := mysqlMaintenanceDecision{Outcome: "original_preserved", Revision: m.op.PreviousDatabase.Revision, ImageSHA: core.Hash("fixture preserved rows")}
	if e := retireMySQLMaintenanceAdminSourceAt(ctx, m.base, m.op.JobID, d, m.bootstrap, m.own); e == nil {
		t.Fatal("expected ambiguous component DROP")
	}
	r := m.record()
	a := mysqlMaintenanceWorkAttempt{ID: core.ID(), CreatedAt: core.Now(), Authority: core.Hash("fixture original authority")}
	if e := captureMySQLMaintenanceWorkBase(m.base, r, &a); e != nil {
		t.Fatal(e)
	}
	c := mysqlMaintenanceWorkController{Format: 1, JobID: r.Operation.JobID, AdminBinding: r.Binding, RetirementSHA: mysqlMaintenanceWorkRetirementSHA(r), Program: "/opt/panel/qa/executor", ProgramSHA: core.Hash("bound fixture program"), Attempts: []mysqlMaintenanceWorkAttempt{a}}
	if e := saveMySQLMaintenanceWorkAt(m.base, r, c); e != nil {
		t.Fatal(e)
	}
	return m, r, c
}

func TestMySQLMaintenanceWorkerImmutableController(t *testing.T) {
	for _, kind := range []string{"replace-program", "replace-history", "same-count", "append-two", "traversal", "bad-retirement"} {
		t.Run(kind, func(t *testing.T) {
			m, r, c := maintenanceWorkFixture(t)
			before, _ := os.ReadFile(filepath.Join(m.base, c.JobID+".administrator-worker.json"))
			a := c.Attempts[0]
			a.ID = core.ID()
			c.Attempts = append(c.Attempts, a)
			switch kind {
			case "replace-program":
				c.ProgramSHA = core.Hash("other")
			case "replace-history":
				c.Attempts[0].Authority = core.Hash("other")
			case "same-count":
				c.Attempts = c.Attempts[:1]
			case "append-two":
				a.ID = core.ID()
				c.Attempts = append(c.Attempts, a)
			case "traversal":
				c.Program = "/opt/panel/../executor"
			case "bad-retirement":
				c.RetirementSHA = core.Hash("other")
			}
			if e := saveMySQLMaintenanceWorkAt(m.base, r, c); e == nil {
				t.Fatal("accepted replaced history")
			}
			after, _ := os.ReadFile(filepath.Join(m.base, c.JobID+".administrator-worker.json"))
			if string(after) != string(before) {
				t.Fatal("rejection changed original")
			}
		})
	}
	t.Run("append-keeps-original-receipt-binding", func(t *testing.T) {
		m, r, c := maintenanceWorkFixture(t)
		first := c.Attempts[0]
		before := mysqlMaintenanceWorkInput(c, first)
		a := first
		a.ID = core.ID()
		c.Attempts = append(c.Attempts, a)
		if e := saveMySQLMaintenanceWorkAt(m.base, r, c); e != nil {
			t.Fatal(e)
		}
		if mysqlMaintenanceWorkInput(c, first) != before {
			t.Fatal("append invalidated original receipt")
		}
		if e := verifyMySQLMaintenanceWorkLeaseAt(context.Background(), m.base, r, c, first); e == nil {
			t.Fatal("late worker adopted next attempt")
		}
	})
}

func TestMySQLMaintenanceWorkerReceiptCannotReplay(t *testing.T) {
	m, _, c := maintenanceWorkFixture(t)
	a := c.Attempts[0]
	w := mysqlMaintenanceWorkReceipt{Format: 1, JobID: c.JobID, WorkerID: a.ID, InputSHA: mysqlMaintenanceWorkInput(c, a), State: "dispatching"}
	if e := saveMySQLMaintenanceWorkReceiptAt(m.base, c, a, w); e != nil {
		t.Fatal(e)
	}
	if e := saveMySQLMaintenanceWorkReceiptAt(m.base, c, a, w); e == nil {
		t.Fatal("dispatch replayed")
	}
	w.State, w.PID, w.StartTicks, w.Invocation, w.StartedAt = "running", 123, 456, core.ID(), core.Now()
	if e := saveMySQLMaintenanceWorkReceiptAt(m.base, c, a, w); e != nil {
		t.Fatal(e)
	}
	changed := w
	changed.PID++
	changed.State, changed.Error, changed.FinishedAt = "failed", "fixture interrupted", core.Now()
	if e := saveMySQLMaintenanceWorkReceiptAt(m.base, c, a, changed); e == nil {
		t.Fatal("foreign process adopted")
	}
	w.State, w.Error, w.FinishedAt = "failed", "fixture interrupted", core.Now()
	if e := saveMySQLMaintenanceWorkReceiptAt(m.base, c, a, w); e != nil {
		t.Fatal(e)
	}
	before, _ := os.ReadFile(filepath.Join(m.base, mysqlMaintenanceWorkReceiptName(c.JobID, a.ID)))
	w.State, w.Error, w.RetiredSHA, w.CleanupSHA = "succeeded", "", core.Hash("retired"), core.Hash("cleanup")
	if e := saveMySQLMaintenanceWorkReceiptAt(m.base, c, a, w); e == nil {
		t.Fatal("failed terminal overwritten")
	}
	after, _ := os.ReadFile(filepath.Join(m.base, mysqlMaintenanceWorkReceiptName(c.JobID, a.ID)))
	if string(before) != string(after) {
		t.Fatal("terminal changed")
	}
}

func TestMySQLMaintenanceWorkerLeaseJournalBoundary(t *testing.T) {
	for _, kind := range []string{"unchanged", "own-append", "own-phase", "foreign-append", "old-prefix", "same-count-bytes"} {
		t.Run(kind, func(t *testing.T) {
			m, r, c := maintenanceWorkFixture(t)
			a := c.Attempts[0]
			v, e := readMySQLMaintenanceCleanupAt(m.base, r)
			if e != nil {
				t.Fatal(e)
			}
			switch kind {
			case "own-append", "own-phase", "foreign-append", "old-prefix":
				next := mysqlMaintenanceCleanupAttempt{ID: a.CleanupID, Created: core.Now(), Phase: "intent", Sessions: []uint64{}}
				if kind == "foreign-append" {
					next.ID = core.ID()
				}
				v.Attempts = append(v.Attempts, next)
				if kind == "old-prefix" {
					v.Attempts[0].Created = "2001-01-01T00:00:00Z"
				}
				if kind == "own-phase" {
					v.Attempts[len(v.Attempts)-1].Phase = "draining"
				}
				if e = writeJSON(filepath.Join(m.base, c.JobID+".administrator-cleanup.json"), v); e != nil {
					t.Fatal(e)
				}
			case "same-count-bytes":
				raw, _ := json.MarshalIndent(v, "", "  ")
				if e = os.WriteFile(filepath.Join(m.base, c.JobID+".administrator-cleanup.json"), raw, 0600); e != nil {
					t.Fatal(e)
				}
			}
			e = verifyMySQLMaintenanceWorkLeaseAt(context.Background(), m.base, r, c, a)
			want := kind == "unchanged" || kind == "own-append" || kind == "own-phase"
			if (e == nil) != want {
				t.Fatal(kind, e)
			}
		})
	}
}

func TestMySQLMaintenanceWorkerAbsentBaselineAndReferences(t *testing.T) {
	m, r, c := maintenanceWorkFixture(t)
	// Existing worker and both selected/pre-overwrite archives remain referenced.
	refs, e := mysqlMaintenanceWorkerReferencesAt(context.Background(), m.base, m.op.Server.ReleaseID)
	if e != nil || len(refs) != 1 {
		t.Fatal(e, refs)
	}
	for _, id := range []string{m.op.Backup.ID, m.op.JobID} {
		b := core.DatabaseBackup{ID: id, DatabaseID: m.op.Database.ID, ServerID: m.op.Server.ID}
		if e := checkMySQLBackupAdminUseAt(context.Background(), m.base, b); e == nil {
			t.Fatal("pending administrator released archive")
		}
		if e := checkMySQLBackupMaintenanceWorkerUseAt(context.Background(), m.base, b); e == nil {
			t.Fatal("pending worker released archive")
		}
	}
	adminrefs, e := mysqlMaintenanceAdminReferencesAt(context.Background(), m.base, "")
	if e != nil || len(adminrefs) != 1 {
		t.Fatal("upgrade all-release check ignored administrator", e)
	}
	if e = os.Remove(filepath.Join(m.base, c.JobID+".administrator-cleanup.json")); e != nil {
		t.Fatal(e)
	}
	a := mysqlMaintenanceWorkAttempt{ID: core.ID(), CreatedAt: core.Now(), Authority: core.Hash("authority")}
	if e = captureMySQLMaintenanceWorkBase(m.base, r, &a); e != nil {
		t.Fatal(e)
	}
	if !a.BaseMissing || a.CleanupID != core.Hash(r.Binding + "initial cleanup")[:32] || a.BaseCount != 0 {
		t.Fatal("missing journal guessed a retry")
	}
	c.Attempts = append(c.Attempts, a)
	if e = saveMySQLMaintenanceWorkAt(m.base, r, c); e != nil {
		t.Fatal(e)
	}
	if e = verifyMySQLMaintenanceWorkLeaseAt(context.Background(), m.base, r, c, a); e != nil {
		t.Fatal(e)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if !errors.Is(verifyMySQLMaintenanceWorkLeaseAt(canceled, m.base, r, c, a), context.Canceled) {
		t.Fatal("ignored cancellation")
	}
}

func TestMySQLMaintenanceWorkerLockAndFixedSandbox(t *testing.T) {
	m, _, c := maintenanceWorkFixture(t)
	f, e := mysqlMaintenanceWorkLockAt(m.base, c.JobID)
	if e != nil {
		t.Fatal(e)
	}
	if other, e := mysqlMaintenanceWorkLockAt(m.base, c.JobID); e == nil {
		other.Close()
		t.Fatal("two controllers acquired original lock")
	}
	f.Close()
	f, e = mysqlMaintenanceWorkLockAt(m.base, c.JobID)
	if e != nil {
		t.Fatal(e)
	}
	f.Close()
	unit := mysqlMaintenanceWorkerUnit(c.JobID, c.Attempts[0].ID)
	j, w, ok := parseMySQLMaintenanceWorkerUnit(unit)
	if !ok || j != c.JobID || w != c.Attempts[0].ID {
		t.Fatal("unit identity lost")
	}
	for _, bad := range []string{"../" + unit, unit + ".service", strings.Replace(unit, "maintenance", "cleanup", 1)} {
		if _, _, ok := parseMySQLMaintenanceWorkerUnit(bad); ok {
			t.Fatal("foreign unit accepted")
		}
	}
	p := mysqlMaintenanceWorkerProperties(mysqlRestoreMaintenanceGuards)
	for _, want := range []string{"CapabilityBoundingSet=", "AmbientCapabilities=", "NoNewPrivileges=yes", "PrivateNetwork=yes", "MemoryMax=192M", "MemorySwapMax=0", "NoExecPaths=" + mysqlRestoreMaintenanceGuards} {
		found := false
		for _, s := range p {
			found = found || s == want
		}
		if !found {
			t.Fatal(want)
		}
	}
}

func TestMySQLMaintenanceWorkerManagedPrivateLeaf(t *testing.T) {
	for _, kind := range []string{"root750-parent", "linked-parent", "writable-parent", "nonprivate-leaf"} {
		t.Run(kind, func(t *testing.T) {
			parent := filepath.Join(privateFixtureDir(t), "state")
			if e := os.Mkdir(parent, 0750); e != nil {
				t.Fatal(e)
			}
			if e := os.Chmod(parent, 0750); e != nil {
				t.Fatal(e)
			}
			base := filepath.Join(parent, "guards")
			switch kind {
			case "linked-parent":
				link := parent + "-link"
				if e := os.Symlink(parent, link); e != nil {
					t.Fatal(e)
				}
				base = filepath.Join(link, "guards")
			case "writable-parent":
				if e := os.Chmod(parent, 0770); e != nil {
					t.Fatal(e)
				}
			case "nonprivate-leaf":
				if e := os.Mkdir(base, 0750); e != nil {
					t.Fatal(e)
				}
				if e := os.Chmod(base, 0750); e != nil {
					t.Fatal(e)
				}
			}
			e := ensureMySQLMaintenanceManagedDirectoryAt(base)
			if kind == "root750-parent" {
				if e != nil {
					t.Fatal(e)
				}
				st, _ := os.Lstat(parent)
				leaf, _ := os.Lstat(base)
				if st.Mode().Perm() != 0750 || leaf.Mode().Perm() != 0700 {
					t.Fatal("installation parent chmod or nonprivate leaf")
				}
			} else if e == nil {
				t.Fatal("unsafe existing path accepted")
			}
		})
	}
}
