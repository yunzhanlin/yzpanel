//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func preMaintenanceFixture(t *testing.T, phase string) (mysqlWholeRestoreLifecycleFS, core.DatabaseOperation, *maintenanceAdminModel) {
	t.Helper()
	fs, op := wholeNoWorkFixture(t)
	m := maintenanceAdminFixture(t)
	m.base, m.op = fs.Data.Authority.Guards, op
	m.consent.JobID, m.consent.ServerID = op.JobID, op.Server.ID
	m.prepare()
	if phase != "prepared" {
		r := m.record()
		r.Phase = "creating"
		if e := saveMySQLMaintenanceAdminAt(m.base, r); e != nil {
			t.Fatal(e)
		}
		m.present, m.createCount = true, 1
		if phase == "ready" {
			m.fullGrants = true
			if e := ensureMySQLMaintenanceAdminSourceAt(t.Context(), m.base, op.JobID, m.bootstrap, m.own); e != nil {
				t.Fatal(e)
			}
		}
	}
	return fs, op, m
}

func TestMySQLPreMaintenanceClosureWithoutFabricatedGuard(t *testing.T) {
	for _, phase := range []string{"prepared", "creating", "ready"} {
		t.Run(phase, func(t *testing.T) {
			fs, op, m := preMaintenanceFixture(t, phase)
			manifest := filepath.Join(fs.Data.Authority.Config, op.Server.ID, "databases", op.Database.ID+".json")
			before, _ := os.ReadFile(manifest)
			calls := 0
			result, e := closeMySQLWholePreMaintenanceAt(t.Context(), fs, op, func(context.Context) error { calls++; return nil }, m.bootstrap, m.own)
			if e != nil {
				t.Fatal(e)
			}
			c := result.RestoreCleanup
			if calls != 3 || c == nil || c.Format != 2 || c.MaintenanceBinding != "" || c.MaintenanceState != "not_started" || !validMySQLPrivilegeSHA(c.PreparationBinding) || core.ValidateDatabaseRestoreCleanup(op, result) != nil || result.State != core.DatabaseRestoreCleanupPending || m.record().Phase != "retired" || m.present || m.record().Secret != "" {
				t.Fatal("untruthful closure", result, calls)
			}
			if _, e = readMySQLRestoreMaintenanceAt(m.base, op.JobID); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("fabricated maintenance guard", e)
			}
			if _, e = readMySQLWholeNoWorkAt(fs.Data.Authority, op); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("misclassified no SQL", e)
			}
			paths := []string{manifest, filepath.Join(m.base, op.JobID+".administrator.json"), filepath.Join(m.base, op.JobID+".preparation-closed.json"), filepath.Join(m.base, op.JobID+".cleanup-pending.json"), filepath.Join(fs.Data.Authority.Jobs, op.JobID+".json")}
			kept := map[string][]byte{}
			for _, p := range paths {
				kept[p], _ = os.ReadFile(p)
			}
			query := func(context.Context, string) (string, error) {
				t.Fatal("closed original relaunched client")
				return "", nil
			}
			if _, e = closeMySQLWholePreMaintenanceAt(t.Context(), fs, op, func(context.Context) error { t.Fatal("closed original re-fenced"); return nil }, query, query); e != nil {
				t.Fatal(e)
			}
			for p, b := range kept {
				after, _ := os.ReadFile(p)
				if !reflect.DeepEqual(b, after) {
					t.Fatal("closed original rewritten", p)
				}
			}
			after, _ := os.ReadFile(manifest)
			if !reflect.DeepEqual(before, after) {
				t.Fatal("database changed")
			}
			if _, e = readMySQLMaintenanceAuthorityAt(fs.Data.Authority, op); e != nil {
				t.Fatal("independent cleanup cannot read same authority", e)
			}
			if e = checkMySQLWholeRestoreInstanceUseAt(t.Context(), fs.Data.Authority, op.Server.ID, core.ID()); e != nil {
				t.Fatal("retired original retained reservation", e)
			}
			// An accepted later revision does not invalidate the original immutable
			// closure or give its delayed worker permission to overwrite it.
			d := op.Database
			d.Revision++
			if e = writeJSON(manifest, d); e != nil {
				t.Fatal(e)
			}
			var job mysqlJob
			if e = mysqlMaintenancePrivateJSON(fs.Data.Authority.Jobs, op.JobID+".json", 2<<20, &job); e != nil {
				t.Fatal(e)
			}
			if e = verifyMySQLWholeRestoreReservationReleasedAt(fs.Data.Authority, job); e != nil {
				t.Fatal("old released proof re-read current revision", e)
			}
		})
	}
}

func TestMySQLPreMaintenanceUnknownDropUsesOriginalIndependentRetirement(t *testing.T) {
	fs, op, m := preMaintenanceFixture(t, "creating")
	m.keepDrop = true
	result, e := closeMySQLWholePreMaintenanceAt(t.Context(), fs, op, func(context.Context) error { return nil }, m.bootstrap, m.own)
	if e == nil || result.RestoreCleanup == nil || m.record().Phase != "dropping" || !m.present || m.dropCount != 1 {
		t.Fatal("unknown DROP not retained", e, result)
	}
	proof, _ := os.ReadFile(filepath.Join(m.base, op.JobID+".preparation-closed.json"))
	query := func(context.Context, string) (string, error) {
		t.Fatal("unknown DROP replayed by closure")
		return "", nil
	}
	if _, e = closeMySQLWholePreMaintenanceAt(t.Context(), fs, op, func(context.Context) error { return nil }, query, query); e != nil {
		t.Fatal(e)
	}
	if e = checkMySQLWholeRestoreInstanceUseAt(t.Context(), fs.Data.Authority, op.Server.ID, core.ID()); e == nil {
		t.Fatal("live original administrator released reservation")
	}
	a, e := readMySQLMaintenanceAuthorityAt(fs.Data.Authority, op)
	if e != nil {
		t.Fatal("pending authority", e)
	}
	if a.CleanupBinding != result.RestoreCleanup.ReceiptBinding || a.Journal != nil {
		t.Fatal("independent worker has different authority")
	}
	m.keepDrop = false
	fences := 0
	if e = resumeMySQLMaintenanceAdminRetirementAt(t.Context(), m.base, op.JobID, core.ID(), a.Decision, m.bootstrap, func(context.Context) error { fences++; return nil }); e != nil {
		t.Fatal(e)
	}
	if m.present || m.record().Phase != "retired" || m.dropCount != 2 || fences == 0 {
		t.Fatal("explicit original retirement did not complete")
	}
	after, _ := os.ReadFile(filepath.Join(m.base, op.JobID+".preparation-closed.json"))
	if !reflect.DeepEqual(proof, after) {
		t.Fatal("proof refreshed")
	}
	if e = checkMySQLWholeRestoreInstanceUseAt(t.Context(), fs.Data.Authority, op.Server.ID, core.ID()); e != nil {
		t.Fatal(e)
	}
}

func TestMySQLPreMaintenanceProofPublicationWindowAndFences(t *testing.T) {
	for _, kind := range []string{"first-fence", "second-fence", "retirement-fence", "source-drift", "unknown-state", "plan", "overwrite", "foreign-account", "before-archive", "proof-corrupt"} {
		t.Run(kind, func(t *testing.T) {
			fs, op, m := preMaintenanceFixture(t, "creating")
			a := fs.Data.Authority
			switch kind {
			case "source-drift":
				m.source.ReadOnly = 1
			case "unknown-state":
				_ = writeJSON(filepath.Join(a.Guards, op.JobID+".unknown.json"), map[string]bool{"unknown": true})
			case "plan":
				_ = writeJSON(filepath.Join(fs.Data.Plans, op.JobID+".json"), map[string]bool{"unknown": true})
			case "overwrite":
				_ = writeJSON(filepath.Join(a.Overwrites, op.JobID+".json"), map[string]bool{"unknown": true})
			case "foreign-account":
				m.foreign = true
			case "before-archive":
				_ = os.WriteFile(filepath.Join(a.Backups, op.Server.ID, op.JobID+".sql"), []byte("unknown"), 0600)
			case "proof-corrupt":
				_ = os.WriteFile(filepath.Join(a.Guards, op.JobID+".preparation-closed.json"), []byte("{}"), 0600)
			}
			calls := 0
			fence := func(context.Context) error {
				calls++
				if kind == "first-fence" && calls == 1 || kind == "second-fence" && calls == 2 || kind == "retirement-fence" && calls == 3 {
					return errors.New("original producer not stopped")
				}
				return nil
			}
			if _, e := closeMySQLWholePreMaintenanceAt(t.Context(), fs, op, fence, m.bootstrap, m.own); e == nil {
				t.Fatal("unsafe closure accepted")
			}
			if m.dropCount != 0 || !m.present {
				t.Fatal("unsafe SQL performed")
			}
			if kind == "retirement-fence" {
				p, e := readMySQLPreMaintenanceAt(a, op)
				if e != nil {
					t.Fatal("pre-retirement durable proof missing", e)
				}
				before, _ := os.ReadFile(filepath.Join(a.Guards, op.JobID+".preparation-closed.json"))
				if _, e = closeMySQLWholePreMaintenanceAt(t.Context(), fs, op, func(context.Context) error { return nil }, m.bootstrap, m.own); e != nil {
					t.Fatal(e)
				}
				after, _ := readMySQLPreMaintenanceAt(a, op)
				raw, _ := os.ReadFile(filepath.Join(a.Guards, op.JobID+".preparation-closed.json"))
				if p.Binding != after.Binding || !reflect.DeepEqual(before, raw) {
					t.Fatal("original proof replaced")
				}
			}
		})
	}
}

func TestMySQLPreMaintenanceRecoveryRoutesPartialAdministrator(t *testing.T) {
	fs, op, m := preMaintenanceFixture(t, "creating")
	calls := 0
	e := recoverMySQLWholePreparationAt(t.Context(), fs, op, func(context.Context) error { return nil }, func(c context.Context) (core.DatabaseResult, error) {
		calls++
		return closeMySQLWholePreMaintenanceAt(c, fs, op, func(context.Context) error { return nil }, m.bootstrap, m.own)
	})
	if e != nil || calls != 1 || m.record().Phase != "retired" {
		t.Fatal("partial original not routed to cleanup", e, calls)
	}
	if e = recoverMySQLWholePreparationAt(t.Context(), fs, op, func(context.Context) error { t.Fatal("closed re-fenced"); return nil }, func(context.Context) (core.DatabaseResult, error) {
		t.Fatal("closed replayed")
		return core.DatabaseResult{}, nil
	}); e != nil {
		t.Fatal(e)
	}
}

func TestMySQLPreMaintenanceAbsentAccountCannotCloseWhileRootSQLRemains(t *testing.T) {
	fs, op, m := preMaintenanceFixture(t, "prepared")
	rootBusy := true
	query := func(c context.Context, sql string) (string, error) {
		if rootBusy && strings.HasPrefix(sql, "SELECT JSON_OBJECT('threads',") {
			return `{"threads":[{"id":912,"user":"root","command":"Query"}]}`, nil
		}
		return m.bootstrap(c, sql)
	}
	if _, e := closeMySQLWholePreMaintenanceAt(t.Context(), fs, op, func(context.Context) error { return nil }, query, m.own); e == nil {
		t.Fatal("absent account closed while old server-side CREATE might still run")
	}
	if m.record().Phase != "prepared" || m.record().Retirement != nil || m.dropCount != 0 {
		t.Fatal("busy source was changed")
	}
	proof, e := readMySQLPreMaintenanceAt(fs.Data.Authority, op)
	if e != nil {
		t.Fatal(e)
	}
	rootBusy = false
	if _, e = closeMySQLWholePreMaintenanceAt(t.Context(), fs, op, func(context.Context) error { return nil }, query, m.own); e != nil {
		t.Fatal(e)
	}
	after, e := readMySQLPreMaintenanceAt(fs.Data.Authority, op)
	if e != nil || after.Binding != proof.Binding || m.record().Phase != "retired" {
		t.Fatal("same original could not close after server statement ended", e)
	}
}
