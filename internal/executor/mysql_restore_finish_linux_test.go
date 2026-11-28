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

func wholeRestoreFinishFixture(t *testing.T, dataPhase, accessPhase string) (mysqlMaintenanceAuthorityFS, core.DatabaseOperation, *maintenanceAdminModel, *maintenanceModel, mysqlRestoreQuery, mysqlRestoreQuery) {
	t.Helper()
	fs, op, m := cleanupPendingAuthorityFixture(t, dataPhase)
	// Fixture construction only: create a ready administrator and an access
	// guard before original retirement. This is not replay of a real old attempt.
	r := m.record()
	r.Phase, r.Retirement = "ready", nil
	if e := writeJSON(filepath.Join(fs.Guards, op.JobID+".administrator.json"), r); e != nil {
		t.Fatal(e)
	}
	if e := os.Remove(filepath.Join(fs.Guards, op.JobID+".administrator-cleanup.json")); e != nil {
		t.Fatal(e)
	}
	m.keepDrop, m.locked, m.dropCount, m.lockCount = false, false, 0, 0
	g, e := readMySQLRestoreMaintenanceAt(fs.Guards, op.JobID)
	if e != nil {
		t.Fatal(e)
	}
	g.Phase = accessPhase
	if accessPhase != "released" {
		g.Decision = nil
	}
	if e = writeJSON(filepath.Join(fs.Guards, op.JobID+".maintenance.json"), g); e != nil {
		t.Fatal(e)
	}
	state := g.Original
	state.Accounts = append([]mysqlMaintenanceAccount{}, g.Original.Accounts...)
	if accessPhase == "quiescent" {
		state.Offline, state.Events = 1, "OFF"
		for i, a := range state.Accounts {
			if a.Account != g.Administrator {
				state.Accounts[i].Locked = "Y"
			}
		}
	}
	mm := &maintenanceModel{state: state}
	syncSource := func() {
		m.source = mm.state
		m.source.Actor = r.Original.Actor
		m.source.Accounts = nil
		for _, a := range mm.state.Accounts {
			if a.Account != g.Administrator {
				m.source.Accounts = append(m.source.Accounts, a)
			}
		}
	}
	syncSource()
	bootstrap := func(c context.Context, sql string) (string, error) {
		for _, a := range m.source.Accounts {
			if a.Account.User == "root" && a.Account.Host == "localhost" && a.Locked == "Y" {
				return "", errors.New("original root still locked")
			}
		}
		return m.bootstrap(c, sql)
	}
	own := func(c context.Context, sql string) (string, error) {
		adminLock := mysqlMaintenanceLocalACL + "ALTER USER " + mysqlAccountNoBackslash(r.Administrator) + " ACCOUNT LOCK;\n"
		if sql != adminLock && (strings.HasPrefix(sql, "SELECT Create_user_priv,Process_priv,") || strings.HasPrefix(sql, "SET GLOBAL ") || strings.HasPrefix(sql, mysqlMaintenanceLocalACL+"ALTER USER ") || strings.HasPrefix(sql, "SELECT @@GLOBAL.event_scheduler")) {
			out, e := mm.query(c, sql)
			syncSource()
			return out, e
		}
		return m.own(c, sql)
	}
	return fs, op, m, mm, bootstrap, own
}

func TestMySQLWholeRestoreFinishReleasesBeforeOriginalAuthentication(t *testing.T) {
	for _, phase := range []string{"completed", "rolled_back", "preserved"} {
		t.Run(phase, func(t *testing.T) {
			fs, op, m, mm, bootstrap, own := wholeRestoreFinishFixture(t, phase, "quiescent")
			if _, e := bootstrap(t.Context(), mysqlMaintenanceEndpointSQL); e == nil {
				t.Fatal("fixture root was not locked")
			}
			auth := 0
			r, e := finishMySQLWholeRestoreAt(t.Context(), fs, op, bootstrap, own, func(c context.Context, g mysqlRestoreMaintenance) error {
				auth++
				if g.Phase != "released" || mm.state.Offline != g.Original.Offline || mm.state.Events != g.Original.Events || m.record().Phase != "ready" {
					t.Fatal("retirement before released original access/application authentication")
				}
				return nil
			})
			if e != nil || r.State != core.DatabaseRestoreCleanupPending || auth != 1 || m.dropCount != 1 || m.record().Phase != "retired" || m.record().Secret != "" {
				t.Fatal("original closure not durable", e, r.State, auth, m.dropCount)
			}
			want := "committed"
			if phase == "rolled_back" {
				want = "original_restored"
			}
			if phase == "preserved" {
				want = "original_preserved"
			}
			if r.RestoreCleanup.Outcome != want {
				t.Fatal("wrong original data decision")
			}
			before, _ := os.ReadFile(filepath.Join(fs.Jobs, op.JobID+".json"))
			noSQL := func(context.Context, string) (string, error) {
				t.Fatal("new SQL after original retirement")
				return "", nil
			}
			if _, e = finishMySQLWholeRestoreAt(t.Context(), fs, op, noSQL, noSQL, func(context.Context, mysqlRestoreMaintenance) error {
				t.Fatal("application reauthenticated after retirement")
				return nil
			}); e != nil {
				t.Fatal(e)
			}
			after, _ := os.ReadFile(filepath.Join(fs.Jobs, op.JobID+".json"))
			if !reflect.DeepEqual(before, after) {
				t.Fatal("same original closure rewritten")
			}
		})
	}
}

func TestMySQLWholeRestoreFinishInterruptedAuthenticationKeepsAdministrator(t *testing.T) {
	for _, kind := range []string{"bootstrap", "application", "unknown-drop"} {
		t.Run(kind, func(t *testing.T) {
			fs, op, m, _, bootstrap, own := wholeRestoreFinishFixture(t, "completed", "quiescent")
			app := func(context.Context, mysqlRestoreMaintenance) error { return nil }
			if kind == "bootstrap" {
				bootstrap = func(context.Context, string) (string, error) {
					return "", errors.New("original root authentication unresolved")
				}
			}
			if kind == "application" {
				app = func(context.Context, mysqlRestoreMaintenance) error {
					return errors.New("original application unresolved")
				}
			}
			if kind == "unknown-drop" {
				m.keepDrop = true
			}
			r, e := finishMySQLWholeRestoreAt(t.Context(), fs, op, bootstrap, own, app)
			if e == nil {
				t.Fatal("explicit interruption lost")
			}
			if kind == "unknown-drop" {
				if r.State != core.DatabaseRestoreCleanupPending || m.record().Phase != "dropping" || m.dropCount != 1 {
					t.Fatal("unknown DROP was not pending")
				}
				noSQL := func(context.Context, string) (string, error) { t.Fatal("unknown DROP replayed"); return "", nil }
				if _, e = finishMySQLWholeRestoreAt(t.Context(), fs, op, noSQL, noSQL, nil); e != nil || m.dropCount != 1 {
					t.Fatal(e)
				}
			} else {
				if m.record().Phase != "ready" || m.dropCount != 0 || m.record().Secret == "" || r.RestoreCleanup != nil {
					t.Fatal("authentication refusal deleted administrator or falsely completed")
				}
				if _, e = readMySQLRestoreCleanupPendingAt(fs.Guards, op.JobID); !errors.Is(e, os.ErrNotExist) {
					t.Fatal("unconfirmed access published", e)
				}
			}
		})
	}
}

func TestMySQLWholeRestoreFinishRefusesUnclosedDataAndArchiveDrift(t *testing.T) {
	for _, kind := range []string{"data-unclosed", "selected-archive", "before-archive", "guard-owner", "missing-application-check"} {
		t.Run(kind, func(t *testing.T) {
			fs, op, m, mm, bootstrap, own := wholeRestoreFinishFixture(t, "completed", "quiescent")
			app := func(context.Context, mysqlRestoreMaintenance) error { return nil }
			switch kind {
			case "data-unclosed":
				j, _ := readOverwriteJournal(fs.Overwrites, op.JobID)
				j.Phase = "imported"
				_ = writeJSON(filepath.Join(fs.Overwrites, op.JobID+".json"), j)
			case "selected-archive":
				_ = os.WriteFile(filepath.Join(fs.Backups, op.Server.ID, op.Backup.ID+".sql"), []byte("changed source"), 0600)
			case "before-archive":
				_ = os.WriteFile(filepath.Join(fs.Backups, op.Server.ID, op.JobID+".sql"), []byte("changed before"), 0600)
			case "guard-owner":
				g, _ := readMySQLRestoreMaintenanceAt(fs.Guards, op.JobID)
				g.Original.Accounts[0].AuthSHA = core.Hash("foreign")
				g.Binding = mysqlMaintenanceBinding(g)
				_ = writeJSON(filepath.Join(fs.Guards, op.JobID+".maintenance.json"), g)
			case "missing-application-check":
				app = nil
			}
			if _, e := finishMySQLWholeRestoreAt(t.Context(), fs, op, bootstrap, own, app); e == nil {
				t.Fatal("uncertain original accepted")
			}
			if len(mm.mutations) != 0 || m.dropCount != 0 || m.record().Phase != "ready" {
				t.Fatal("refusal changed original access/admin")
			}
		})
	}
}

func TestMySQLWholeRestoreCanonicalFinalizerKeepsPending(t *testing.T) {
	for _, kind := range []string{"success", "execution-error-after-commit", "unknown-drop", "late-original"} {
		t.Run(kind, func(t *testing.T) {
			fs, op, m, _, bootstrap, own := wholeRestoreFinishFixture(t, "completed", "quiescent")
			var executionErr error
			if kind == "execution-error-after-commit" {
				executionErr = errors.New("original caller lost final reply after durable data")
			}
			if kind == "unknown-drop" {
				m.keepDrop = true
			}
			closes := 0
			closeOriginal := func(c context.Context) (core.DatabaseResult, error) {
				closes++
				return finishMySQLWholeRestoreAt(c, fs, op, bootstrap, own, func(context.Context, mysqlRestoreMaintenance) error { return nil })
			}
			e := finishMySQLWholeRestoreJobAt(t.Context(), fs, op, executionErr, closeOriginal)
			if (e != nil) != (executionErr != nil) || closes != 1 {
				t.Fatal("wrong original CLI error or number of closes", e, closes)
			}
			var job mysqlJob
			if e = mysqlMaintenancePrivateJSON(fs.Jobs, op.JobID+".json", 2<<20, &job); e != nil || job.Result.State != core.DatabaseRestoreCleanupPending {
				t.Fatal("defer overwrote pending", e)
			}
			before, _ := os.ReadFile(filepath.Join(fs.Jobs, op.JobID+".json"))
			if e = finishMySQLWholeRestoreJobAt(t.Context(), fs, op, nil, func(context.Context) (core.DatabaseResult, error) {
				t.Fatal("late canonical closure replayed")
				return core.DatabaseResult{}, nil
			}); e != nil {
				t.Fatal(e)
			}
			after, _ := os.ReadFile(filepath.Join(fs.Jobs, op.JobID+".json"))
			if !reflect.DeepEqual(before, after) {
				t.Fatal("late canonical rewrote original result")
			}
		})
	}
}

func TestMySQLWholeRestoreFinalizerKeepsUnknownPublicationAndAttention(t *testing.T) {
	for _, kind := range []string{"receipt-before-result", "corrupt-receipt", "no-close-proof", "changed-payload"} {
		t.Run(kind, func(t *testing.T) {
			fs, op, m, _, bootstrap, own := wholeRestoreFinishFixture(t, "completed", "quiescent")
			_ = m
			var before []byte
			closeOriginal := func(c context.Context) (core.DatabaseResult, error) {
				if kind == "receipt-before-result" {
					if _, e := finishMySQLWholeRestoreAt(c, fs, op, bootstrap, own, func(context.Context, mysqlRestoreMaintenance) error { return nil }); e != nil {
						t.Fatal(e)
					}
					_ = writeJSON(filepath.Join(fs.Jobs, op.JobID+".json"), mysqlJob{Operation: op, Result: core.DatabaseResult{State: "running"}})
				}
				if kind == "corrupt-receipt" {
					_ = os.WriteFile(filepath.Join(fs.Guards, op.JobID+".cleanup-pending.json"), []byte("{"), 0600)
				}
				if kind == "changed-payload" {
					foreign := op
					foreign.Restore = &core.DatabaseRestoreConfirmation{Format: 1, PauseInstanceEvents: true}
					_ = writeJSON(filepath.Join(fs.Jobs, op.JobID+".json"), mysqlJob{Operation: foreign, Result: core.DatabaseResult{State: "running"}})
				}
				before, _ = os.ReadFile(filepath.Join(fs.Jobs, op.JobID+".json"))
				return core.DatabaseResult{}, errors.New("explicit unknown closure")
			}
			if finishMySQLWholeRestoreJobAt(t.Context(), fs, op, nil, closeOriginal) == nil {
				t.Fatal("uncertain closure reported success")
			}
			after, _ := os.ReadFile(filepath.Join(fs.Jobs, op.JobID+".json"))
			var job mysqlJob
			_ = mysqlMaintenancePrivateJSON(fs.Jobs, op.JobID+".json", 2<<20, &job)
			if kind == "no-close-proof" {
				if job.Result.State != "failed" || job.Result.DatabaseStatus != "needs_attention" || job.Result.RestoreCleanup != nil {
					t.Fatal("unproved no-work falsely ready")
				}
			} else if !reflect.DeepEqual(before, after) {
				t.Fatal("uncertain publication or changed original overwritten")
			}
		})
	}
}

func TestMySQLWholeUnstartedCannotUseLegacyReadyClosure(t *testing.T) {
	_, op, _, _, _, _ := wholeRestoreFinishFixture(t, "preserved", "prepared")
	if e := recoverUnstartedRestore(t.Context(), mysqlJob{Operation: op, Result: core.DatabaseResult{State: "failed"}}); e == nil {
		t.Fatal("whole unstarted fell back to legacy ready closure")
	}
}
