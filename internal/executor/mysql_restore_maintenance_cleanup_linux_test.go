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

func TestMySQLMaintenancePreparedCannotUndoForeignChanges(t *testing.T) {
	for _, kind := range []string{"lock", "events", "offline"} {
		t.Run(kind, func(t *testing.T) {
			base, op, c, m := instanceMaintenanceFixture(t)
			if _, e := prepareMySQLRestoreMaintenanceAt(context.Background(), base, op, c, m.query); e != nil {
				t.Fatal(e)
			}
			name := filepath.Join(base, op.JobID+".maintenance.json")
			before, _ := os.ReadFile(name)
			switch kind {
			case "lock":
				for i, a := range m.state.Accounts {
					if a.Account != mysqlMaintenanceAdministrator(c.AttemptID) && a.Locked == "N" {
						m.state.Accounts[i].Locked = "Y"
						break
					}
				}
			case "events":
				m.state.Events = "OFF"
			case "offline":
				m.state.Offline = 1
			}
			d := mysqlMaintenanceDecision{Outcome: "original_preserved", Revision: op.PreviousDatabase.Revision, ImageSHA: core.Hash("old rows")}
			if e := releaseMySQLRestoreMaintenanceAt(context.Background(), base, op.JobID, d, m.query); e == nil || len(m.mutations) != 0 {
				t.Fatal("foreign prepared changes undone", e)
			}
			after, _ := os.ReadFile(name)
			if string(before) != string(after) {
				t.Fatal("refusal rewrote guard")
			}
		})
	}
}

func TestMySQLMaintenanceLocalACLAndUniqueUser(t *testing.T) {
	m := maintenanceAdminFixture(t)
	r := m.prepare()
	sql, e := mysqlMaintenanceAdminCreationSQL(r)
	if e != nil || r.Format != 2 || !strings.HasPrefix(sql, mysqlMaintenanceLocalACL+"CREATE USER ") {
		t.Fatal("new creation can replicate", e)
	}
	// Historical format1 remains readable with exactly its original SQL hash.
	r.Format = 1
	r.IntentBinding = mysqlMaintenanceAdminIntentBinding(r)
	sql, e = mysqlMaintenanceAdminCreationSQL(r)
	r.CreationSQLSHA = core.Hash(sql)
	r.Binding = mysqlMaintenanceAdminBinding(r)
	if e != nil || !validMySQLMaintenanceAdminRecord(r) || strings.Contains(sql, "sql_log_bin") {
		t.Fatal("legacy record changed", e)
	}
	// Keep the old hash/secret intact, but never execute the old binlogged SQL
	// or a direct DROP with no original persistent client-drain history.
	if e = writeJSON(filepath.Join(m.base, m.op.JobID+".administrator.json"), r); e != nil {
		t.Fatal(e)
	}
	if e = ensureMySQLMaintenanceAdminSourceAt(context.Background(), m.base, m.op.JobID, m.bootstrap, m.own); e == nil || m.createCount != 0 {
		t.Fatal("legacy CREATE replayed", e)
	}
	r.Phase = "creating"
	m.present = true
	if e = writeJSON(filepath.Join(m.base, m.op.JobID+".administrator.json"), r); e != nil {
		t.Fatal(e)
	}
	d := mysqlMaintenanceDecision{Outcome: "original_preserved", Revision: m.op.PreviousDatabase.Revision, ImageSHA: core.Hash("old rows")}
	if e = retireMySQLMaintenanceAdminSourceAt(context.Background(), m.base, m.op.JobID, d, m.bootstrap, m.own); e == nil || m.dropCount != 0 || m.record().Phase != "creating" {
		t.Fatal("legacy direct DROP or history rewrite", e)
	}
	m = maintenanceAdminFixture(t)
	a := mysqlMaintenanceAdministrator(m.consent.AttemptID)
	a.Host = "%"
	m.source.Accounts = append(m.source.Accounts, mysqlMaintenanceAccount{Account: a, Locked: "N", AuthSHA: core.Hash("foreign alias")})
	if _, e = prepareMySQLMaintenanceAdminSourceAt(context.Background(), m.base, m.op, m.consent, m.target, core.Hash("original config"), m.bootstrap); e == nil {
		t.Fatal("same username at another host adopted")
	}
	q := mysqlRehearsalRequest{JobID: core.ID(), AttemptID: core.ID(), Server: m.op.Server, Database: m.op.Database, Backup: m.op.Backup}
	p, e := planMySQLRehearsal(q)
	if e != nil {
		t.Fatal(e)
	}
	old := mysqlRehearsalBinding(q)
	q.LocalBinaryLog = true
	p2, e := planMySQLRehearsal(q)
	if e != nil || mysqlRehearsalBinding(q) == old || !strings.Contains(strings.Join(p.Run, " "), "--skip-log-bin") || strings.Contains(strings.Join(p2.Run, " "), "--skip-log-bin") || !strings.Contains(strings.Join(p2.Run, " "), "--log-bin="+p.State+"/data/panel-binlog") || !reflect.DeepEqual(p.Properties, p2.Properties) {
		t.Fatal("private logging profile changed isolation/budget or lost binding", e)
	}
}

func TestMySQLMaintenanceCleanupExplicitAttempts(t *testing.T) {
	ctx := context.Background()
	m := maintenanceAdminFixture(t)
	m.prepare()
	if e := ensureMySQLMaintenanceAdminSourceAt(ctx, m.base, m.op.JobID, m.bootstrap, m.own); e != nil {
		t.Fatal(e)
	}
	m.sessions = []uint64{71, 72}
	m.keepDrop = true
	d := mysqlMaintenanceDecision{Outcome: "original_preserved", Revision: m.op.PreviousDatabase.Revision, ImageSHA: core.Hash("old rows")}
	if e := retireMySQLMaintenanceAdminSourceAt(ctx, m.base, m.op.JobID, d, m.bootstrap, m.own); e == nil || m.dropCount != 1 || m.lockCount != 1 || len(m.sessions) != 0 {
		t.Fatal("unknown drop/own drain", e)
	}
	r := m.record()
	v, e := readMySQLMaintenanceCleanupAt(m.base, r)
	if e != nil || len(v.Attempts) != 1 || v.Attempts[0].Phase != "dropping" {
		t.Fatal(e)
	}
	name := filepath.Join(m.base, m.op.JobID+".administrator-cleanup.json")
	before, _ := os.ReadFile(name)
	fences := 0
	stopped := false
	fence := func(context.Context) error {
		fences++
		if !stopped {
			return errors.New("original worker live")
		}
		return nil
	}
	newAttempt := core.ID()
	if e = resumeMySQLMaintenanceAdminRetirementAt(ctx, m.base, m.op.JobID, newAttempt, d, m.bootstrap, fence); e == nil || m.dropCount != 1 {
		t.Fatal("live original worker accepted", e)
	}
	after, _ := os.ReadFile(name)
	if string(before) != string(after) {
		t.Fatal("live refusal changed attempts")
	}
	stopped = true
	if e = resumeMySQLMaintenanceAdminRetirementAt(ctx, m.base, m.op.JobID, v.Attempts[0].ID, d, m.bootstrap, fence); e == nil || m.dropCount != 1 {
		t.Fatal("same attempt replayed", e)
	}
	m.keepDrop = false
	if e = resumeMySQLMaintenanceAdminRetirementAt(ctx, m.base, m.op.JobID, newAttempt, d, m.bootstrap, fence); e != nil || m.dropCount != 2 || m.lockCount != 1 || fences < 4 || m.record().Secret != "" {
		t.Fatal("explicit cleanup did not finish", e)
	}
	final, e := readMySQLMaintenanceCleanupAt(m.base, m.record())
	if e != nil || len(final.Attempts) != 2 || !reflect.DeepEqual(final.Attempts[0], v.Attempts[0]) || final.Attempts[1].Phase != "completed" {
		t.Fatal("old ambiguous attempt overwritten", e)
	}
	before, _ = os.ReadFile(name)
	if e = resumeMySQLMaintenanceAdminRetirementAt(ctx, m.base, m.op.JobID, core.ID(), d, func(context.Context, string) (string, error) { t.Fatal("retired SQL replay"); return "", nil }, fence); e != nil {
		t.Fatal(e)
	}
	after, _ = os.ReadFile(name)
	if string(before) != string(after) {
		t.Fatal("retired observation rewrote history")
	}
}

func TestMySQLMaintenanceCleanupPostDrainDrift(t *testing.T) {
	for _, drift := range []string{"marker", "source-access"} {
		t.Run(drift, func(t *testing.T) {
			ctx := context.Background()
			m := maintenanceAdminFixture(t)
			m.prepare()
			if e := ensureMySQLMaintenanceAdminSourceAt(ctx, m.base, m.op.JobID, m.bootstrap, m.own); e != nil {
				t.Fatal(e)
			}
			m.sessions = []uint64{73}
			query := func(c context.Context, sql string) (string, error) {
				out, e := m.bootstrap(c, sql)
				if strings.HasPrefix(sql, "KILL CONNECTION ") {
					if drift == "marker" {
						m.foreign = true
					} else {
						m.source.Offline = 1
					}
				}
				return out, e
			}
			d := mysqlMaintenanceDecision{Outcome: "original_preserved", Revision: m.op.PreviousDatabase.Revision, ImageSHA: core.Hash("old image")}
			if e := retireMySQLMaintenanceAdminSourceAt(ctx, m.base, m.op.JobID, d, query, m.own); e == nil || m.dropCount != 0 || m.record().Phase != "dropping" {
				t.Fatal("post-drain external change covered by DROP", e)
			}
			v, e := readMySQLMaintenanceCleanupAt(m.base, m.record())
			if e != nil || v.Attempts[0].Phase != "draining" {
				t.Fatal("post-drain refusal lost original intent", e)
			}
		})
	}
}
