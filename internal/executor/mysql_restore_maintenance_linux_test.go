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
	"strconv"
	"strings"
	"testing"
)

type maintenanceModel struct {
	state        mysqlMaintenanceObservation
	mutations    []string
	threads      []uint64
	transactions uint64
	failAfter    string
	xa           string
	replica      string
	adminGrants  string
}

func (m *maintenanceModel) query(_ context.Context, sql string) (string, error) {
	if sql == mysqlMaintenanceObservationSQL {
		raw, _ := json.Marshal(m.state)
		return string(raw), nil
	}
	if strings.HasPrefix(sql, "SELECT Create_user_priv,Process_priv,") {
		if m.adminGrants != "" {
			return m.adminGrants, nil
		}
		return "Y\tY\t1\t1\t1", nil
	}
	if sql == "SHOW REPLICA STATUS;\n" {
		return m.replica, nil
	}
	if sql == "XA RECOVER;\n" {
		return m.xa, nil
	}
	if strings.HasPrefix(sql, "SELECT JSON_OBJECT('transactions'") {
		threads := []map[string]any{}
		for _, id := range m.threads {
			threads = append(threads, map[string]any{"id": id, "user": "original-admin", "command": "Sleep"})
		}
		raw, _ := json.Marshal(map[string]any{"threads": threads, "transactions": m.transactions})
		return string(raw), nil
	}
	if sql == "SELECT @@GLOBAL.event_scheduler;\n" {
		return m.state.Events, nil
	}
	if strings.HasPrefix(sql, "SELECT @@GLOBAL.event_scheduler,") {
		return m.state.Events + "\t0", nil
	}
	m.mutations = append(m.mutations, sql)
	switch sql {
	case "SET GLOBAL event_scheduler=OFF;\n":
		m.state.Events = "OFF"
	case "SET GLOBAL event_scheduler=ON;\n":
		m.state.Events = "ON"
	case "SET GLOBAL offline_mode=ON;\n":
		m.state.Offline = 1
	case "SET GLOBAL offline_mode=OFF;\n":
		m.state.Offline = 0
	default:
		handled := false
		for i, a := range m.state.Accounts {
			prefix := mysqlMaintenanceLocalACL + "ALTER USER " + mysqlAccountNoBackslash(a.Account)
			if sql == prefix+" ACCOUNT LOCK;\n" {
				m.state.Accounts[i].Locked, handled = "Y", true
			}
			if sql == prefix+" ACCOUNT UNLOCK;\n" {
				m.state.Accounts[i].Locked, handled = "N", true
			}
		}
		if strings.HasPrefix(sql, "KILL CONNECTION ") {
			id, e := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(sql, "KILL CONNECTION "), ";\n"), 10, 64)
			if e != nil {
				return "", e
			}
			for i, have := range m.threads {
				if have == id {
					m.threads = append(m.threads[:i], m.threads[i+1:]...)
					break
				}
			}
			handled = true
		}
		if !handled {
			return "", errors.New("unexpected model SQL")
		}
	}
	if m.failAfter == sql {
		return "", errors.New("explicit lost mutation reply")
	}
	return "", nil
}

func instanceMaintenanceFixture(t *testing.T) (string, core.DatabaseOperation, mysqlRestoreMaintenanceConsent, *maintenanceModel) {
	t.Helper()
	base, journal := restoreGuardFixture(t)
	c := mysqlRestoreMaintenanceConsent{Format: 1, JobID: journal.Operation.JobID, AttemptID: core.ID(), ServerID: journal.Operation.Server.ID, DisconnectClients: true, LockAccounts: true, PauseEvents: true}
	a := mysqlMaintenanceAdministrator(c.AttemptID)
	m := &maintenanceModel{state: mysqlMaintenanceObservation{Actor: a.User + "@localhost", UUID: "a2754509-1bf9-4966-9c0e-5f3ebd743e51", Version: journal.Operation.Backup.Version, Events: "ON", Accounts: []mysqlMaintenanceAccount{
		{Account: core.DatabaseBackupDefiner{User: "root", Host: "localhost"}, Locked: "N", AuthSHA: core.Hash("original root auth")},
		{Account: core.DatabaseBackupDefiner{User: "already_locked", Host: "%"}, Locked: "Y", AuthSHA: core.Hash("original role auth")},
		{Account: a, Locked: "N", AuthSHA: core.Hash("dedicated maintenance auth")},
	}}, threads: []uint64{12, 25}}
	o, e := mysqlMaintenanceObserve(context.Background(), m.query)
	if e != nil {
		t.Fatal(e)
	}
	m.state = o
	return base, journal.Operation, c, m
}

func TestMySQLInstanceMaintenanceRequiresSeparateConsentAndStableSource(t *testing.T) {
	for _, what := range []string{"clients", "accounts", "events", "format", "job", "attempt", "server", "actor", "version", "duplicate-account", "unknown-lock", "XA", "replica", "admin-privileges"} {
		t.Run(what, func(t *testing.T) {
			base, op, c, m := instanceMaintenanceFixture(t)
			switch what {
			case "clients":
				c.DisconnectClients = false
			case "accounts":
				c.LockAccounts = false
			case "events":
				c.PauseEvents = false
			case "format":
				c.Format++
			case "job":
				c.JobID = core.ID()
			case "attempt":
				c.AttemptID = "bad"
			case "server":
				c.ServerID = core.ID()
			case "actor":
				m.state.Actor = "root@localhost"
			case "version":
				m.state.Version = "8.4.11-changed"
			case "duplicate-account":
				m.state.Accounts = append(m.state.Accounts, m.state.Accounts[0])
			case "unknown-lock":
				m.state.Accounts[0].Locked = ""
			case "XA":
				m.xa = "prepared-xid"
			case "replica":
				m.replica = "configured-channel"
			case "admin-privileges":
				m.adminGrants = "Y\tY\t0\t1\t1"
			}
			if _, e := prepareMySQLRestoreMaintenanceAt(context.Background(), base, op, c, m.query); e == nil {
				t.Fatal("unsafe maintenance admission")
			}
			if len(m.mutations) != 0 {
				t.Fatal("admission mutated instance")
			}
		})
	}
}

func TestMySQLInstanceMaintenanceDurableIsolationAndExactRelease(t *testing.T) {
	for _, original := range []struct {
		events  string
		offline int
	}{{"ON", 0}, {"OFF", 0}, {"DISABLED", 1}} {
		t.Run(original.events, func(t *testing.T) {
			ctx := context.Background()
			base, op, c, m := instanceMaintenanceFixture(t)
			m.state.Events, m.state.Offline = original.events, original.offline
			g, e := prepareMySQLRestoreMaintenanceAt(ctx, base, op, c, m.query)
			if e != nil {
				t.Fatal(e)
			}
			name := filepath.Join(base, op.JobID+".maintenance.json")
			before, _ := os.ReadFile(name)
			if _, e = prepareMySQLRestoreMaintenanceAt(ctx, base, op, c, func(context.Context, string) (string, error) { t.Fatal("recaptured original"); return "", nil }); e != nil {
				t.Fatal(e)
			}
			after, _ := os.ReadFile(name)
			if string(before) != string(after) {
				t.Fatal("read changed original intent")
			}
			if e = enterMySQLRestoreMaintenanceAt(ctx, base, op.JobID, m.query); e != nil {
				t.Fatal(e)
			}
			quiet, _ := readMySQLRestoreMaintenanceAt(base, op.JobID)
			if quiet.Phase != "quiescent" || len(m.threads) != 0 || m.state.Offline != 1 {
				t.Fatal("clients not isolated")
			}
			mutations := len(m.mutations)
			if e = enterMySQLRestoreMaintenanceAt(ctx, base, op.JobID, m.query); e != nil || len(m.mutations) != mutations {
				t.Fatal("quiet observation replayed SQL", e)
			}
			d := mysqlMaintenanceDecision{Outcome: "original_preserved", Revision: op.PreviousDatabase.Revision, ImageSHA: core.Hash("unchanged image")}
			if e = releaseMySQLRestoreMaintenanceAt(ctx, base, op.JobID, d, m.query); e != nil || !reflect.DeepEqual(g.Original, m.state) {
				t.Fatal("original global/account state not restored", e)
			}
			mutations = len(m.mutations)
			before, _ = os.ReadFile(name)
			if e = releaseMySQLRestoreMaintenanceAt(ctx, base, op.JobID, d, m.query); e != nil || len(m.mutations) != mutations {
				t.Fatal("released observation replayed SQL", e)
			}
			after, _ = os.ReadFile(name)
			if string(before) != string(after) {
				t.Fatal("released observation rewrote receipt")
			}
			d.Outcome, d.Revision = "committed", op.Database.Revision
			if e = releaseMySQLRestoreMaintenanceAt(ctx, base, op.JobID, d, m.query); e == nil {
				t.Fatal("original release decision changed")
			}
		})
	}
}

func TestMySQLInstanceMaintenanceLostReplyRecoveryAndForeignDrift(t *testing.T) {
	for _, stage := range []string{"lock-reply", "offline-reply", "authentication", "added-account", "foreign-unlock", "global-drift", "wrong-decision"} {
		t.Run(stage, func(t *testing.T) {
			ctx := context.Background()
			base, op, c, m := instanceMaintenanceFixture(t)
			g, e := prepareMySQLRestoreMaintenanceAt(ctx, base, op, c, m.query)
			if e != nil {
				t.Fatal(e)
			}
			if stage == "lock-reply" {
				m.failAfter = mysqlMaintenanceLocalACL + "ALTER USER 'root'@'localhost' ACCOUNT LOCK;\n"
			} else if stage == "offline-reply" {
				m.failAfter = "SET GLOBAL offline_mode=ON;\n"
			}
			e = enterMySQLRestoreMaintenanceAt(ctx, base, op.JobID, m.query)
			if m.failAfter != "" {
				if e == nil {
					t.Fatal("lost reply became success")
				}
				count := len(m.mutations)
				if e = enterMySQLRestoreMaintenanceAt(ctx, base, op.JobID, m.query); e == nil || count != len(m.mutations) {
					t.Fatal("ambiguous batch replay")
				}
				m.failAfter = ""
			} else if e != nil {
				t.Fatal(e)
			}
			d := mysqlMaintenanceDecision{Outcome: "original_preserved", Revision: op.PreviousDatabase.Revision, ImageSHA: core.Hash("unchanged")}
			switch stage {
			case "authentication":
				m.state.Accounts[0].AuthSHA = core.Hash("foreign password changed")
			case "added-account":
				m.state.Accounts = append(m.state.Accounts, mysqlMaintenanceAccount{Account: core.DatabaseBackupDefiner{User: "foreign", Host: "%"}, Locked: "N", AuthSHA: core.Hash("new")})
			case "foreign-unlock":
				m.state.Accounts[0].Locked = "N" // already_locked was originally locked
			case "global-drift":
				m.state.ReadOnly = 1
			case "wrong-decision":
				d.Revision++
			}
			count := len(m.mutations)
			e = releaseMySQLRestoreMaintenanceAt(ctx, base, op.JobID, d, m.query)
			if strings.HasSuffix(stage, "-reply") {
				if e != nil || !sameJournalValue(g.Original, m.state) {
					t.Fatal("partial effects did not recover original", e)
				}
			} else if e == nil || len(m.mutations) != count {
				t.Fatal("foreign drift opened access or changed source", e)
			}
		})
	}
}

func TestMySQLInstanceMaintenanceRejectsUnknownInternalThreads(t *testing.T) {
	for _, raw := range []string{
		`{"transactions":0,"threads":[{"id":1,"user":"system user","command":"Query"}]}`,
		`{"transactions":0,"threads":[{"id":1,"user":"event_scheduler","command":"Daemon"}]}`,
		`{"transactions":0,"threads":[{"id":1,"user":"root","command":"Connect"}]}`,
		`{"transactions":0,"threads":[{"id":1,"user":"root","command":"Binlog Dump GTID"}]}`,
		`{"transactions":0,"threads":[{"id":1,"user":"root","command":"Sleep"},{"id":1,"user":"root","command":"Sleep"}]}`,
		`{"transactions":0,"threads":null,"unknown":true}`,
		`{"transactions":0,"threads":null}`,
		`{"threads":[]}`,
	} {
		if _, _, e := observeMySQLMaintenanceThreads(context.Background(), func(context.Context, string) (string, error) { return raw, nil }); e == nil {
			t.Fatal("unknown internal thread accepted", raw)
		}
	}
}

func TestMySQLInstanceMaintenanceReferencesRemainUntilAdminTeardown(t *testing.T) {
	ctx := context.Background()
	base, op, c, m := instanceMaintenanceFixture(t)
	if _, e := prepareMySQLRestoreMaintenanceAt(ctx, base, op, c, m.query); e != nil {
		t.Fatal(e)
	}
	if e := enterMySQLRestoreMaintenanceAt(ctx, base, op.JobID, m.query); e != nil {
		t.Fatal(e)
	}
	if e := releaseMySQLRestoreMaintenanceAt(ctx, base, op.JobID, mysqlMaintenanceDecision{Outcome: "original_preserved", Revision: op.PreviousDatabase.Revision, ImageSHA: core.Hash("old image")}, m.query); e != nil {
		t.Fatal(e)
	}
	refs, e := mysqlMaintenanceReferencesAt(ctx, base, op.Server.ReleaseID)
	if e != nil || len(refs) != 1 || refs[0].ID != op.JobID || refs[0].State != "released" {
		t.Fatal("released access incorrectly freed pending administrator/runtime ownership", e)
	}
	if e = checkMySQLBackupMaintenanceUseAt(ctx, base, op.Backup); e == nil {
		t.Fatal("original archive retention bypassed")
	}
	other := op.Backup
	other.ID = core.ID()
	if e = checkMySQLBackupMaintenanceUseAt(ctx, base, other); e != nil {
		t.Fatal("unrelated archive retained", e)
	}
	name := filepath.Join(base, op.JobID+".maintenance.json")
	raw, _ := os.ReadFile(name)
	var malformed map[string]any
	if json.Unmarshal(raw, &malformed) != nil {
		t.Fatal("fixture")
	}
	delete(malformed["original"].(map[string]any), "offline")
	bad, _ := json.Marshal(malformed)
	if e = atomicWrite(name, bad, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = mysqlMaintenanceReferencesAt(ctx, base, op.Server.ReleaseID); e == nil {
		t.Fatal("incomplete guard treated as absent or zero-valued original")
	}
}
