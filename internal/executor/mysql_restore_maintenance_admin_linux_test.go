//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"runtime"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type maintenanceAdminModel struct {
	t           *testing.T
	base        string
	op          core.DatabaseOperation
	consent     mysqlRestoreMaintenanceConsent
	target      mysqlMaintenanceAdminTarget
	source      mysqlMaintenanceObservation
	present     bool
	fullGrants  bool
	foreign     bool
	dependency  bool
	authSHA     string
	createCount int
	dropCount   int
	createReply string
	dropLost    bool
	locked      bool
	keepDrop    bool
	lockCount   int
	sessions    []uint64
}

func (m *maintenanceAdminModel) record() mysqlMaintenanceAdminRecord {
	m.t.Helper()
	r, e := readMySQLMaintenanceAdminAt(m.base, m.op.JobID)
	if e != nil {
		m.t.Fatal(e)
	}
	return r
}

func (m *maintenanceAdminModel) query(ctx context.Context, sql string, own bool) (string, error) {
	if own && !m.present {
		return "", errors.New("original account absent")
	}
	actor := "root@localhost"
	if own {
		actor = mysqlMaintenanceAdministrator(m.consent.AttemptID).User + "@localhost"
	}
	if sql == mysqlMaintenanceEndpointSQL {
		ep := m.target.Endpoint
		ep.Actor = actor
		raw, _ := json.Marshal(ep)
		return string(raw), nil
	}
	if sql == mysqlMaintenanceObservationSQL {
		o := m.source
		o.Actor = actor
		o.Accounts = append([]mysqlMaintenanceAccount{}, m.source.Accounts...)
		if m.present {
			locked := "N"
			if m.locked {
				locked = "Y"
			}
			o.Accounts = append(o.Accounts, mysqlMaintenanceAccount{Account: mysqlMaintenanceAdministrator(m.consent.AttemptID), Locked: locked, AuthSHA: m.authSHA})
		}
		slices.SortFunc(o.Accounts, func(a, b mysqlMaintenanceAccount) int {
			if mysqlAuthorizationLess(a.Account, b.Account) {
				return -1
			}
			return 1
		})
		raw, _ := json.Marshal(o)
		return string(raw), nil
	}
	if strings.HasPrefix(sql, "SELECT ATTRIBUTE FROM information_schema.USER_ATTRIBUTES") {
		if m.foreign {
			return `{"other_owner":true}`, nil
		}
		return mysqlMaintenanceAdminAttribute(m.record()), nil
	}
	if strings.HasPrefix(sql, "SELECT CONCAT(") && strings.Contains(sql, "FROM mysql.global_grants") {
		if !m.fullGrants {
			return "", errors.New("incomplete original grants")
		}
		ps, _ := mysqlMaintenanceAdminDynamicPrivileges(m.op.Backup.Version)
		lines := []string{strings.Repeat("Y", len(mysqlAuthorizationGlobals)) + "\tN"}
		for _, p := range ps {
			raw, _ := json.Marshal([]string{p, "Y"})
			lines = append(lines, string(raw))
		}
		return strings.Join(lines, "\n"), nil
	}
	if strings.HasPrefix(sql, "SELECT (SELECT COUNT(*) FROM information_schema.VIEWS") {
		if m.dependency {
			return "1", nil
		}
		return "0", nil
	}
	if strings.HasPrefix(sql, mysqlMaintenanceLocalACL+"CREATE USER ") {
		r := m.record()
		if r.Phase != "creating" || core.Hash(sql) != r.CreationSQLSHA {
			m.t.Fatal("SQL before durable original intent")
		}
		m.createCount++
		m.present = true
		m.fullGrants = m.createReply != "partial"
		if m.createReply != "" {
			return "", errors.New("explicit simulated lost/partial command response")
		}
		return "", nil
	}
	if strings.HasPrefix(sql, mysqlMaintenanceLocalACL+"DROP USER ") {
		if m.record().Phase != "dropping" {
			m.t.Fatal("DROP before durable original retirement")
		}
		m.dropCount++
		if !m.keepDrop {
			m.present = false
		}
		if m.dropLost {
			return "", errors.New("explicit simulated lost DROP response")
		}
		return "", nil
	}

	if sql == mysqlMaintenanceLocalACL+"ALTER USER "+mysqlAccountNoBackslash(mysqlMaintenanceAdministrator(m.consent.AttemptID))+" ACCOUNT LOCK;\n" {
		m.locked = true
		m.lockCount++
		return "", nil
	}
	if strings.HasPrefix(sql, "SELECT JSON_OBJECT('threads',") {
		threads := []map[string]any{}
		for _, id := range m.sessions {
			threads = append(threads, map[string]any{"id": id, "user": mysqlMaintenanceAdministrator(m.consent.AttemptID).User, "command": "Sleep"})
		}
		raw, _ := json.Marshal(map[string]any{"threads": threads})
		return string(raw), nil
	}
	if strings.HasPrefix(sql, "SELECT COUNT(*) FROM information_schema.INNODB_TRX") {
		return "0", nil
	}
	if strings.HasPrefix(sql, "KILL CONNECTION ") {
		m.sessions = nil
		return "", nil
	}
	return "", errors.New("unexpected model query")
}

func (m *maintenanceAdminModel) bootstrap(ctx context.Context, sql string) (string, error) {
	return m.query(ctx, sql, false)
}
func (m *maintenanceAdminModel) own(ctx context.Context, sql string) (string, error) {
	return m.query(ctx, sql, true)
}

func maintenanceAdminFixture(t *testing.T) *maintenanceAdminModel {
	t.Helper()
	base, op, c, model := instanceMaintenanceFixture(t)
	source := model.state
	source.Actor = "root@localhost"
	source.Accounts = nil
	for _, a := range model.state.Accounts {
		if a.Account != mysqlMaintenanceAdministrator(c.AttemptID) {
			source.Accounts = append(source.Accounts, a)
		}
	}
	ep := mysqlMaintenanceEndpoint{Version: op.Backup.Version, UUID: source.UUID, DataDir: "/srv/panel/mysql/fixture/data/", Socket: "/run/panel-fixture/mysql.sock", Port: 13306, Actor: source.Actor}
	return &maintenanceAdminModel{t: t, base: base, op: op, consent: c, target: mysqlMaintenanceAdminTarget{Endpoint: ep, ClientSHA: core.Hash("bound mysql"), DumpSHA: core.Hash("bound dump")}, source: source, authSHA: core.Hash("new temporary credential authentication metadata")}
}

func (m *maintenanceAdminModel) prepare() mysqlMaintenanceAdminRecord {
	m.t.Helper()
	r, e := prepareMySQLMaintenanceAdminSourceAt(context.Background(), m.base, m.op, m.consent, m.target, core.Hash("original private root config"), m.bootstrap)
	if e != nil {
		m.t.Fatal(e)
	}
	return r
}

func TestMySQLMaintenanceAdminAtomicIntentAndNoCredentialRotation(t *testing.T) {
	m := maintenanceAdminFixture(t)
	r := m.prepare()
	name := filepath.Join(m.base, m.op.JobID+".administrator.json")
	before, _ := os.ReadFile(name)
	if m.createCount != 0 || r.Phase != "prepared" || r.Secret == "" || core.Hash(r.Secret) != r.SecretSHA {
		t.Fatal("missing atomic private intent/secret or early SQL")
	}
	if !validMySQLMaintenanceAdminSecret(r.Secret) {
		t.Fatal("temporary secret lacks guaranteed character classes")
	}
	again, e := prepareMySQLMaintenanceAdminSourceAt(context.Background(), m.base, m.op, m.consent, m.target, r.BootstrapConfigSHA, func(context.Context, string) (string, error) { t.Fatal("recaptured source"); return "", nil })
	after, _ := os.ReadFile(name)
	if e != nil || string(before) != string(after) || again.Binding != r.Binding || again.SecretSHA != r.SecretSHA {
		t.Fatal("original credential/intent changed", e)
	}
	changed := m.consent
	changed.AttemptID = core.ID()
	if _, e = prepareMySQLMaintenanceAdminSourceAt(context.Background(), m.base, m.op, changed, m.target, r.BootstrapConfigSHA, m.bootstrap); e == nil {
		t.Fatal("original attempt replaced")
	}
	refs, e := mysqlMaintenanceAdminReferencesAt(context.Background(), m.base, m.op.Server.ReleaseID)
	if e != nil || len(refs) != 1 {
		t.Fatal("prepared intent lost runtime", e)
	}
	if e = checkMySQLBackupAdminUseAt(context.Background(), m.base, m.op.Backup); e == nil {
		t.Fatal("prepared intent lost archive reference")
	}
	for _, bad := range []string{"orphan-definer", "existing-name"} {
		t.Run(bad, func(t *testing.T) {
			m := maintenanceAdminFixture(t)
			if bad == "orphan-definer" {
				m.dependency = true
			} else {
				m.present = true
			}
			if _, e := prepareMySQLMaintenanceAdminSourceAt(context.Background(), m.base, m.op, m.consent, m.target, core.Hash("original root config"), m.bootstrap); e == nil {
				t.Fatal("new name adopted an original subject/object")
			}
			if _, e := os.Lstat(filepath.Join(m.base, m.op.JobID+".administrator.json")); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("unsafe identity published an intent", e)
			}
		})
	}
}

func TestMySQLMaintenanceAdminObserveLostCreateAndDropReplies(t *testing.T) {
	for _, reply := range []string{"", "lost", "partial"} {
		t.Run(reply, func(t *testing.T) {
			m := maintenanceAdminFixture(t)
			original := m.prepare()
			m.createReply = reply
			m.dropLost = true
			ctx := context.Background()
			e := ensureMySQLMaintenanceAdminSourceAt(ctx, m.base, m.op.JobID, m.bootstrap, m.own)
			if m.createCount != 1 {
				t.Fatal("original CREATE count")
			}
			r := m.record()
			if reply == "partial" {
				if e == nil || r.Phase != "creating" {
					t.Fatal("partial grant became ready")
				}
				if e = ensureMySQLMaintenanceAdminSourceAt(ctx, m.base, m.op.JobID, m.bootstrap, m.own); e == nil || m.createCount != 1 {
					t.Fatal("partial CREATE/GRANT replay")
				}
			} else {
				if e != nil || r.Phase != "ready" || r.ReadyAuthSHA != m.authSHA {
					t.Fatal("committed original CREATE not observed", e)
				}
				before, _ := os.ReadFile(filepath.Join(m.base, m.op.JobID+".administrator.json"))
				if e = ensureMySQLMaintenanceAdminSourceAt(ctx, m.base, m.op.JobID, func(context.Context, string) (string, error) { t.Fatal("ready bootstrap reused"); return "", nil }, m.own); e != nil {
					t.Fatal(e)
				}
				after, _ := os.ReadFile(filepath.Join(m.base, m.op.JobID+".administrator.json"))
				if string(before) != string(after) || m.createCount != 1 {
					t.Fatal("ready observation changed intent")
				}
			}
			decision := mysqlMaintenanceDecision{Outcome: "original_preserved", Revision: m.op.PreviousDatabase.Revision, ImageSHA: core.Hash("original rows")}
			if e = retireMySQLMaintenanceAdminSourceAt(ctx, m.base, m.op.JobID, decision, m.bootstrap, m.own); e != nil {
				t.Fatal(e)
			}
			r = m.record()
			if r.Phase != "retired" || r.Secret != "" || r.SecretSHA != original.SecretSHA || r.Binding != original.Binding || m.present || m.dropCount != 1 {
				t.Fatal("original account not retired/redacted")
			}
			before, _ := os.ReadFile(filepath.Join(m.base, m.op.JobID+".administrator.json"))
			if e = retireMySQLMaintenanceAdminSourceAt(ctx, m.base, m.op.JobID, decision, func(context.Context, string) (string, error) { t.Fatal("retired SQL replay"); return "", nil }, m.own); e != nil {
				t.Fatal(e)
			}
			after, _ := os.ReadFile(filepath.Join(m.base, m.op.JobID+".administrator.json"))
			if string(before) != string(after) {
				t.Fatal("retirement receipt rewritten")
			}
			refs, e := mysqlMaintenanceAdminReferencesAt(ctx, m.base, m.op.Server.ReleaseID)
			if e != nil || len(refs) != 0 {
				t.Fatal("retired intent still owns live reference", e)
			}
		})
	}
}

func TestMySQLMaintenanceAdminRefusesForeignIdentityAndUnsafeRetirement(t *testing.T) {
	for _, change := range []string{"marker", "authentication", "source-authentication", "definer", "different-decision", "unreleased-guard"} {
		t.Run(change, func(t *testing.T) {
			m := maintenanceAdminFixture(t)
			m.prepare()
			ctx := context.Background()
			if e := ensureMySQLMaintenanceAdminSourceAt(ctx, m.base, m.op.JobID, m.bootstrap, m.own); e != nil {
				t.Fatal(e)
			}
			d := mysqlMaintenanceDecision{Outcome: "original_preserved", Revision: m.op.PreviousDatabase.Revision, ImageSHA: core.Hash("old image")}
			switch change {
			case "marker":
				m.foreign = true
			case "authentication":
				m.authSHA = core.Hash("foreign authentication")
			case "source-authentication":
				m.source.Accounts[0].AuthSHA = core.Hash("changed source")
			case "definer":
				m.dependency = true
			case "different-decision":
				d.Revision++
			case "unreleased-guard":
				o, e := mysqlMaintenanceObserve(ctx, m.own)
				if e != nil {
					t.Fatal(e)
				}
				g := mysqlRestoreMaintenance{Format: 1, Operation: m.op, Consent: m.consent, Administrator: mysqlMaintenanceAdministrator(m.consent.AttemptID), Original: o, CreatedAt: core.Now(), Phase: "quiescent"}
				g.Binding = mysqlMaintenanceBinding(g)
				if !validMySQLRestoreMaintenance(g) {
					t.Fatal("unreleased phase fixture")
				}
				if e := writeJSON(filepath.Join(m.base, m.op.JobID+".maintenance.json"), g); e != nil {
					t.Fatal(e)
				}
			}
			if e := retireMySQLMaintenanceAdminSourceAt(ctx, m.base, m.op.JobID, d, m.bootstrap, m.own); e == nil || m.dropCount != 0 {
				t.Fatal("unsafe retirement deleted account", e)
			}
		})
	}
}

func TestMySQLMaintenanceAdminDroppingOnlyObservesOriginal(t *testing.T) {
	m := maintenanceAdminFixture(t)
	m.prepare()
	ctx := context.Background()
	if e := ensureMySQLMaintenanceAdminSourceAt(ctx, m.base, m.op.JobID, m.bootstrap, m.own); e != nil {
		t.Fatal(e)
	}
	r := m.record()
	d := mysqlMaintenanceDecision{Outcome: "original_preserved", Revision: m.op.PreviousDatabase.Revision, ImageSHA: core.Hash("original")}
	r.Phase = "dropping"
	r.Retirement = &mysqlMaintenanceAdminRetirement{Decision: d, AccountAuthSHA: m.authSHA}
	if e := saveMySQLMaintenanceAdminAt(m.base, r); e != nil {
		t.Fatal(e)
	}
	if e := retireMySQLMaintenanceAdminSourceAt(ctx, m.base, m.op.JobID, d, m.bootstrap, m.own); e == nil || m.dropCount != 0 {
		t.Fatal("unknown DROP replayed")
	}

	v := mysqlMaintenanceCleanup{Format: 1, AdminBinding: r.Binding, Retirement: *r.Retirement, Attempts: []mysqlMaintenanceCleanupAttempt{{ID: core.ID(), Created: core.Now(), Phase: "dropping", Sessions: []uint64{}}}}
	if e := writeJSON(filepath.Join(m.base, m.op.JobID+".administrator-cleanup.json"), v); e != nil {
		t.Fatal(e)
	}
	m.present = false
	if e := retireMySQLMaintenanceAdminSourceAt(ctx, m.base, m.op.JobID, d, m.bootstrap, m.own); e != nil || m.record().Secret != "" {
		t.Fatal("original committed teardown not observed", e)
	}
}

func TestMySQLMaintenanceClientRejectsCapabilityOverrides(t *testing.T) {
	for _, v := range []struct {
		tool string
		args []string
		ok   bool
	}{
		{"mysql", []string{"--batch", "--raw", "--binary-mode"}, true},
		{"mysqldump", []string{"--routines", "--events", "--databases", "--", "中`库", "--port=13306"}, true},
		{"mysqldump", []string{"--version"}, true},
		{"sh", nil, false}, {"mysql", []string{"--defaults-file=/tmp/other"}, false}, {"mysql", []string{"--user=root"}, false}, {"mysql", []string{"--password=value"}, false}, {"mysql", []string{"--socket=/tmp/other"}, false}, {"mysql", []string{"-eSELECT 1"}, false}, {"mysql", []string{"--init-command=evil"}, false}, {"mysql", []string{"--local-infile=1"}, false}, {"mysqldump", []string{"--result-file=/tmp/out"}, false}, {"mysqldump", []string{"--host=other"}, false}, {"mysqldump", []string{"--", "mysql"}, false},
	} {
		if mysqlMaintenanceClientArgs(v.tool, v.args) != v.ok {
			t.Fatal("capability argument classification", v.tool, v.args)
		}
	}
}

func TestMySQLMaintenanceAdminPatchReleaseAndReportedVersion(t *testing.T) {
	m := maintenanceAdminFixture(t)
	m.op.Server.ReleaseID = "mysql-8.4.13.1"
	m.op.Backup.Version = "8.4.13.1"
	p := m.op.Backup.Provenance
	p.ToolReleaseID = m.op.Server.ReleaseID
	p.ToolSHA256 = runtimecatalog.MySQLNovemberPatchProgram(runtime.GOARCH, "mysqldump").SHA256
	p.ToolVersion = strings.Replace(p.ToolVersion, p.ServerVersion, "8.4.13", 1)
	p.ServerVersion = "8.4.13"
	m.source.Version = p.ServerVersion
	m.target.Endpoint.Version = p.ServerVersion
	if !validMySQLMaintenanceAdminRecord(m.prepare()) {
		t.Fatal("the pinned patch reports the original server version")
	}
	for _, change := range []string{"endpoint", "package", "tool"} {
		r := m.record()
		switch change {
		case "endpoint":
			r.Target.Endpoint.Version = "8.4.12"
		case "package":
			r.Operation.Backup.Version = "8.4.13"
		case "tool":
			r.Operation.Backup.Provenance.ToolReleaseID = "mysql-8.4.13"
		}
		if validMySQLMaintenanceAdminRecord(r) {
			t.Fatal("accepted changed identity", change)
		}
	}
}
