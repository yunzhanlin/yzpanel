//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
)

type maintenanceProjectionModel struct {
	admin            *maintenanceAdminModel
	guard            mysqlRestoreMaintenance
	client           mysqlBackupClient
	badRole          bool
	badNode          bool
	foreignInventory bool
}

func maintenanceProjectionFixture(t *testing.T, phase string) *maintenanceProjectionModel {
	t.Helper()
	ctx := context.Background()
	m := maintenanceAdminFixture(t)
	objects, _ := core.EncodeDatabaseBackupStoredObjects(core.DatabaseBackupStoredObjects{Format: 1, Definers: []core.DatabaseBackupDefiner{}})
	m.op.Backup.Provenance.StoredObjectsJSON = objects
	m.source.Accounts = append(m.source.Accounts, mysqlMaintenanceAccount{Account: core.DatabaseBackupDefiner{User: "p_m_legitimate", Host: "localhost"}, Locked: "N", AuthSHA: core.Hash("legitimate same prefix")})
	m.prepare()
	if e := ensureMySQLMaintenanceAdminSourceAt(ctx, m.base, m.op.JobID, m.bootstrap, m.own); e != nil {
		t.Fatal(e)
	}
	r := m.record()
	original := r.Original
	original.Actor = r.Administrator.User + "@localhost"
	original.Accounts = append(append([]mysqlMaintenanceAccount{}, r.Original.Accounts...), mysqlMaintenanceAccount{Account: r.Administrator, Locked: "N", AuthSHA: r.ReadyAuthSHA})
	sort.Slice(original.Accounts, func(i, j int) bool {
		return mysqlAuthorizationLess(original.Accounts[i].Account, original.Accounts[j].Account)
	})
	g := mysqlRestoreMaintenance{Format: 1, Operation: m.op, Consent: m.consent, Administrator: r.Administrator, Original: original, CreatedAt: core.Now(), Phase: "prepared"}
	g.Binding = mysqlMaintenanceBinding(g)
	if e := saveMySQLRestoreMaintenanceAt(m.base, g); e != nil {
		t.Fatal(e)
	}
	if phase == "quiescent" {
		g.Phase = phase
		if e := writeJSON(filepath.Join(m.base, m.op.JobID+".maintenance.json"), g); e != nil {
			t.Fatal(e)
		}
		for i := range m.source.Accounts {
			m.source.Accounts[i].Locked = "Y"
		}
		m.source.Offline, m.source.Events = 1, "OFF"
	}
	f := &maintenanceProjectionModel{admin: m, guard: g}
	f.client = mysqlBackupClient{query: f.query, command: func(string, []string, io.Reader, io.Writer) error { return errors.New("fixture no command") }}
	return f
}

func (f *maintenanceProjectionModel) query(sql string) (string, error) {
	m := f.admin
	r := m.record()
	if strings.HasPrefix(sql, "SELECT (SELECT COUNT(*) FROM mysql.role_edges") {
		if f.badRole {
			return "1", nil
		}
		return "0", nil
	}
	if sql == "SELECT JSON_ARRAY(@@version,@@GLOBAL.partial_revokes,@@GLOBAL.activate_all_roles_on_login,@@GLOBAL.mandatory_roles);\n" {
		return `["` + m.op.Backup.Version + `",1,1,"'already_locked'@'%'"]`, nil
	}
	if sql == "SELECT JSON_ARRAY(User,Host) FROM mysql.user;\n" || sql == "SELECT JSON_OBJECT('user',User,'host',Host) FROM mysql.user ORDER BY BINARY User,BINARY Host;\n" {
		all := append([]mysqlMaintenanceAccount{}, m.source.Accounts...)
		all = append(all, mysqlMaintenanceAccount{Account: r.Administrator, Locked: "N"})
		if f.foreignInventory {
			all = append(all, mysqlMaintenanceAccount{Account: core.DatabaseBackupDefiner{User: r.Administrator.User, Host: "%"}})
		}
		sort.Slice(all, func(i, j int) bool { return mysqlAuthorizationLess(all[i].Account, all[j].Account) })
		lines := []string{}
		for _, a := range all {
			var v any = []string{a.Account.User, a.Account.Host}
			if strings.Contains(sql, "JSON_OBJECT") {
				v = a.Account
			}
			raw, _ := json.Marshal(v)
			lines = append(lines, string(raw))
		}
		return strings.Join(lines, "\n"), nil
	}
	for _, a := range m.source.Accounts {
		if sql == mysqlAuthorizationNodeSQL(a.Account, false) {
			lock := a.Locked
			if f.badNode && a.Account.User == "root" {
				lock = "N"
			}
			return authorizationRows([]any{"identity", a.Account.User, a.Account.Host, strings.Repeat("N", len(mysqlAuthorizationGlobals)), lock, nil}), nil
		}
	}
	return m.own(context.Background(), sql)
}

func (f *maintenanceProjectionModel) projected(t *testing.T) mysqlBackupClient {
	t.Helper()
	c, e := mysqlMaintenanceRestoreClientAt(context.Background(), f.admin.base, f.admin.op, f.client)
	if e != nil {
		t.Fatal(e)
	}
	return c
}

func TestMySQLMaintenanceProjectionPreservesOriginalGraph(t *testing.T) {
	var first mysqlRehearsalPrivilegeContext
	for _, phase := range []string{"prepared", "quiescent"} {
		t.Run(phase, func(t *testing.T) {
			f := maintenanceProjectionFixture(t, phase)
			client := f.projected(t)
			m := f.admin
			in := mysqlRehearsalRequest{JobID: m.op.JobID, AttemptID: core.ID(), Server: m.op.Server, Database: m.op.Database, Backup: m.op.Backup}
			c, e := observeMySQLRehearsalPrivilegesProjected(in, client.query, true, client.maintenance)
			if e != nil {
				t.Fatal(e)
			}
			if len(c.Graph.Nodes) != 3 || c.Maintenance == nil || !validMySQLMaintenancePrivilegeOrigin(in, c.Maintenance) {
				t.Fatal("not exact original inventory")
			}
			legitimate := false
			for _, n := range c.Graph.Nodes {
				if n.Account == c.Maintenance.Administrator {
					t.Fatal("temporary ALL copied")
				}
				legitimate = legitimate || n.Account.User == "p_m_legitimate"
				for _, row := range n.Rows {
					var fields []any
					json.Unmarshal([]byte(row), &fields)
					if fields[0] == "identity" && n.Account.User == "root" && fields[4] != "N" {
						t.Fatal("owned root lock was recorded as original")
					}
				}
			}
			if !legitimate {
				t.Fatal("legitimate prefix omitted")
			}
			c.Environment = &mysqlRehearsalEnvironment{}
			if e = validateMySQLMaintenancePrivilegeGraph(in, c); e != nil {
				t.Fatal(e)
			}
			if phase == "prepared" {
				first = c
			} else if !reflect.DeepEqual(first.Graph, c.Graph) || first.SourceAuthorization.SHA256 != c.SourceAuthorization.SHA256 {
				t.Fatal("maintenance changed original authorization graph")
			}
		})
	}
}

func TestMySQLMaintenanceProjectionRefusesForeignState(t *testing.T) {
	for _, kind := range []string{"prepared-lock", "foreign-auth", "foreign-global", "unowned-phase", "ready-identity", "mandatory-reference", "object-reference", "new-alias", "wrong-node-lock", "changed-origin"} {
		t.Run(kind, func(t *testing.T) {
			phase := "quiescent"
			if kind == "prepared-lock" {
				phase = "prepared"
			}
			f := maintenanceProjectionFixture(t, phase)
			client := f.projected(t)
			m := f.admin
			switch kind {
			case "prepared-lock":
				for i, a := range m.source.Accounts {
					if a.Account.User == "root" {
						m.source.Accounts[i].Locked = "Y"
					}
				}
			case "foreign-auth":
				m.source.Accounts[0].AuthSHA = core.Hash("foreign password change")
			case "foreign-global":
				m.source.ReadOnly = 1
			case "unowned-phase":
				g := f.guard
				g.Phase = "locking"
				_ = writeJSON(filepath.Join(m.base, m.op.JobID+".maintenance.json"), g)
			case "ready-identity":
				m.foreign = true
			case "mandatory-reference":
				f.badRole = true
			case "object-reference":
				m.dependency = true
			case "new-alias":
				f.foreignInventory = true
			case "wrong-node-lock":
				f.badNode = true
			case "changed-origin":
				client.maintenance.origin.Accounts = append([]mysqlMaintenancePrivilegeAccount{}, client.maintenance.origin.Accounts...)
				client.maintenance.origin.Accounts[0].Locked = "N"
				client.maintenance.origin.Binding = mysqlMaintenancePrivilegeOriginBinding(client.maintenance.origin)
			}
			before, _ := os.ReadFile(filepath.Join(m.base, m.op.JobID+".maintenance.json"))
			e := client.maintenance.fence(context.Background())
			if kind == "new-alias" || kind == "wrong-node-lock" {
				if e != nil {
					t.Fatal(e)
				}
				in := mysqlRehearsalRequest{JobID: m.op.JobID, AttemptID: core.ID(), Server: m.op.Server, Database: m.op.Database, Backup: m.op.Backup}
				_, e = observeMySQLRehearsalPrivilegesProjected(in, client.query, true, client.maintenance)
			}
			if e == nil {
				t.Fatal("foreign or unowned state normalized", kind)
			}
			after, _ := os.ReadFile(filepath.Join(m.base, m.op.JobID+".maintenance.json"))
			if string(before) != string(after) {
				t.Fatal("refusal rewrote original guard")
			}
		})
	}
}

func TestMySQLMaintenanceProjectionSealedGraphOrigin(t *testing.T) {
	f := maintenanceProjectionFixture(t, "quiescent")
	client := f.projected(t)
	m := f.admin
	in := mysqlRehearsalRequest{JobID: m.op.JobID, AttemptID: core.ID(), Server: m.op.Server, Database: m.op.Database, Backup: m.op.Backup}
	c, e := observeMySQLRehearsalPrivilegesProjected(in, client.query, true, client.maintenance)
	if e != nil {
		t.Fatal(e)
	}
	c.Environment = &mysqlRehearsalEnvironment{}
	for _, kind := range []string{"missing-subject", "replace-job", "temporary-node", "alter-original-lock", "extra-subject"} {
		t.Run(kind, func(t *testing.T) {
			raw, _ := json.Marshal(c)
			var changed mysqlRehearsalPrivilegeContext
			json.Unmarshal(raw, &changed)
			switch kind {
			case "missing-subject":
				changed.Graph.Nodes = changed.Graph.Nodes[1:]
			case "replace-job":
				changed.Maintenance.JobID = core.ID()
				changed.Maintenance.Binding = mysqlMaintenancePrivilegeOriginBinding(*changed.Maintenance)
			case "temporary-node":
				changed.Graph.Nodes[0].Account = changed.Maintenance.Administrator
			case "alter-original-lock":
				changed.Maintenance.Accounts[0].Locked = "N"
				changed.Maintenance.Binding = mysqlMaintenancePrivilegeOriginBinding(*changed.Maintenance)
			case "extra-subject":
				changed.Graph.Nodes = append(changed.Graph.Nodes, changed.Graph.Nodes[0])
			}
			if validateMySQLMaintenancePrivilegeGraph(in, changed) == nil {
				t.Fatal("unsealed source graph accepted")
			}
		})
	}
}

func TestMySQLMaintenanceProjectionOwnedInventoryExtraBound(t *testing.T) {
	all := []string{}
	for i := 0; i < mysqlAuthorizationMaxNodes+1; i++ {
		raw, _ := json.Marshal([]string{"a" + core.Hash(string(rune(i)))[:24], "localhost"})
		all = append(all, string(raw))
	}
	query := func(string) (string, error) { return strings.Join(all, "\n"), nil }
	if _, e := mysqlAuthorizationInventory(query); e == nil {
		t.Fatal("ordinary 512 node bound enlarged")
	}
	if got, e := mysqlAuthorizationInventoryBound(query, true); e != nil || len(got) != 513 {
		t.Fatal("owned temporary 513th entry not admitted for exact removal", e)
	}
	all = append(all, authorizationRows([]any{"foreign_extra", "localhost"}))
	if _, e := mysqlAuthorizationInventoryBound(query, true); e == nil {
		t.Fatal("more than one extra admitted")
	}
}
