//go:build linux

package executor

import (
	"encoding/json"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"strings"
	"testing"
)

func authorizationRequest(t *testing.T, roots ...core.DatabaseBackupDefiner) mysqlRehearsalRequest {
	t.Helper()
	in := rehearsalTestRequest()
	objects := core.DatabaseBackupStoredObjects{Format: 1, Views: int64(len(roots)), Definers: roots}
	var err error
	in.Backup.Provenance.StoredObjectsJSON, err = core.EncodeDatabaseBackupStoredObjects(objects)
	if err != nil {
		t.Fatal(err)
	}
	return in
}

func authorizationIdentity(a core.DatabaseBackupDefiner) string {
	b, _ := json.Marshal([]any{"identity", a.User, a.Host, strings.Repeat("N", 31), "Y", nil})
	return string(b)
}

func authorizationRows(rows ...[]any) string {
	lines := []string{}
	for _, row := range rows {
		b, _ := json.Marshal(row)
		lines = append(lines, string(b))
	}
	return strings.Join(lines, "\n")
}

func TestMySQLRestoreAuthorizationReachableGraph(t *testing.T) {
	root := core.DatabaseBackupDefiner{User: "def'@\\", Host: "localhost"}
	parent := core.DatabaseBackupDefiner{User: "parent", Host: "%"}
	leaf := core.DatabaseBackupDefiner{User: "leaf", Host: "%"}
	inactive := core.DatabaseBackupDefiner{User: "inactive", Host: "%"}
	in := authorizationRequest(t, root)
	data := map[core.DatabaseBackupDefiner]string{
		root:     authorizationIdentity(root) + "\n" + authorizationRows([]any{"role", parent.User, parent.Host, "N"}, []any{"role", inactive.User, inactive.Host, "N"}, []any{"default_role", parent.User, parent.Host}),
		parent:   authorizationIdentity(parent) + "\n" + authorizationRows([]any{"role", leaf.User, leaf.Host, "N"}),
		leaf:     authorizationIdentity(leaf) + "\n" + authorizationRows([]any{"table", "other_schema", "line\nbreak", "Select", ""}),
		inactive: authorizationIdentity(inactive),
	}
	query := func(sql string) (string, error) {
		if strings.Contains(sql, "@@version") {
			return `["8.0.46",1,0,""]`, nil
		}
		if sql == "SELECT JSON_ARRAY(User,Host) FROM mysql.user;\n" {
			names := []string{}
			for name := range data {
				names = append(names, authorizationRows([]any{name.User, name.Host}))
			}
			return strings.Join(names, "\n"), nil
		}
		for a, raw := range data {
			if sql == mysqlAuthorizationNodeSQL(a, false) {
				return raw, nil
			}
		}
		return "", errors.New("unexpected account query")
	}
	want, err := captureMySQLRestoreAuthorization(in, query)
	if err != nil || want.Nodes != 4 || want.Mode != "reachable_roles_and_proxies" {
		t.Fatalf("complete nested and inactive role graph: %+v %v", want, err)
	}
	for _, tc := range []struct {
		name  string
		who   core.DatabaseBackupDefiner
		extra []any
	}{
		{"leaf grant", leaf, []any{"dynamic", "BACKUP_ADMIN", "N"}},
		{"inactive role grant", inactive, []any{"column", "other_schema", "line\nbreak", "a", "Update"}},
		{"default role", root, []any{"default_role", inactive.User, inactive.Host}},
		{"role edge", parent, []any{"role", inactive.User, inactive.Host, "Y"}},
		{"proxy", root, []any{"proxy", leaf.User, leaf.Host, "0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			old := data[tc.who]
			data[tc.who] += "\n" + authorizationRows(tc.extra)
			defer func() { data[tc.who] = old }()
			got, err := captureMySQLRestoreAuthorization(in, query)
			if err != nil || got.SHA256 == want.SHA256 {
				t.Fatalf("changed authorization accepted unchanged: %+v %v", got, err)
			}
		})
	}
	// Row order is not authorization content. A cycle terminates but is bound.
	data[root] = authorizationRows([]any{"default_role", parent.User, parent.Host}, []any{"role", inactive.User, inactive.Host, "N"}, []any{"role", parent.User, parent.Host, "N"}) + "\n" + authorizationIdentity(root)
	got, err := captureMySQLRestoreAuthorization(in, query)
	if err != nil || got.SHA256 != want.SHA256 {
		t.Fatalf("query order changed digest: %v", err)
	}
	data[leaf] += "\n" + authorizationRows([]any{"role", root.User, root.Host, "N"})
	got, err = captureMySQLRestoreAuthorization(in, query)
	if err != nil || got.Nodes != 4 || got.SHA256 == want.SHA256 {
		t.Fatalf("cycle not bounded/bound: %+v %v", got, err)
	}
}

func TestMySQLRestoreAuthorizationRejectsIncompleteOrChangingGraph(t *testing.T) {
	a := core.DatabaseBackupDefiner{User: "definer", Host: "localhost"}
	in := authorizationRequest(t, a)
	for name, raw := range map[string]string{
		"absent": "", "unknown": authorizationIdentity(a) + "\n[\"future\"]", "duplicate": authorizationIdentity(a) + "\n" + authorizationIdentity(a),
		"wrong account": authorizationIdentity(core.DatabaseBackupDefiner{User: "other", Host: a.Host}),
		"invalid role":  authorizationIdentity(a) + "\n[\"role\",\"x\",\"localhost\",\"maybe\"]",
		"truncated":     authorizationIdentity(a) + "\n[", "too large": strings.Repeat("x", 65537),
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := parseMySQLAuthorizationNode(raw, a, false); err == nil {
				t.Fatal("incomplete metadata accepted")
			}
		})
	}
	reads := 0
	if _, err := captureMySQLRestoreAuthorization(in, func(sql string) (string, error) {
		if strings.Contains(sql, "@@version") {
			return `["8.0.46",0,0,""]`, nil
		}
		reads++
		return authorizationIdentity(a) + "\n" + authorizationRows([]any{"dynamic", fmt.Sprint(reads), "N"}), nil
	}); err == nil || reads != 2 {
		t.Fatal("unstable observations bound", err, reads)
	}
	if _, err := captureMySQLRestoreAuthorization(in, func(string) (string, error) { return "", errors.New("unavailable") }); err == nil {
		t.Fatal("query error ignored")
	}
	count := 0
	if _, err := observeMySQLRestoreAuthorization(in, func(sql string) (string, error) {
		if strings.Contains(sql, "@@version") {
			return `["8.0.46",0,0,""]`, nil
		}
		name := a
		if count > 0 {
			name.User = fmt.Sprintf("role_%d", count)
		}
		count++
		return authorizationIdentity(name) + "\n" + authorizationRows([]any{"role", fmt.Sprintf("role_%d", count), "localhost", "N"}), nil
	}); err == nil || count != 512 {
		t.Fatal("unbounded role graph", err, count)
	}
}

func TestMySQLRestoreAuthorizationMandatoryAndControlledApplication(t *testing.T) {
	a := core.DatabaseBackupDefiner{User: "definer", Host: "localhost"}
	role := core.DatabaseBackupDefiner{User: "implicit'@\\role", Host: "%"}
	in := authorizationRequest(t, a)
	query := func(sql string) (string, error) {
		switch sql {
		case "SELECT JSON_ARRAY(@@version,@@GLOBAL.partial_revokes,@@GLOBAL.activate_all_roles_on_login,@@GLOBAL.mandatory_roles);\n":
			return `["8.0.46",1,1,"'implicit''@\\role'@'%'"]`, nil
		case "SELECT JSON_ARRAY(User,Host) FROM mysql.user;\n":
			return authorizationRows([]any{a.User, a.Host}, []any{role.User, role.Host}), nil
		case mysqlAuthorizationNodeSQL(a, false):
			return authorizationIdentity(a), nil
		case mysqlAuthorizationNodeSQL(role, false):
			return authorizationIdentity(role), nil
		}
		return "", errors.New("unhandled")
	}
	got, err := captureMySQLRestoreAuthorization(in, query)
	if err != nil || got.Mode != "mandatory_roles_all_principals" || got.Nodes != 2 {
		t.Fatalf("mandatory role outside edges omitted: %+v %v", got, err)
	}
	app := core.DatabaseBackupDefiner{User: in.Database.Username, Host: "localhost"}
	if app.User == "" {
		app.User = "db_app"
		in.Database.Username = app.User
	}
	in = authorizationRequest(t, app)
	in.Database.Username = app.User
	sql := mysqlAuthorizationNodeSQL(app, true)
	if strings.Contains(sql, "authentication_string") || strings.Contains(sql, "password") || strings.Contains(sql, "FROM mysql.db") || strings.Contains(sql, "account_locked") {
		t.Fatal("maintenance-owned credentials/grants read as external metadata")
	}
	identity := authorizationRows([]any{"identity", app.User, app.Host, "controlled_application", nil, nil})
	if _, _, err := parseMySQLAuthorizationNode(identity, app, true); err != nil {
		t.Fatal(err)
	}
	if _, refs, err := parseMySQLAuthorizationNode(identity+"\n"+authorizationRows([]any{"role", role.User, role.Host, "N"}), app, true); err != nil || len(refs) != 1 {
		t.Fatal("application role relationship hidden", err)
	}
	if _, _, err := parseMySQLAuthorizationNode(identity+"\n"+authorizationRows([]any{"dynamic", "SUPER", "N"}), app, true); err == nil {
		t.Fatal("unexpected controlled grant accepted")
	}
}

func TestMySQLRestoreAuthorizationPlanFormatsAndNoDefiners(t *testing.T) {
	_, j := restoreGuardFixture(t)
	p := j.Restore.Plan
	old, _ := json.Marshal(p)
	if strings.Contains(string(old), "current_target_authorization") || !validRestoreRehearsalPlan(p) {
		t.Fatal("old plan wire contract changed")
	}
	a, err := captureMySQLRestoreAuthorization(p.Request, func(string) (string, error) { t.Fatal("empty object inventory queried SQL"); return "", nil })
	if err != nil || a.Nodes != 0 || !validMySQLRestoreAuthorization(p.Request, a) {
		t.Fatal(err)
	}
	p.Format = 2
	p.CurrentTargetAuthorization = a
	p.Binding = restoreRehearsalPlanBinding(p)
	if !validRestoreRehearsalPlan(p) {
		t.Fatal("new plan rejected")
	}
	for _, name := range []string{"format1 with snapshot", "format2 missing snapshot", "digest", "basis", "observed", "roots"} {
		t.Run(name, func(t *testing.T) {
			raw, _ := json.Marshal(p)
			var changed mysqlRestoreRehearsalPlan
			json.Unmarshal(raw, &changed)
			switch name {
			case "format1 with snapshot":
				changed.Format = 1
			case "format2 missing snapshot":
				changed.CurrentTargetAuthorization = nil
			case "digest":
				changed.CurrentTargetAuthorization.SHA256 = core.Hash("other")
			case "basis":
				changed.CurrentTargetAuthorization.Basis = "backup_history"
			case "observed":
				changed.CurrentTargetAuthorization.ObservedAt = "unknown"
			case "roots":
				changed.CurrentTargetAuthorization.Roots = nil
			}
			changed.Binding = restoreRehearsalPlanBinding(changed)
			if validRestoreRehearsalPlan(changed) {
				t.Fatal("invalid plan accepted")
			}
		})
	}
	// Even a well-formed replacement snapshot cannot replace a persisted guard.
	j.Restore.Plan = p
	base := privateFixtureDir(t)
	if err := saveOverwriteJournal(base, j); err != nil {
		t.Fatal(err)
	}
	j.Restore.Plan.CurrentTargetAuthorization.ObservedAt = "2020-01-01T00:00:00Z"
	j.Restore.Plan.Binding = restoreRehearsalPlanBinding(j.Restore.Plan)
	if err := saveOverwriteJournal(base, j); err == nil {
		t.Fatal("original conditions refreshed")
	}
}
