//go:build linux

package executor

import (
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func applicationPrivilegeFixture(t *testing.T, mandatory bool) (mysqlRehearsalRequest, mysqlRehearsalPrivilegeContext) {
	t.Helper()
	a := core.DatabaseBackupDefiner{User: "def'@\\", Host: "localhost"}
	r := core.DatabaseBackupDefiner{User: "leaf", Host: "%"}
	in := authorizationRequest(t, a)
	rows := authorizationIdentity(a) + "\n" + authorizationRows([]any{"database", "outside\\_schema", "Y" + strings.Repeat("N", 18)}, []any{"table", "outside_schema", "absent_table", "Select", "Update"}, []any{"column", "outside_schema", "absent_table", "c`x", "Update"}, []any{"routine", "outside_schema", "absent_routine", "PROCEDURE", "Execute,Grant"}, []any{"dynamic", "BACKUP_ADMIN", "N"}, []any{"role", r.User, r.Host, "Y"}, []any{"default_role", r.User, r.Host}, []any{"proxy", r.User, r.Host, "1"})
	global := `["8.0.46",1,0,""]`
	if mandatory {
		global = `["8.0.46",1,0,"leaf@%"]`
	}
	c, e := captureMySQLRehearsalPrivileges(in, func(sql string) (string, error) {
		if strings.Contains(sql, "@@version") {
			return global, nil
		}
		if sql == "SELECT JSON_ARRAY(User,Host) FROM mysql.user;\n" {
			return authorizationRows([]any{a.User, a.Host}, []any{r.User, r.Host}), nil
		}
		if sql == mysqlAuthorizationNodeSQL(a, false) {
			return rows, nil
		}
		if sql == mysqlAuthorizationNodeSQL(r, false) {
			return authorizationIdentity(r), nil
		}
		return "", errors.New("unexpected fixture SQL")
	})
	if e != nil {
		t.Fatal(e)
	}
	in.Privileges, e = mysqlRehearsalPrivilegeReferenceFor(in, c)
	if e != nil {
		t.Fatal(e)
	}
	return in, c
}

func TestMySQLRehearsalMetadataClosedTransactionAndScope(t *testing.T) {
	in, c := applicationPrivilegeFixture(t, false)
	sql, e := mysqlRehearsalPrivilegeMetadataSQL(in, c)
	if e != nil {
		t.Fatal(e)
	}
	for _, fragment := range []string{"START TRANSACTION;", "COMMIT;FLUSH PRIVILEGES;", "INSERT INTO mysql.db", "INSERT INTO mysql.tables_priv", "INSERT INTO mysql.columns_priv", "INSERT INTO mysql.procs_priv", "INSERT INTO mysql.global_grants", "INSERT INTO mysql.role_edges", "INSERT INTO mysql.default_roles", "INSERT INTO mysql.proxies_priv", "account_locked='Y'", "JSON_REMOVE(COALESCE(User_attributes,JSON_OBJECT()),'$.Restrictions')", mysqlUTF8Literal("outside_schema"), mysqlUTF8Literal("absent_routine")} {
		if !strings.Contains(sql, fragment) {
			t.Fatal("missing exact grant metadata", fragment)
		}
	}
	for _, fragment := range []string{"GRANT ALL", "CREATE TABLE", "CREATE PROCEDURE", "CREATE DATABASE", "authentication_string", "plugin=", "password", "UPDATE mysql.user SET User_attributes="} {
		if strings.Contains(sql, fragment) {
			t.Fatal("unexpected authentication/dummy object", fragment)
		}
	}
	if strings.Count(sql, "START TRANSACTION;") != 1 || strings.Count(sql, "COMMIT;") != 1 {
		t.Fatal("metadata split across partial transactions")
	}
	c.GraphSHA256 = core.Hash("changed")
	if _, e = mysqlRehearsalPrivilegeMetadataSQL(in, c); e == nil {
		t.Fatal("foreign graph rendered")
	}
}

func TestMySQLRehearsalApplicationRequiresExactGrantEnginesAndDynamics(t *testing.T) {
	in, c := applicationPrivilegeFixture(t, false)
	lines := []string{}
	for _, n := range mysqlPrivilegeTables {
		lines = append(lines, n+"\tInnoDB")
	}
	raw := strings.Join(lines, "\n")
	if e := verifyMySQLPrivateGrantTables(func(string) (string, error) { return raw, nil }); e != nil {
		t.Fatal(e)
	}
	for _, v := range []string{strings.Replace(raw, "InnoDB", "MyISAM", 1), raw + "\nunknown\tInnoDB", strings.Join(lines[1:], "\n"), ""} {
		if verifyMySQLPrivateGrantTables(func(string) (string, error) { return v, nil }) == nil {
			t.Fatal("incomplete/nontransactional metadata accepted")
		}
	}
	ps, e := mysqlRehearsalAdministratorPrivileges(in, c)
	if e != nil {
		t.Fatal(e)
	}
	rows := []string{"Select\tTables\tSelect rows"}
	for _, p := range ps {
		rows = append(rows, p+"\tServer Admin\tDynamic privilege")
	}
	registry := strings.Join(rows, "\n")
	if e = verifyMySQLRehearsalDynamicRegistry(in, c, func(string) (string, error) { return registry, nil }); e != nil {
		t.Fatal(e)
	}
	// Real SHOW PRIVILEGES dynamics have empty comments; the generic client
	// trims the final tab. No other malformed/truncated registry line is accepted.
	trimmed := strings.TrimSpace(strings.ReplaceAll(registry, "Dynamic privilege", ""))
	if e = verifyMySQLRehearsalDynamicRegistry(in, c, func(string) (string, error) { return trimmed, nil }); e != nil {
		t.Fatal("terminal empty dynamic comment", e)
	}
	if verifyMySQLRehearsalDynamicRegistry(in, c, func(string) (string, error) {
		return strings.Replace(registry, "\tServer Admin\tDynamic privilege", "\tServer Admin", 1), nil
	}) == nil {
		t.Fatal("nonterminal missing comment accepted")
	}

	for _, r := range []string{strings.Replace(registry, "BACKUP_ADMIN", "OTHER_PLUGIN", 1), registry + "\n" + rows[0], ""} {
		if verifyMySQLRehearsalDynamicRegistry(in, c, func(string) (string, error) { return r, nil }) == nil {
			t.Fatal("unknown/ambiguous dynamic registry accepted")
		}
	}
}

func TestMySQLRehearsalPrivateInventoryAndOnlyOwnedAdministratorExcluded(t *testing.T) {
	in, c := applicationPrivilegeFixture(t, true)
	admin := in.Privileges.Administrator
	fresh := authorizationRows([]any{admin, "localhost"}, []any{"root", "localhost"}, []any{"mysql.sys", "localhost"}, []any{"mysql.session", "localhost"}, []any{"mysql.infoschema", "localhost"})
	missing, drop, e := mysqlRehearsalPrivateInventory(in, c, func(string) (string, error) { return fresh, nil }, true)
	if e != nil || len(missing) != 2 || len(drop) != 4 {
		t.Fatal(missing, drop, e)
	}
	if _, _, e = mysqlRehearsalApplicationSQL(in, c, missing, drop); e != nil {
		t.Fatal(e)
	}
	if _, _, e = mysqlRehearsalApplicationSQL(in, c, append(missing, missing[0]), drop); e == nil {
		t.Fatal("duplicate/misordered creation")
	}
	if _, _, e = mysqlRehearsalApplicationSQL(in, c, missing, append(drop, core.DatabaseBackupDefiner{User: "unknown", Host: "localhost"})); e == nil {
		t.Fatal("unowned drop")
	}
	if _, _, e = mysqlRehearsalPrivateInventory(in, c, func(string) (string, error) {
		return fresh + "\n" + authorizationRows([]any{"unknown", "localhost"}), nil
	}, true); e == nil {
		t.Fatal("unexpected initial account adopted")
	}
	final := authorizationRows([]any{admin, "localhost"})
	for _, n := range c.Graph.Nodes {
		final += "\n" + authorizationRows([]any{n.Account.User, n.Account.Host})
	}
	if _, _, e = mysqlRehearsalPrivateInventory(in, c, func(string) (string, error) { return final, nil }, false); e != nil {
		t.Fatal(e)
	}
	if _, _, e = mysqlRehearsalPrivateInventory(in, c, func(string) (string, error) {
		return final + "\n" + authorizationRows([]any{"unknown", "localhost"}), nil
	}, false); e == nil {
		t.Fatal("extra final account ignored")
	}
	queried := ""
	q := mysqlRehearsalContextQuery(in, c, func(sql string) (string, error) { queried = sql; return "", nil })
	q("SELECT JSON_ARRAY(User,Host) FROM mysql.user;\n")
	if !strings.Contains(queried, mysqlDefinerWhere(core.DatabaseBackupDefiner{User: admin, Host: "localhost"})) || !strings.Contains(queried, "WHERE NOT (") {
		t.Fatal("mandatory observer excluded non-owned principals")
	}
	// Missing root is safe only when the complete source inventory lacks root.
	raw, _ := adminFixtureQueries(in, c)
	raw = strings.TrimSuffix(raw, "1\t1") + "0\t0"
	if e = verifyMySQLRehearsalAdministrator(in, c, func(string) (string, error) { return raw, nil }); e != nil {
		t.Fatal(e)
	}
	ordinary, context := emptyPrivilegeFixture(t)
	ordinaryRaw, _ := adminFixtureQueries(ordinary, context)
	ordinaryRaw = strings.TrimSuffix(ordinaryRaw, "1\t1") + "0\t0"
	if verifyMySQLRehearsalAdministrator(ordinary, context, func(string) (string, error) { return ordinaryRaw, nil }) == nil {
		t.Fatal("missing ordinary root accepted")
	}
	for _, state := range []string{"1\t0", "2\t2"} {
		v := strings.TrimSuffix(raw, "0\t0") + state
		if verifyMySQLRehearsalAdministrator(in, c, func(string) (string, error) { return v, nil }) == nil {
			t.Fatal("unlocked/ambiguous root accepted")
		}
	}
}

func TestMySQLRehearsalApplicationIntentBindsOriginalStageAndSQL(t *testing.T) {
	in, c := applicationPrivilegeFixture(t, false)
	root := privateFixtureDir(t)
	missing := []core.DatabaseBackupDefiner{}
	for _, n := range c.Graph.Nodes {
		missing = append(missing, n.Account)
	}
	drop := []core.DatabaseBackupDefiner{}
	before, after, e := mysqlRehearsalApplicationSQL(in, c, missing, drop)
	if e != nil {
		t.Fatal(e)
	}
	rec := mysqlRehearsalRecord{Request: in, Binding: mysqlRehearsalBinding(in), BinarySHA256: core.Hash("binary"), InvocationID: strings.Repeat("a", 32)}
	a := mysqlRehearsalPrivilegeApplication{Format: 1, RequestBinding: rec.Binding, ContextBinding: c.Binding, GraphSHA256: c.GraphSHA256, InvocationID: rec.InvocationID, BinarySHA256: rec.BinarySHA256, Missing: missing, DropBuiltin: drop, Before: "applying", BeforeSQLSHA256: core.Hash(before), AfterSQLSHA256: core.Hash(after)}
	if e = writeJSON(filepath.Join(root, "privilege-application.json"), a); e != nil {
		t.Fatal(e)
	}
	if _, e = readMySQLRehearsalPrivilegeApplication(root, in, c, rec); e != nil {
		t.Fatal(e)
	}
	saved, _ := os.ReadFile(filepath.Join(root, "privilege-application.json"))
	for _, field := range []string{"request", "binary", "invocation", "graph", "SQL", "phase", "missing"} {
		t.Run(field, func(t *testing.T) {
			var bad mysqlRehearsalPrivilegeApplication
			json.Unmarshal(saved, &bad)
			switch field {
			case "request":
				bad.RequestBinding = core.Hash("other")
			case "binary":
				bad.BinarySHA256 = core.Hash("other")
			case "invocation":
				bad.InvocationID = strings.Repeat("b", 32)
			case "graph":
				bad.GraphSHA256 = core.Hash("other")
			case "SQL":
				bad.BeforeSQLSHA256 = core.Hash("other")
			case "phase":
				bad.After = "applying"
			case "missing":
				bad.Missing = append(bad.Missing, bad.Missing[0])
			}
			writeJSON(filepath.Join(root, "privilege-application.json"), bad)
			if _, e := readMySQLRehearsalPrivilegeApplication(root, in, c, rec); e == nil {
				t.Fatal("changed application intent accepted")
			}
		})
	}
}
