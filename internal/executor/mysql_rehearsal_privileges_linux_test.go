//go:build linux

package executor

import (
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"strings"
	"testing"
)

func TestMySQLRehearsalPrivilegesCaptureFullApplicationAndOriginalBinding(t *testing.T) {
	a := core.DatabaseBackupDefiner{User: "db_application", Host: "localhost"}
	role := core.DatabaseBackupDefiner{User: "reader'@\\", Host: "%"}
	in := authorizationRequest(t, a)
	in.Database.Username = a.User
	identity := authorizationIdentity(a)
	bits := strings.Repeat("N", 19)
	bits = "Y" + bits[1:]
	app := identity + "\n" + authorizationRows([]any{"database", "other\\_schema", bits}, []any{"role", role.User, role.Host, "N"}, []any{"default_role", role.User, role.Host})
	query := func(sql string) (string, error) {
		if strings.Contains(sql, "@@version") {
			return `["8.0.46",0,0,""]`, nil
		}
		if sql == mysqlAuthorizationNodeSQL(a, false) {
			return app, nil
		}
		if sql == mysqlAuthorizationNodeSQL(role, false) {
			return authorizationIdentity(role), nil
		}
		return "", errors.New("unexpected query or normalized credentials request")
	}
	c, err := captureMySQLRehearsalPrivileges(in, query)
	if err != nil || len(c.Graph.Nodes) != 2 {
		t.Fatal(err)
	}
	if err = validateMySQLRehearsalPrivileges(in, c); err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(c.Graph)
	foundDatabase := false
	for _, node := range c.Graph.Nodes {
		if node.Account != a {
			continue
		}
		for _, row := range node.Rows {
			var fields []any
			json.Unmarshal([]byte(row), &fields)
			if fields[0] == "database" && fields[1] == "other\\_schema" && fields[2] == bits {
				foundDatabase = true
			}
		}
	}
	if !foundDatabase || strings.Contains(string(encoded), "controlled_application") {
		t.Fatal("full application privileges lost")
	}
	if mysqlRehearsalGraphSHA(c.Graph) == c.SourceAuthorization.SHA256 {
		t.Fatal("full graph collapsed into maintenance-normalized checkpoint")
	}
	if err = verifyMySQLRehearsalPrivileges(in, c, query); err != nil {
		t.Fatal("same private permissions refused", err)
	}
	changed := in
	changed.AttemptID = core.ID()
	if validateMySQLRehearsalPrivileges(changed, c) == nil {
		t.Fatal("profile reassigned to another attempt")
	}
	for _, what := range []string{"missing role", "extra principal", "changed scope", "unknown grant", "global mode", "binding"} {
		t.Run(what, func(t *testing.T) {
			raw, _ := json.Marshal(c)
			var other mysqlRehearsalPrivilegeContext
			json.Unmarshal(raw, &other)
			switch what {
			case "missing role":
				other.Graph.Nodes = other.Graph.Nodes[:1]
			case "extra principal":
				other.Graph.Nodes = append(other.Graph.Nodes, mysqlAuthorizationNode{Account: core.DatabaseBackupDefiner{User: "zz_extra", Host: "%"}, Rows: []string{authorizationIdentity(core.DatabaseBackupDefiner{User: "zz_extra", Host: "%"})}})
				other.SourceAuthorization.Nodes++
			case "changed scope":
				other.Graph.Nodes[0].Rows[0] = strings.ReplaceAll(other.Graph.Nodes[0].Rows[0], "other", "unknown")
			case "unknown grant":
				other.Graph.Nodes[0].Rows = append(other.Graph.Nodes[0].Rows, `["dynamic","FILE;DROP USER root","N"]`)
			case "global mode":
				other.Graph.Globals[2] = float64(1)
			case "binding":
				other.Binding = core.Hash("different")
			}
			if what != "binding" {
				other.Binding = mysqlRehearsalPrivilegeBinding(other)
			}
			if validateMySQLRehearsalPrivileges(in, other) == nil {
				t.Fatal("changed original context accepted")
			}
		})
	}
	// A target account can be unlocked; a private clone must remain locked.
	app = strings.Replace(app, `,"Y",null]`, `,"N",null]`, 1)
	c, err = captureMySQLRehearsalPrivileges(in, query)
	if err != nil {
		t.Fatal(err)
	}
	app = strings.Replace(app, `,"N",null]`, `,"Y",null]`, 1)
	if err = verifyMySQLRehearsalPrivileges(in, c, query); err != nil {
		t.Fatal("source lock incorrectly treated as source credentials", err)
	}
}

func TestMySQLRehearsalPrivilegesClosedTypedScopesAndDefaults(t *testing.T) {
	a := core.DatabaseBackupDefiner{User: "def'@\\", Host: "localhost"}
	r1 := core.DatabaseBackupDefiner{User: "role_one", Host: "%"}
	r2 := core.DatabaseBackupDefiner{User: "role_two", Host: "localhost"}
	flags := []byte(strings.Repeat("N", 31))
	flags[0], flags[10] = 'Y', 'Y'
	identity := authorizationRows([]any{"identity", a.User, a.Host, string(flags), "Y", []any{map[string]any{"Database": "literal_schema", "Privileges": []any{"SELECT"}}}})
	dbflags := []byte(strings.Repeat("N", 19))
	dbflags[0], dbflags[6] = 'Y', 'Y'
	rows := identity + "\n" + authorizationRows([]any{"database", "literal\\_schema", string(dbflags)}, []any{"table", "quoted`schema", "line\nbreak", "Select,Grant", "Update"}, []any{"column", "quoted`schema", "line\nbreak", "a`b", "Update"}, []any{"routine", "literal_schema", "proc`x", "PROCEDURE", "Execute,Alter Routine,Grant"}, []any{"dynamic", "BACKUP_ADMIN", "Y"}, []any{"role", r1.User, r1.Host, "Y"}, []any{"role", r2.User, r2.Host, "N"}, []any{"default_role", r1.User, r1.Host}, []any{"default_role", r2.User, r2.Host}, []any{"proxy", r1.User, r1.Host, "1"})
	n, _, err := parseMySQLAuthorizationNode(rows, a, false)
	if err != nil {
		t.Fatal(err)
	}
	p, err := renderMySQLRehearsalPrivileges(mysqlRehearsalPrivilegeGraph{Globals: []any{"8.0.46", float64(1), float64(0), ""}, Nodes: []mysqlAuthorizationNode{n}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"GRANT SELECT ON *.* TO 'def''@\\'@'localhost' WITH GRANT OPTION;", "GRANT BACKUP_ADMIN ON *.*", "GRANT SELECT ON `literal\\_schema`.*"} {
		if !strings.Contains(p.BeforeObjects, want) {
			t.Fatal("missing typed global/schema", want)
		}
	}
	for _, want := range []string{"`quoted``schema`.`line\nbreak`", "UPDATE (`a``b`)", "ON PROCEDURE `literal_schema`.`proc``x`", "REVOKE SELECT ON `literal_schema`.*", "WITH ADMIN OPTION", "GRANT PROXY ON", "SET DEFAULT ROLE 'role_one'@'%','role_two'@'localhost' TO"} {
		if !strings.Contains(p.AfterObjects, want) {
			t.Fatal("missing typed scope", want, p.AfterObjects)
		}
	}
	if strings.Count(p.AfterObjects, "SET DEFAULT ROLE ") != 1 {
		t.Fatal("multiple defaults overwritten instead of combined")
	}
	// Unknown privilege fragments must fail before returning any partial plan.
	for _, extra := range []string{`["dynamic","SELECT;DROP DATABASE x","N"]`, `["table","s","t","Create User",""]`, `["column","s","t","c","Super"]`, `["routine","s","r","EVENT","Execute"]`, `["database","s","Y"]`} {
		t.Run(extra, func(t *testing.T) {
			node, _, e := parseMySQLAuthorizationNode(identity+"\n"+extra, a, false)
			if e != nil {
				t.Fatal(e)
			}
			plan, e := renderMySQLRehearsalPrivileges(mysqlRehearsalPrivilegeGraph{Globals: []any{"8.0.46", float64(1), float64(0), ""}, Nodes: []mysqlAuthorizationNode{node}})
			if e == nil || plan != (mysqlRehearsalPrivilegeSQL{}) {
				t.Fatal("partial or arbitrary SQL returned", e)
			}
		})
	}
}
