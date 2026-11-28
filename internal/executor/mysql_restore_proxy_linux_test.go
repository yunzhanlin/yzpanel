//go:build linux

package executor

import (
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"strings"
	"testing"
)

func TestMySQLRestoreProxySelectorsBindActualInventory(t *testing.T) {
	root := core.DatabaseBackupDefiner{User: "root", Host: "localhost"}
	other := core.DatabaseBackupDefiner{User: "unrelated", Host: "%"}
	in := authorizationRequest(t, root)
	rows := authorizationIdentity(root) + "\n" + authorizationRows([]any{"proxy", "", "", "1"}, []any{"proxy", "missing_selector", "host%", "0"})
	otherRows := authorizationIdentity(other)
	inventory := authorizationRows([]any{root.User, root.Host}, []any{other.User, other.Host})
	queries := []string{}
	query := func(sql string) (string, error) {
		queries = append(queries, sql)
		switch sql {
		case "SELECT JSON_ARRAY(@@version,@@GLOBAL.partial_revokes,@@GLOBAL.activate_all_roles_on_login,@@GLOBAL.mandatory_roles);\n":
			return `["8.0.46",0,0,""]`, nil
		case "SELECT JSON_ARRAY(User,Host) FROM mysql.user;\n":
			return inventory, nil
		case mysqlAuthorizationNodeSQL(root, false):
			return rows, nil
		case mysqlAuthorizationNodeSQL(other, false):
			return otherRows, nil
		}
		return "", errors.New("invented proxy identity or unknown query")
	}
	c, e := captureMySQLRehearsalPrivileges(in, query)
	if e != nil || c.Graph.Mode != "proxy_all_principals" || len(c.Graph.Nodes) != 2 {
		t.Fatal("wildcard proxy dropped or treated as user", e)
	}
	in.Privileges, e = mysqlRehearsalPrivilegeReferenceFor(in, c)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = mysqlRehearsalPrivilegeMetadataSQL(in, c); e != nil {
		t.Fatal("proxy metadata not rendered", e)
	}
	for _, sql := range queries {
		if sql == mysqlAuthorizationNodeSQL(core.DatabaseBackupDefiner{}, false) || sql == mysqlAuthorizationNodeSQL(core.DatabaseBackupDefiner{User: "missing_selector", Host: "host%"}, false) {
			t.Fatal("selector became invented principal")
		}
	}
	before := c.GraphSHA256
	otherRows += "\n" + authorizationRows([]any{"dynamic", "BACKUP_ADMIN", "N"})
	changed, e := captureMySQLRehearsalPrivileges(in, query)
	if e != nil || changed.GraphSHA256 == before {
		t.Fatal("unrelated real principal skipped for wildcard proxy", e)
	}
	for _, bad := range []string{inventory + "\n" + authorizationRows([]any{root.User, root.Host}), "", `["unknown"]`} {
		old := inventory
		inventory = bad
		if _, e = captureMySQLRehearsalPrivileges(in, query); e == nil {
			t.Fatal("incomplete proxy inventory accepted")
		}
		inventory = old
	}
	for _, selector := range []core.DatabaseBackupDefiner{{User: "", Host: ""}, {User: "", Host: "%"}, {User: "x'@\\", Host: "host%"}} {
		raw := authorizationIdentity(root) + "\n" + authorizationRows([]any{"proxy", selector.User, selector.Host, "1"})
		n, refs, e := parseMySQLAuthorizationNode(raw, root, false)
		if e != nil || len(refs) != 0 || !mysqlAuthorizationHasProxy(n) {
			t.Fatal("selector identity changed", e)
		}
	}
	for _, selector := range []core.DatabaseBackupDefiner{{User: strings.Repeat("x", 33), Host: ""}, {User: "x", Host: "bad\n"}} {
		raw := authorizationIdentity(root) + "\n" + authorizationRows([]any{"proxy", selector.User, selector.Host, "1"})
		if _, _, e := parseMySQLAuthorizationNode(raw, root, false); e == nil {
			t.Fatal("malformed selector accepted")
		}
	}
	raw, _ := json.Marshal(c)
	var bad mysqlRehearsalPrivilegeContext
	json.Unmarshal(raw, &bad)
	bad.Graph.Mode = "reachable_roles_and_proxies"
	bad.SourceAuthorization.Mode = bad.Graph.Mode
	bad.GraphSHA256 = mysqlRehearsalGraphSHA(bad.Graph)
	bad.SourceAuthorization.SHA256 = bad.GraphSHA256
	bad.Binding = mysqlRehearsalPrivilegeBinding(bad)
	if validateMySQLRehearsalPrivileges(in, bad) == nil {
		t.Fatal("proxy inventory downgraded to partial closure")
	}
}
