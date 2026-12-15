//go:build linux

package executor

import (
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Credential-free, current-target execution metadata, not archive provenance or
// an authentication clone. The private clone always locks copied principals.
// The normal importer does not yet consume this component.
type mysqlRehearsalPrivilegeGraph struct {
	Format  int                          `json:"format"`
	Mode    string                       `json:"mode"`
	Roots   []core.DatabaseBackupDefiner `json:"roots"`
	Globals []any                        `json:"globals"`
	Nodes   []mysqlAuthorizationNode     `json:"nodes"`
}

type mysqlRehearsalPrivilegeContext struct {
	Format              int                              `json:"format"`
	RequestBinding      string                           `json:"request_binding"`
	SourceAuthorization *mysqlRestoreAuthorization       `json:"source_authorization"`
	Graph               mysqlRehearsalPrivilegeGraph     `json:"graph"`
	GraphSHA256         string                           `json:"graph_sha256"`
	Binding             string                           `json:"binding"`
	Environment         *mysqlRehearsalEnvironment       `json:"environment,omitempty"`
	Maintenance         *mysqlMaintenancePrivilegeOrigin `json:"maintenance,omitempty"`
}

func mysqlRehearsalPrivilegeBinding(c mysqlRehearsalPrivilegeContext) string {
	c.Binding = ""
	raw, _ := json.Marshal(c)
	return core.Hash(string(raw))
}

func mysqlRehearsalGraphSHA(g mysqlRehearsalPrivilegeGraph) string {
	if len(g.Roots) == 0 && len(g.Nodes) == 0 && len(g.Globals) == 0 && g.Mode == "no_definers" {
		return core.Hash("mysql-restore-no-definers-v1")
	}
	raw, _ := json.Marshal(g)
	return core.Hash(string(raw))
}

func mysqlRehearsalControlledAccount(in mysqlRehearsalRequest, a core.DatabaseBackupDefiner) bool {
	return in.Database.Username != "" && a.User == in.Database.Username && (a.Host == "localhost" || a.Host == "127.0.0.1")
}

func mysqlRehearsalNormalizeControlledNode(n mysqlAuthorizationNode) mysqlAuthorizationNode {
	out := mysqlAuthorizationNode{Account: n.Account, Rows: []string{}}
	for _, row := range n.Rows {
		var f []any
		json.Unmarshal([]byte(row), &f)
		switch f[0] {
		case "identity":
			b, _ := json.Marshal([]any{"identity", n.Account.User, n.Account.Host, "controlled_application", nil, nil})
			out.Rows = append(out.Rows, string(b))
		case "role", "default_role", "proxy":
			out.Rows = append(out.Rows, row)
		}
	}
	sort.Strings(out.Rows)
	return out
}

// Reuse the exact M422 traversal/bounds and obtain the full controlled account's
// direct grants as well. Return its normalized rows to that traversal, while
// retaining full credential-free rows in this distinct execution graph.
func observeMySQLRehearsalPrivileges(in mysqlRehearsalRequest, query mysqlAuthorizationQuery) (mysqlRehearsalPrivilegeContext, error) {
	return observeMySQLRehearsalPrivilegesMode(in, query, false)
}

func observeMySQLRehearsalPrivilegesMode(in mysqlRehearsalRequest, query mysqlAuthorizationQuery, dependencies bool) (mysqlRehearsalPrivilegeContext, error) {
	return observeMySQLRehearsalPrivilegesProjected(in, query, dependencies, nil)
}

func observeMySQLRehearsalPrivilegesProjected(in mysqlRehearsalRequest, query mysqlAuthorizationQuery, dependencies bool, projection *mysqlMaintenancePrivilegeProjection) (mysqlRehearsalPrivilegeContext, error) {
	var c mysqlRehearsalPrivilegeContext
	full := map[core.DatabaseBackupDefiner]mysqlAuthorizationNode{}
	var globals []any
	bytes := 0
	a, err := observeMySQLRestoreAuthorizationProjected(in, func(sql string) (string, error) {
		controlled := false
		for _, host := range []string{"localhost", "127.0.0.1"} {
			name := core.DatabaseBackupDefiner{User: in.Database.Username, Host: host}
			if in.Database.Username != "" && sql == mysqlAuthorizationNodeSQL(name, true) {
				sql, controlled = mysqlAuthorizationNodeSQL(name, false), true
				break
			}
		}
		raw, err := query(sql)
		if err != nil {
			return "", err
		}
		bytes += len(raw)
		if bytes > mysqlAuthorizationMaxBytes || len(raw) > 65536 {
			return "", errors.New("完整演练授权上下文超出原有核对限制")
		}
		if strings.HasPrefix(sql, "SELECT JSON_ARRAY(@@version,") {
			if json.Unmarshal([]byte(raw), &globals) != nil {
				return "", errors.New("演练授权全局条件未知")
			}
		} else if strings.HasPrefix(sql, "SELECT JSON_ARRAY('identity',") {
			var first []any
			if json.Unmarshal([]byte(strings.Split(raw, "\n")[0]), &first) != nil || len(first) != 6 {
				return "", errors.New("完整演练授权身份未知")
			}
			user, uok := first[1].(string)
			host, hok := first[2].(string)
			name := core.DatabaseBackupDefiner{User: user, Host: host}
			if !uok || !hok || !core.ValidDatabaseBackupDefiner(name) {
				return "", errors.New("完整演练授权身份无效")
			}
			node, _, err := parseMySQLAuthorizationNode(raw, name, false)
			if err != nil {
				return "", err
			}
			full[name] = node
			if controlled {
				return strings.Join(mysqlRehearsalNormalizeControlledNode(node).Rows, "\n"), nil
			}
		}
		return raw, nil
	}, dependencies, projection)
	if err != nil {
		return c, err
	}
	c = mysqlRehearsalPrivilegeContext{Format: 1, RequestBinding: mysqlRehearsalPrivilegeRequestBinding(in), SourceAuthorization: a, Graph: mysqlRehearsalPrivilegeGraph{Format: 1, Mode: a.Mode, Roots: a.Roots, Globals: globals, Nodes: []mysqlAuthorizationNode{}}}
	for _, node := range full {
		if projection != nil {
			node, err = projection.node(node, false)
			if err != nil {
				return c, err
			}
		}
		c.Graph.Nodes = append(c.Graph.Nodes, node)
	}
	if projection != nil {
		origin := projection.origin
		c.Maintenance = &origin
	}
	sort.Slice(c.Graph.Nodes, func(i, j int) bool { return mysqlAuthorizationLess(c.Graph.Nodes[i].Account, c.Graph.Nodes[j].Account) })
	c.GraphSHA256 = mysqlRehearsalGraphSHA(c.Graph)
	return c, nil
}

func captureMySQLRehearsalPrivileges(in mysqlRehearsalRequest, query mysqlAuthorizationQuery) (mysqlRehearsalPrivilegeContext, error) {
	return captureMySQLRehearsalPrivilegesMode(in, query, nil)
}

func captureMySQLRehearsalPrivilegesMode(in mysqlRehearsalRequest, query mysqlAuthorizationQuery, environment *mysqlRehearsalEnvironment) (mysqlRehearsalPrivilegeContext, error) {
	a, err := observeMySQLRehearsalPrivilegesMode(in, query, environment != nil)
	if err != nil {
		return a, err
	}
	b, err := observeMySQLRehearsalPrivilegesMode(in, query, environment != nil)
	if err != nil || !reflect.DeepEqual(a, b) {
		return a, errors.New("完整演练授权在连续读取中变化，未保存或应用")
	}
	a.SourceAuthorization.ObservedAt = core.Now()
	a.Environment = environment
	a.Binding = mysqlRehearsalPrivilegeBinding(a)
	if err = validateMySQLRehearsalPrivileges(in, a); err != nil {
		return a, err
	}
	return a, nil
}

// Authentication is intentionally different: private copies stay locked and
// receive no source password/plugin material. All captured privilege metadata,
// including inactive roles, defaults, scopes and global modes, must still match.
func verifyMySQLRehearsalPrivileges(in mysqlRehearsalRequest, source mysqlRehearsalPrivilegeContext, query mysqlAuthorizationQuery) error {
	if err := validateMySQLRehearsalPrivileges(in, source); err != nil {
		return err
	}
	environment := source.Environment
	if source.Graph.Mode != mysqlAuthorizationDependencyInventory {
		environment = nil // Existing M428 contexts retain their original scope.
	}
	actual, err := captureMySQLRehearsalPrivilegesMode(in, query, environment)
	if err != nil {
		return err
	}
	raw, _ := json.Marshal(source.Graph)
	var expected mysqlRehearsalPrivilegeGraph
	json.Unmarshal(raw, &expected)
	for i, node := range expected.Nodes {
		for j, row := range node.Rows {
			var f []any
			json.Unmarshal([]byte(row), &f)
			if f[0] == "identity" {
				f[4] = "Y"
				b, _ := json.Marshal(f)
				expected.Nodes[i].Rows[j] = string(b)
			}
		}
		sort.Strings(expected.Nodes[i].Rows)
	}
	if !reflect.DeepEqual(expected, actual.Graph) {
		return errors.New("私有演练角色、权限范围或全局模式与原执行上下文不一致")
	}
	return nil
}

func validateMySQLRehearsalPrivileges(in mysqlRehearsalRequest, c mysqlRehearsalPrivilegeContext) error {
	bad := errors.New("演练授权上下文不完整、脱离原请求或内容不受支持")
	if c.Format != 1 || c.RequestBinding != mysqlRehearsalPrivilegeRequestBinding(in) || c.Binding != mysqlRehearsalPrivilegeBinding(c) || c.GraphSHA256 != mysqlRehearsalGraphSHA(c.Graph) || !validMySQLRestoreAuthorization(in, c.SourceAuthorization) || c.Graph.Format != 1 || !reflect.DeepEqual(c.Graph.Roots, c.SourceAuthorization.Roots) || c.Graph.Mode != c.SourceAuthorization.Mode || len(c.Graph.Nodes) != c.SourceAuthorization.Nodes {
		return bad
	}
	if err := validateMySQLEnvironmentPrivileges(in, c); err != nil {
		return err
	}
	if err := validateMySQLMaintenancePrivilegeGraph(in, c); err != nil {
		return err
	}
	if c.Graph.Mode == mysqlAuthorizationDependencyInventory && c.Environment == nil {
		return bad
	}
	if len(c.Graph.Roots) == 0 && c.Graph.Mode == "no_definers" {
		if len(c.Graph.Nodes) != 0 || len(c.Graph.Globals) != 0 || c.SourceAuthorization.SHA256 != mysqlRehearsalGraphSHA(c.Graph) {
			return bad
		}
		return nil
	}
	g := c.Graph
	if len(g.Globals) != 4 || g.Globals[0] != runtimecatalog.MySQLReportedVersion(in.Backup.Version) || g.Globals[1] != float64(0) && g.Globals[1] != float64(1) || g.Globals[2] != float64(0) && g.Globals[2] != float64(1) {
		return bad
	}
	mandatory, ok := g.Globals[3].(string)
	if !ok || g.Mode != mysqlAuthorizationDependencyInventory && (g.Mode == "mandatory_roles_all_principals") != (strings.TrimSpace(mandatory) != "") {
		return bad
	}
	all := map[core.DatabaseBackupDefiner]bool{}
	refs := map[core.DatabaseBackupDefiner]bool{}
	for i, node := range g.Nodes {
		if !core.ValidDatabaseBackupDefiner(node.Account) || i > 0 && !mysqlAuthorizationLess(g.Nodes[i-1].Account, node.Account) {
			return bad
		}
		canonical, edges, err := parseMySQLAuthorizationNode(strings.Join(node.Rows, "\n"), node.Account, false)
		if err != nil || !reflect.DeepEqual(canonical, node) {
			return bad
		}
		all[node.Account] = true
		for _, name := range edges {
			refs[name] = true
		}
	}
	for _, root := range g.Roots {
		refs[root] = true
	}
	for name := range refs {
		if !all[name] {
			return bad
		}
	}
	hasProxy := false
	for _, n := range g.Nodes {
		hasProxy = hasProxy || mysqlAuthorizationHasProxy(n)
	}
	if g.Mode == "proxy_all_principals" && !hasProxy || g.Mode == "reachable_roles_and_proxies" && hasProxy {
		return bad
	}
	// No arbitrary extra principals in an ordinary reachable closure.
	if g.Mode == "reachable_roles_and_proxies" {
		reached := map[core.DatabaseBackupDefiner]bool{}
		pending := append([]core.DatabaseBackupDefiner{}, g.Roots...)
		for len(pending) > 0 {
			name := pending[0]
			pending = pending[1:]
			if reached[name] {
				continue
			}
			reached[name] = true
			for _, node := range g.Nodes {
				if node.Account != name {
					continue
				}
				_, edges, _ := parseMySQLAuthorizationNode(strings.Join(node.Rows, "\n"), name, false)
				pending = append(pending, edges...)
			}
		}
		if len(reached) != len(all) {
			return bad
		}
	}
	// Normalized digest must still bind exactly the M422 checkpoint, while the
	// distinct full graph retains the original application's direct privileges.
	g.Nodes = append([]mysqlAuthorizationNode{}, g.Nodes...)
	for i, node := range g.Nodes {
		if mysqlRehearsalControlledAccount(in, node.Account) {
			g.Nodes[i] = mysqlRehearsalNormalizeControlledNode(node)
		}
	}
	if mysqlRehearsalGraphSHA(g) != c.SourceAuthorization.SHA256 {
		return bad
	}
	raw, _ := json.Marshal(c)
	if len(raw) > 8<<20 {
		return bad
	}
	_, err := renderMySQLRehearsalPrivileges(c.Graph)
	return err
}

type mysqlRehearsalPrivilegeSQL struct {
	// Privileges on tables/columns/routines need the archive's objects to exist.
	BeforeObjects string
	AfterObjects  string
}

var mysqlRehearsalDynamicPrivilege = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
var mysqlRehearsalGlobalPrivileges = []string{"SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "DROP", "RELOAD", "SHUTDOWN", "PROCESS", "FILE", "", "REFERENCES", "INDEX", "ALTER", "SHOW DATABASES", "SUPER", "CREATE TEMPORARY TABLES", "LOCK TABLES", "EXECUTE", "REPLICATION SLAVE", "REPLICATION CLIENT", "CREATE VIEW", "SHOW VIEW", "CREATE ROUTINE", "ALTER ROUTINE", "CREATE USER", "EVENT", "TRIGGER", "CREATE TABLESPACE", "CREATE ROLE", "DROP ROLE"}
var mysqlRehearsalDatabasePrivileges = []string{"SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "DROP", "", "REFERENCES", "INDEX", "ALTER", "CREATE TEMPORARY TABLES", "LOCK TABLES", "CREATE VIEW", "SHOW VIEW", "CREATE ROUTINE", "ALTER ROUTINE", "EXECUTE", "EVENT", "TRIGGER"}

func mysqlRehearsalQuotedObject(s string) (string, error) {
	if !utf8.ValidString(s) || s == "" || utf8.RuneCountInString(s) > 64 || strings.ContainsRune(s, 0) {
		return "", errors.New("演练授权对象名称超出SQL标识符范围")
	}
	return "`" + strings.ReplaceAll(s, "`", "``") + "`", nil
}

func mysqlRehearsalPrivilegeBits(bits string, names []string) ([]string, bool, error) {
	if len(bits) != len(names) || strings.Trim(bits, "YN") != "" {
		return nil, false, errors.New("演练授权权限位格式未知")
	}
	ps, grant := []string{}, false
	for i, name := range names {
		if bits[i] == 'Y' {
			if name == "" {
				grant = true
			} else {
				ps = append(ps, name)
			}
		}
	}
	return ps, grant, nil
}

func mysqlRehearsalPrivilegeSet(raw string, allowed map[string]string) ([]string, bool, error) {
	ps, grant, seen := []string{}, false, map[string]bool{}
	if raw == "" {
		return ps, grant, nil
	}
	for _, name := range strings.Split(raw, ",") {
		mapped, ok := allowed[name]
		if !ok || seen[name] {
			return nil, false, errors.New("演练授权权限集合出现未知值或重复")
		}
		seen[name] = true
		if mapped == "" {
			grant = true
		} else {
			ps = append(ps, mapped)
		}
	}
	sort.Strings(ps)
	return ps, grant, nil
}

func mysqlRehearsalGrantSQL(ps []string, scope, account string, grant bool) string {
	if len(ps) == 0 && !grant {
		return ""
	}
	if len(ps) == 0 {
		ps = []string{"USAGE"}
	}
	sql := "GRANT " + strings.Join(ps, ",") + " ON " + scope + " TO " + account
	if grant {
		sql += " WITH GRANT OPTION"
	}
	return sql + ";\n"
}

// Closed typed translation, never a SHOW GRANTS script or a user-supplied SQL
// fragment. Caller must prove the destination is the bound networkless private
// instance and own/persist account creation and interrupted application first.
func renderMySQLRehearsalPrivileges(g mysqlRehearsalPrivilegeGraph) (mysqlRehearsalPrivilegeSQL, error) {
	var out mysqlRehearsalPrivilegeSQL
	if len(g.Nodes) == 0 {
		return out, nil
	}
	if len(g.Globals) != 4 {
		return out, errors.New("演练授权缺少全局模式")
	}
	bad := errors.New("演练授权元数据不能完整转成受控SQL")
	partial, pok := g.Globals[1].(float64)
	active, aok := g.Globals[2].(float64)
	mandatory, mok := g.Globals[3].(string)
	if !pok || !aok || !mok || partial != 0 && partial != 1 || active != 0 && active != 1 {
		return out, bad
	}
	out.BeforeObjects = "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';SET GLOBAL partial_revokes=" + map[bool]string{true: "1", false: "0"}[partial == 1] + ";SET GLOBAL activate_all_roles_on_login=" + map[bool]string{true: "1", false: "0"}[active == 1] + ";\n"
	out.AfterObjects = "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';\n"
	var restrictions, edges, defaults strings.Builder
	tables := map[string]string{"Select": "SELECT", "Insert": "INSERT", "Update": "UPDATE", "Delete": "DELETE", "Create": "CREATE", "Drop": "DROP", "Grant": "", "References": "REFERENCES", "Index": "INDEX", "Alter": "ALTER", "Create View": "CREATE VIEW", "Show view": "SHOW VIEW", "Trigger": "TRIGGER"}
	columns := map[string]string{"Select": "SELECT", "Insert": "INSERT", "Update": "UPDATE", "References": "REFERENCES"}
	routines := map[string]string{"Execute": "EXECUTE", "Alter Routine": "ALTER ROUTINE", "Grant": ""}
	for _, node := range g.Nodes {
		canonical, _, err := parseMySQLAuthorizationNode(strings.Join(node.Rows, "\n"), node.Account, false)
		if err != nil || !reflect.DeepEqual(canonical, node) {
			return mysqlRehearsalPrivilegeSQL{}, bad
		}
		account := mysqlAccountNoBackslash(node.Account)
		for _, row := range node.Rows {
			var f []any
			json.Unmarshal([]byte(row), &f)
			tag := f[0].(string)
			if tag == "identity" {
				ps, grant, e := mysqlRehearsalPrivilegeBits(f[3].(string), mysqlRehearsalGlobalPrivileges)
				if e != nil {
					return mysqlRehearsalPrivilegeSQL{}, e
				}
				out.BeforeObjects += mysqlRehearsalGrantSQL(ps, "*.*", account, grant)
				if f[5] != nil {
					if partial != 1 {
						return mysqlRehearsalPrivilegeSQL{}, bad
					}
					for _, raw := range f[5].([]any) {
						entry, ok := raw.(map[string]any)
						if !ok || len(entry) != 2 {
							return mysqlRehearsalPrivilegeSQL{}, bad
						}
						db, ok := entry["Database"].(string)
						if !ok {
							return mysqlRehearsalPrivilegeSQL{}, bad
						}
						scope, e := mysqlRehearsalQuotedObject(db)
						if e != nil {
							return mysqlRehearsalPrivilegeSQL{}, e
						}
						values, ok := entry["Privileges"].([]any)
						if !ok || len(values) == 0 {
							return mysqlRehearsalPrivilegeSQL{}, bad
						}
						ps, seen := []string{}, map[string]bool{}
						for _, value := range values {
							priv, ok := value.(string)
							allowed := false
							for _, name := range mysqlRehearsalDatabasePrivileges {
								if name != "" && name == priv {
									allowed = true
								}
							}
							if !ok || !allowed || seen[priv] {
								return mysqlRehearsalPrivilegeSQL{}, bad
							}
							seen[priv] = true
							ps = append(ps, priv)
						}
						restrictions.WriteString("REVOKE " + strings.Join(ps, ",") + " ON " + scope + ".* FROM " + account + ";\n")
					}
				}
				continue
			}
			if tag == "role" || tag == "default_role" || tag == "proxy" {
				ref := mysqlAccountNoBackslash(core.DatabaseBackupDefiner{User: f[1].(string), Host: f[2].(string)})
				switch tag {
				case "role":
					sql := "GRANT " + ref + " TO " + account
					if f[3] == "Y" {
						sql += " WITH ADMIN OPTION"
					}
					edges.WriteString(sql + ";\n")
				case "default_role": // Combine all defaults for an account below; SET replaces, it does not append.
				case "proxy":
					sql := "GRANT PROXY ON " + ref + " TO " + account
					if f[3] == "1" {
						sql += " WITH GRANT OPTION"
					}
					edges.WriteString(sql + ";\n")
				}
				continue
			}
			if tag == "dynamic" {
				priv := f[1].(string)
				flag := f[2].(string)
				if !mysqlRehearsalDynamicPrivilege.MatchString(priv) || flag != "Y" && flag != "N" {
					return mysqlRehearsalPrivilegeSQL{}, bad
				}
				out.BeforeObjects += mysqlRehearsalGrantSQL([]string{priv}, "*.*", account, flag == "Y")
				continue
			}
			schema, e := mysqlRehearsalQuotedObject(f[1].(string))
			if e != nil {
				return mysqlRehearsalPrivilegeSQL{}, e
			}
			if tag == "database" {
				ps, grant, e := mysqlRehearsalPrivilegeBits(f[2].(string), mysqlRehearsalDatabasePrivileges)
				if e != nil {
					return mysqlRehearsalPrivilegeSQL{}, e
				}
				out.BeforeObjects += mysqlRehearsalGrantSQL(ps, schema+".*", account, grant)
				continue
			}
			object, e := mysqlRehearsalQuotedObject(f[2].(string))
			if e != nil {
				return mysqlRehearsalPrivilegeSQL{}, e
			}
			scope := schema + "." + object
			switch tag {
			case "table":
				ps, grant, e := mysqlRehearsalPrivilegeSet(f[3].(string), tables)
				if e != nil {
					return mysqlRehearsalPrivilegeSQL{}, e
				}
				if _, _, e = mysqlRehearsalPrivilegeSet(f[4].(string), columns); e != nil {
					return mysqlRehearsalPrivilegeSQL{}, e
				}
				out.AfterObjects += mysqlRehearsalGrantSQL(ps, scope, account, grant)
			case "column":
				column, e := mysqlRehearsalQuotedObject(f[3].(string))
				if e != nil {
					return mysqlRehearsalPrivilegeSQL{}, e
				}
				ps, _, e := mysqlRehearsalPrivilegeSet(f[4].(string), columns)
				if e != nil {
					return mysqlRehearsalPrivilegeSQL{}, e
				}
				for i := range ps {
					ps[i] += " (" + column + ")"
				}
				out.AfterObjects += mysqlRehearsalGrantSQL(ps, scope, account, false)
			case "routine":
				kind := f[3].(string)
				if kind != "FUNCTION" && kind != "PROCEDURE" {
					return mysqlRehearsalPrivilegeSQL{}, bad
				}
				ps, grant, e := mysqlRehearsalPrivilegeSet(f[4].(string), routines)
				if e != nil {
					return mysqlRehearsalPrivilegeSQL{}, e
				}
				out.AfterObjects += mysqlRehearsalGrantSQL(ps, kind+" "+scope, account, grant)
			default:
				return mysqlRehearsalPrivilegeSQL{}, bad
			}
		}
		roles := []string{}
		for _, row := range node.Rows {
			var f []any
			json.Unmarshal([]byte(row), &f)
			if f[0] == "default_role" {
				roles = append(roles, mysqlAccountNoBackslash(core.DatabaseBackupDefiner{User: f[1].(string), Host: f[2].(string)}))
			}
		}
		if len(roles) == 0 {
			defaults.WriteString("SET DEFAULT ROLE NONE TO " + account + ";\n")
		} else {
			defaults.WriteString("SET DEFAULT ROLE " + strings.Join(roles, ",") + " TO " + account + ";\n")
		}
	}
	// Constraints are applied after globals and explicit scopes; actual private
	// metadata must be re-observed and compared before claiming equivalence.
	out.AfterObjects += restrictions.String() + edges.String() + defaults.String() + "SET GLOBAL mandatory_roles='" + strings.ReplaceAll(mandatory, "'", "''") + "';\n"
	if len(out.BeforeObjects)+len(out.AfterObjects) > 16<<20 {
		return mysqlRehearsalPrivilegeSQL{}, errors.New("演练授权SQL超过完整有界限制")
	}
	return out, nil
}
