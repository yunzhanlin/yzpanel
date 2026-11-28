//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

var mysqlPrivilegeTables = []string{"columns_priv", "db", "default_roles", "global_grants", "procs_priv", "proxies_priv", "role_edges", "tables_priv", "user"}
var mysqlPrivilegeDatabaseColumns = []string{"Select_priv", "Insert_priv", "Update_priv", "Delete_priv", "Create_priv", "Drop_priv", "Grant_priv", "References_priv", "Index_priv", "Alter_priv", "Create_tmp_table_priv", "Lock_tables_priv", "Create_view_priv", "Show_view_priv", "Create_routine_priv", "Alter_routine_priv", "Execute_priv", "Event_priv", "Trigger_priv"}

type mysqlRehearsalPrivilegeApplication struct {
	Format          int                          `json:"format"`
	RequestBinding  string                       `json:"request_binding"`
	ContextBinding  string                       `json:"context_binding"`
	GraphSHA256     string                       `json:"graph_sha256"`
	InvocationID    string                       `json:"invocation_id"`
	BinarySHA256    string                       `json:"binary_sha256"`
	Missing         []core.DatabaseBackupDefiner `json:"missing"`
	DropBuiltin     []core.DatabaseBackupDefiner `json:"drop_builtin"`
	Before          string                       `json:"before"`
	After           string                       `json:"after"`
	BeforeSQLSHA256 string                       `json:"before_sql_sha256"`
	AfterSQLSHA256  string                       `json:"after_sql_sha256"`
}

func mysqlRehearsalBuiltin(a core.DatabaseBackupDefiner) bool {
	return a.Host == "localhost" && (a.User == "root" || a.User == "mysql.sys" || a.User == "mysql.session" || a.User == "mysql.infoschema")
}

func mysqlRehearsalPrivateInventory(in mysqlRehearsalRequest, c mysqlRehearsalPrivilegeContext, query mysqlAuthorizationQuery, initial bool) (missing, drop []core.DatabaseBackupDefiner, err error) {
	raw, e := query("SELECT JSON_ARRAY(User,Host) FROM mysql.user ORDER BY BINARY User,BINARY Host;")
	if e != nil {
		return nil, nil, e
	}
	names := map[core.DatabaseBackupDefiner]bool{}
	missing = []core.DatabaseBackupDefiner{}
	drop = []core.DatabaseBackupDefiner{}
	for _, node := range c.Graph.Nodes {
		names[node.Account] = true
	}
	seen := map[core.DatabaseBackupDefiner]bool{}
	admin := core.DatabaseBackupDefiner{User: in.Privileges.Administrator, Host: "localhost"}
	if raw == "" || len(raw) > 65536 {
		return nil, nil, errors.New("私有账号完整清单不可核对")
	}
	for _, line := range strings.Split(raw, "\n") {
		var f []string
		if json.Unmarshal([]byte(line), &f) != nil || len(f) != 2 {
			return nil, nil, errors.New("私有账号清单格式未知")
		}
		a := core.DatabaseBackupDefiner{User: f[0], Host: f[1]}
		if !core.ValidDatabaseBackupDefiner(a) || seen[a] || len(seen) >= mysqlAuthorizationMaxNodes+5 {
			return nil, nil, errors.New("私有账号清单重复或超限")
		}
		seen[a] = true
		if a == admin {
			continue
		}
		if initial {
			if !mysqlRehearsalBuiltin(a) {
				return nil, nil, errors.New("应用前出现未归属的私有同名账号，未接管")
			}
			if mysqlAuthorizationFullInventory(c.Graph.Mode) && !names[a] {
				drop = append(drop, a)
			}
		} else if !names[a] && !(!mysqlAuthorizationFullInventory(c.Graph.Mode) && mysqlRehearsalBuiltin(a)) {
			return nil, nil, errors.New("私有账号集合偏离原权限上下文")
		}
	}
	if !seen[admin] {
		return nil, nil, errors.New("原私有管理员缺失")
	}
	for _, node := range c.Graph.Nodes {
		if !seen[node.Account] {
			if !initial {
				return nil, nil, errors.New("原权限主体在私有副本缺失")
			}
			missing = append(missing, node.Account)
		}
	}
	sortedMySQLPrivateAccounts(missing)
	sortedMySQLPrivateAccounts(drop)
	return missing, drop, nil
}

// Grant metadata is copied only into the attested private instance. InnoDB DML
// preserves scope rows for absent external objects without inventing tables or
// routines. No authentication/plugin/password columns are read or written.
func mysqlRehearsalPrivilegeMetadataSQL(in mysqlRehearsalRequest, c mysqlRehearsalPrivilegeContext) (string, error) {
	if e := verifyMySQLRehearsalPrivilegeReference(in, c); e != nil {
		return "", e
	}
	var sql strings.Builder
	sql.WriteString("SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';")
	if len(c.Graph.Globals) > 0 {
		if c.Graph.Globals[1] == float64(1) {
			sql.WriteString("SET GLOBAL partial_revokes=1;")
		} else {
			sql.WriteString("SET GLOBAL partial_revokes=0;")
		}
		if c.Graph.Globals[2] == float64(1) {
			sql.WriteString("SET GLOBAL activate_all_roles_on_login=1;")
		} else {
			sql.WriteString("SET GLOBAL activate_all_roles_on_login=0;")
		}
	}
	sql.WriteString("START TRANSACTION;\n")
	for _, node := range c.Graph.Nodes {
		a := node.Account
		where := mysqlDefinerWhere(a)
		for _, table := range mysqlPrivilegeTables {
			if table == "user" {
				continue
			}
			w := where
			if table == "role_edges" {
				w = "BINARY TO_USER=BINARY " + mysqlUTF8Literal(a.User) + " AND BINARY TO_HOST=BINARY " + mysqlUTF8Literal(a.Host)
			}
			sql.WriteString("DELETE FROM mysql." + table + " WHERE " + w + ";\n")
		}
		for _, row := range node.Rows {
			var f []any
			json.Unmarshal([]byte(row), &f)
			tag := f[0].(string)
			if tag == "identity" {
				bits := f[3].(string)
				sql.WriteString("UPDATE mysql.user SET ")
				for i, name := range mysqlAuthorizationGlobals {
					if i > 0 {
						sql.WriteByte(',')
					}
					sql.WriteString(name + "='" + string(bits[i]) + "'")
				}
				sql.WriteString(",account_locked='Y',User_attributes=")
				if f[5] == nil {
					sql.WriteString("JSON_REMOVE(COALESCE(User_attributes,JSON_OBJECT()),'$.Restrictions')")
				} else {
					raw, _ := json.Marshal(f[5])
					sql.WriteString("JSON_SET(COALESCE(User_attributes,JSON_OBJECT()),'$.Restrictions',CAST(" + mysqlUTF8Literal(string(raw)) + " AS JSON))")
				}
				sql.WriteString(" WHERE " + where + ";\n")
				continue
			}
			values := []string{mysqlUTF8Literal(a.Host), mysqlUTF8Literal(a.User)}
			table, columns := "", ""
			switch tag {
			case "database":
				table, columns = "db", "Host,User,Db,"+strings.Join(mysqlPrivilegeDatabaseColumns, ",")
				values = append(values, mysqlUTF8Literal(f[1].(string)))
				bits := f[2].(string)
				for i := range mysqlPrivilegeDatabaseColumns {
					values = append(values, "'"+string(bits[i])+"'")
				}
			case "table":
				table, columns = "tables_priv", "Host,User,Db,Table_name,Table_priv,Column_priv,Grantor"
				for _, v := range f[1:] {
					values = append(values, mysqlUTF8Literal(v.(string)))
				}
				values = append(values, mysqlUTF8Literal(in.Privileges.Administrator+"@localhost"))
			case "column":
				table, columns = "columns_priv", "Host,User,Db,Table_name,Column_name,Column_priv"
				for _, v := range f[1:] {
					values = append(values, mysqlUTF8Literal(v.(string)))
				}
			case "routine":
				table, columns = "procs_priv", "Host,User,Db,Routine_name,Routine_type,Proc_priv,Grantor"
				for _, v := range f[1:] {
					values = append(values, mysqlUTF8Literal(v.(string)))
				}
				values = append(values, mysqlUTF8Literal(in.Privileges.Administrator+"@localhost"))
			case "dynamic":
				table, columns = "global_grants", "Host,User,PRIV,WITH_GRANT_OPTION"
				values = append(values, mysqlUTF8Literal(f[1].(string)), mysqlUTF8Literal(f[2].(string)))
			case "proxy":
				table, columns = "proxies_priv", "Host,User,Proxied_user,Proxied_host,With_grant,Grantor"
				values = append(values, mysqlUTF8Literal(f[1].(string)), mysqlUTF8Literal(f[2].(string)), f[3].(string), mysqlUTF8Literal(in.Privileges.Administrator+"@localhost"))
			case "role":
				table, columns = "role_edges", "TO_HOST,TO_USER,FROM_USER,FROM_HOST,WITH_ADMIN_OPTION"
				for _, v := range f[1:] {
					values = append(values, mysqlUTF8Literal(v.(string)))
				}
			case "default_role":
				table, columns = "default_roles", "HOST,USER,DEFAULT_ROLE_USER,DEFAULT_ROLE_HOST"
				values = append(values, mysqlUTF8Literal(f[1].(string)), mysqlUTF8Literal(f[2].(string)))
			default:
				return "", errors.New("原权限行类型未知，未生成部分SQL")
			}
			sql.WriteString("INSERT INTO mysql." + table + " (" + columns + ") VALUES (" + strings.Join(values, ",") + ");\n")
		}
	}
	sql.WriteString("COMMIT;FLUSH PRIVILEGES;\n")
	if len(c.Graph.Globals) > 0 {
		sql.WriteString("SET GLOBAL mandatory_roles=" + mysqlUTF8Literal(c.Graph.Globals[3].(string)) + ";\n")
	}
	if sql.Len() > 16<<20 {
		return "", errors.New("私有权限事务超过完整有界限制")
	}
	return sql.String(), nil
}

func verifyMySQLPrivateGrantTables(query mysqlAuthorizationQuery) error {
	raw, e := query("SELECT TABLE_NAME,ENGINE FROM information_schema.TABLES WHERE TABLE_SCHEMA='mysql' AND TABLE_NAME IN ('" + strings.Join(mysqlPrivilegeTables, "','") + "') ORDER BY BINARY TABLE_NAME;")
	if e != nil {
		return e
	}
	want := []string{}
	for _, name := range mysqlPrivilegeTables {
		want = append(want, name+"\tInnoDB")
	}
	if raw != strings.Join(want, "\n") {
		return errors.New("私有授权表并非完整固定InnoDB集合，未应用元数据")
	}
	return nil
}

func readMySQLRehearsalPrivilegeApplication(dir string, in mysqlRehearsalRequest, c mysqlRehearsalPrivilegeContext, rec mysqlRehearsalRecord) (mysqlRehearsalPrivilegeApplication, error) {
	var a mysqlRehearsalPrivilegeApplication
	if rec.Binding != mysqlRehearsalBinding(in) || !sameJournalValue(rec.Request, in) || verifyMySQLRehearsalPrivilegeReference(in, c) != nil {
		return a, errors.New("权限应用脱离原请求")
	}
	raw, e := rehearsalPrivateBytes(dir, "privilege-application.json", 128<<10)
	if e != nil {
		return a, e
	}
	if decodeNginxGuardObject(raw, &a) != nil || a.Format != 1 || a.RequestBinding != rec.Binding || a.ContextBinding != c.Binding || a.GraphSHA256 != c.GraphSHA256 || a.InvocationID != rec.InvocationID || a.BinarySHA256 != rec.BinarySHA256 || a.Missing == nil || a.DropBuiltin == nil || len(a.Missing)+len(a.DropBuiltin) > mysqlAuthorizationMaxNodes+4 || !validMySQLPrivilegeSHA(a.BeforeSQLSHA256) || !validMySQLPrivilegeSHA(a.AfterSQLSHA256) {
		return a, errors.New("原私有权限应用意图归属或摘要无效")
	}
	if a.Before != "applying" && a.Before != "applied" || a.After != "" && a.After != "applying" && a.After != "applied" || a.After != "" && a.Before != "applied" {
		return a, errors.New("原权限应用阶段无效")
	}
	before, after, e := mysqlRehearsalApplicationSQL(in, c, a.Missing, a.DropBuiltin)
	if e != nil || core.Hash(before) != a.BeforeSQLSHA256 || core.Hash(after) != a.AfterSQLSHA256 {
		return a, errors.New("原私有权限SQL图像已变化")
	}
	return a, nil
}

func mysqlRehearsalApplicationSQL(in mysqlRehearsalRequest, c mysqlRehearsalPrivilegeContext, missing, drop []core.DatabaseBackupDefiner) (string, string, error) {
	metadata, e := mysqlRehearsalPrivilegeMetadataSQL(in, c)
	if e != nil {
		return "", "", e
	}
	var ddl strings.Builder
	ddl.WriteString("SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';")
	if !mysqlRehearsalApplicationAccountOrder(missing) || !mysqlRehearsalApplicationAccountOrder(drop) {
		return "", "", errors.New("私有账号应用清单无效、重复或乱序")
	}
	nodes := map[core.DatabaseBackupDefiner]bool{}
	for _, n := range c.Graph.Nodes {
		nodes[n.Account] = true
	}
	seen := map[core.DatabaseBackupDefiner]bool{}
	for _, a := range missing {
		if !nodes[a] || seen[a] {
			return "", "", errors.New("原私有创建账号越出上下文")
		}
		seen[a] = true
		ddl.WriteString("CREATE USER " + mysqlAccountNoBackslash(a) + " ACCOUNT LOCK;\n")
	}
	for _, a := range drop {
		if !mysqlRehearsalBuiltin(a) || nodes[a] || seen[a] || !mysqlAuthorizationFullInventory(c.Graph.Mode) {
			return "", "", errors.New("未归属的私有账号不能删除")
		}
		seen[a] = true
		ddl.WriteString("DROP USER " + mysqlAccountNoBackslash(a) + ";\n")
	}
	return ddl.String() + metadata, metadata, nil
}

func applyMySQLRehearsalPrivileges(ctx context.Context, dir string, p mysqlRehearsalPlan, rec mysqlRehearsalRecord, c mysqlRehearsalPrivilegeContext, after bool, checkpoint func() error) error {
	in := rec.Request
	if rec.Format != 2 || rec.Phase != "importing" || rec.AdministratorPhase != "ready" || rec.Binding != mysqlRehearsalBinding(in) {
		return errors.New("权限应用不处于原受控导入阶段")
	}
	if e := verifyMySQLRehearsalPrivilegeReference(in, c); e != nil {
		return e
	}
	if _, e := observeMySQLRehearsal(ctx, p, rec); e != nil {
		return e
	}
	query := func(sql string) (string, error) { return mysqlRehearsalQuery(ctx, dir, p, true, sql) }
	if e := verifyMySQLRehearsalAdministrator(in, c, query); e != nil {
		return e
	}
	if e := verifyMySQLPrivateGrantTables(query); e != nil {
		return e
	}
	if e := verifyMySQLRehearsalDynamicRegistry(in, c, query); e != nil {
		return e
	}
	a, e := readMySQLRehearsalPrivilegeApplication(dir, in, c, rec)
	if !after {
		if e == nil {
			return errors.New("原权限前置应用已有意图，不重放创建或事务")
		}
		if !errors.Is(e, os.ErrNotExist) {
			return e
		}
		missing, drop, e := mysqlRehearsalPrivateInventory(in, c, query, true)
		if e != nil {
			return e
		}
		before, post, e := mysqlRehearsalApplicationSQL(in, c, missing, drop)
		if e != nil {
			return e
		}
		a = mysqlRehearsalPrivilegeApplication{Format: 1, RequestBinding: rec.Binding, ContextBinding: c.Binding, GraphSHA256: c.GraphSHA256, InvocationID: rec.InvocationID, BinarySHA256: rec.BinarySHA256, Missing: missing, DropBuiltin: drop, Before: "applying", BeforeSQLSHA256: core.Hash(before), AfterSQLSHA256: core.Hash(post)}
	} else {
		if e != nil {
			return e
		}
		if a.Before != "applied" || a.After != "" {
			return errors.New("原后置权限应用不能重放")
		}
		if _, _, e = mysqlRehearsalPrivateInventory(in, c, query, false); e != nil {
			return e
		}
		a.After = "applying"
	}
	if e = writeJSON(filepath.Join(dir, "privilege-application.json"), a); e != nil {
		return e
	}
	if checkpoint != nil {
		if e = checkpoint(); e != nil {
			return e
		}
	}
	before, post, e := mysqlRehearsalApplicationSQL(in, c, a.Missing, a.DropBuiltin)
	if e != nil {
		return e
	}
	sql := before
	if after {
		sql = post
	}
	if _, e = query(sql); e != nil {
		return e
	}
	if e = verifyMySQLRehearsalAdministrator(in, c, query); e != nil {
		return e
	}
	if _, _, e = mysqlRehearsalPrivateInventory(in, c, query, false); e != nil {
		return e
	}
	if e = verifyMySQLRehearsalPrivileges(in, c, mysqlRehearsalContextQuery(in, c, query)); e != nil {
		return e
	}
	if after {
		a.After = "applied"
	} else {
		a.Before = "applied"
	}
	return writeJSON(filepath.Join(dir, "privilege-application.json"), a)
}

// The mandatory-role observer includes every principal. Exclude only this
// independently verified, exact owned administrator, never other extra users.
func mysqlRehearsalContextQuery(in mysqlRehearsalRequest, c mysqlRehearsalPrivilegeContext, query mysqlAuthorizationQuery) mysqlAuthorizationQuery {
	return func(sql string) (string, error) {
		if sql == "SELECT JSON_ARRAY(User,Host) FROM mysql.user;\n" && mysqlAuthorizationFullInventory(c.Graph.Mode) {
			a := core.DatabaseBackupDefiner{User: in.Privileges.Administrator, Host: "localhost"}
			sql = "SELECT JSON_ARRAY(User,Host) FROM mysql.user WHERE NOT (" + mysqlDefinerWhere(a) + ");\n"
		}
		return query(sql)
	}
}

func verifyMySQLRehearsalApplication(ctx context.Context, dir string, p mysqlRehearsalPlan, rec mysqlRehearsalRecord) error {
	c, e := readMySQLRehearsalPrivilegeContext(dir, rec.Request)
	if e != nil {
		return e
	}
	a, e := readMySQLRehearsalPrivilegeApplication(dir, rec.Request, c, rec)
	if e != nil {
		return e
	}
	if a.Before != "applied" || a.After != "applied" {
		return errors.New("原完整权限尚未双阶段核验")
	}
	q := func(sql string) (string, error) { return mysqlRehearsalQuery(ctx, dir, p, true, sql) }
	if e = verifyMySQLRehearsalAdministrator(rec.Request, c, q); e != nil {
		return e
	}
	if _, _, e = mysqlRehearsalPrivateInventory(rec.Request, c, q, false); e != nil {
		return e
	}
	return verifyMySQLRehearsalPrivileges(rec.Request, c, mysqlRehearsalContextQuery(rec.Request, c, q))
}

func sortedMySQLPrivateAccounts(v []core.DatabaseBackupDefiner) {
	sort.Slice(v, func(i, j int) bool { return mysqlAuthorizationLess(v[i], v[j]) })
}

func mysqlRehearsalApplicationAccountOrder(v []core.DatabaseBackupDefiner) bool {
	if v == nil || len(v) > mysqlAuthorizationMaxNodes+4 {
		return false
	}
	for i, a := range v {
		if !core.ValidDatabaseBackupDefiner(a) || i > 0 && !mysqlAuthorizationLess(v[i-1], a) {
			return false
		}
	}
	return true
}

func verifyMySQLRehearsalDynamicRegistry(in mysqlRehearsalRequest, c mysqlRehearsalPrivilegeContext, q mysqlAuthorizationQuery) error {
	ps, e := mysqlRehearsalAdministratorPrivileges(in, c)
	if e != nil {
		return e
	}
	raw, e := q("SHOW PRIVILEGES;\n")
	if e != nil {
		return e
	}
	if raw == "" || len(raw) > 65536 {
		return errors.New("私有权限注册清单未知")
	}
	registered := map[string]bool{}
	static := map[string]bool{"GRANT OPTION": true, "USAGE": true}
	for _, p := range mysqlRehearsalGlobalPrivileges {
		static[p] = true
	}
	lines := strings.Split(raw, "\n")
	for i, line := range lines {
		f := strings.Split(line, "\t")
		// Query output trims terminal whitespace. SHOW PRIVILEGES uses an
		// empty comment for dynamics, so only the last comment may disappear.
		if len(f) == 2 && i == len(lines)-1 && mysqlRehearsalDynamicPrivilege.MatchString(f[0]) && f[1] == "Server Admin" {
			f = append(f, "")
		}
		if len(f) != 3 || f[0] == "" {
			return errors.New("私有权限注册格式未知")
		}
		name := strings.ToUpper(f[0])
		if registered[name] {
			return errors.New("私有权限注册重复")
		}
		registered[name] = true
	}
	for _, p := range ps {
		if static[p] || !registered[p] {
			return errors.New("原动态权限未在私有实例注册，未应用元数据")
		}
	}
	return nil
}
