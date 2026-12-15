//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"sort"
	"strings"
	"time"
)

// This is a current-target checkpoint, not archive provenance, credentials, or
// a grant script. Rehearsal permission equivalence is a separate contract.
type mysqlRestoreAuthorization struct {
	Format     int                          `json:"format"`
	Basis      string                       `json:"basis"`
	ObservedAt string                       `json:"observed_at"`
	Mode       string                       `json:"mode"`
	Roots      []core.DatabaseBackupDefiner `json:"roots"`
	Nodes      int                          `json:"nodes"`
	SHA256     string                       `json:"sha256"`
}

const mysqlRestoreAuthorizationBasis = "current_target_authorization_not_backup_history"
const mysqlAuthorizationMaxNodes = 512
const mysqlAuthorizationMaxBytes = 4 << 20
const mysqlAuthorizationDependencyInventory = "dependency_all_principals"

var mysqlAuthorizationGlobals = []string{"Select_priv", "Insert_priv", "Update_priv", "Delete_priv", "Create_priv", "Drop_priv", "Reload_priv", "Shutdown_priv", "Process_priv", "File_priv", "Grant_priv", "References_priv", "Index_priv", "Alter_priv", "Show_db_priv", "Super_priv", "Create_tmp_table_priv", "Lock_tables_priv", "Execute_priv", "Repl_slave_priv", "Repl_client_priv", "Create_view_priv", "Show_view_priv", "Create_routine_priv", "Alter_routine_priv", "Create_user_priv", "Event_priv", "Trigger_priv", "Create_tablespace_priv", "Create_role_priv", "Drop_role_priv"}

type mysqlAuthorizationNode struct {
	Account core.DatabaseBackupDefiner `json:"account"`
	Rows    []string                   `json:"rows"`
}

func mysqlAuthorizationLess(a, b core.DatabaseBackupDefiner) bool {
	return a.User < b.User || a.User == b.User && a.Host < b.Host
}

func mysqlAuthorizationRoots(in mysqlRehearsalRequest) ([]core.DatabaseBackupDefiner, error) {
	_, roots, err := mySQLRehearsalDefinerInventory(in)
	if err != nil || roots == nil {
		return nil, errors.New("恢复定义者清单未知，不能绑定授权条件")
	}
	return append([]core.DatabaseBackupDefiner{}, roots...), nil
}

func validMySQLRestoreAuthorization(in mysqlRehearsalRequest, a *mysqlRestoreAuthorization) bool {
	roots, err := mysqlAuthorizationRoots(in)
	if err != nil || a == nil || a.Format != 1 || a.Basis != mysqlRestoreAuthorizationBasis || a.Roots == nil || len(a.Roots) != len(roots) || a.Nodes < len(roots) || a.Nodes > mysqlAuthorizationMaxNodes || len(a.SHA256) != 64 || strings.Trim(a.SHA256, "0123456789abcdef") != "" {
		return false
	}
	if _, err = time.Parse(time.RFC3339, a.ObservedAt); err != nil {
		return false
	}
	for i := range roots {
		if a.Roots[i] != roots[i] {
			return false
		}
	}
	if len(roots) == 0 && a.Mode != mysqlAuthorizationDependencyInventory {
		return a.Mode == "no_definers" && a.Nodes == 0 && a.SHA256 == core.Hash("mysql-restore-no-definers-v1")
	}
	return a.Mode == "reachable_roles_and_proxies" || mysqlAuthorizationFullInventory(a.Mode) && a.Nodes > 0
}

// JSON arrays preserve identifier boundaries, including quotes, @, backslash,
// and embedded newlines in object names. Never parse or replay SHOW GRANTS SQL.
// Authentication columns and full User_attributes (secondary passwords) are
// deliberately absent. Only partial-revoke Restrictions are read.
func mysqlAuthorizationNodeSQL(a core.DatabaseBackupDefiner, controlled bool) string {
	w := mysqlDefinerWhere(a)
	identity := "CONCAT(" + strings.Join(mysqlAuthorizationGlobals, ",") + "),account_locked,JSON_EXTRACT(User_attributes,'$.Restrictions')"
	if controlled {
		// The typed maintenance journal owns the two application's direct grants,
		// credentials and lock state. Its role/proxy relationships remain observed.
		identity = "'controlled_application',NULL,NULL"
	}
	q := "SELECT JSON_ARRAY('identity',User,Host," + identity + ") FROM mysql.user WHERE " + w + ";"
	if !controlled {
		db := "Select_priv,Insert_priv,Update_priv,Delete_priv,Create_priv,Drop_priv,Grant_priv,References_priv,Index_priv,Alter_priv,Create_tmp_table_priv,Lock_tables_priv,Create_view_priv,Show_view_priv,Create_routine_priv,Alter_routine_priv,Execute_priv,Event_priv,Trigger_priv"
		q += "SELECT JSON_ARRAY('database',Db,CONCAT(" + db + ")) FROM mysql.db WHERE " + w + ";"
		q += "SELECT JSON_ARRAY('table',Db,Table_name,Table_priv,Column_priv) FROM mysql.tables_priv WHERE " + w + ";"
		q += "SELECT JSON_ARRAY('column',Db,Table_name,Column_name,Column_priv) FROM mysql.columns_priv WHERE " + w + ";"
		q += "SELECT JSON_ARRAY('routine',Db,Routine_name,Routine_type,Proc_priv) FROM mysql.procs_priv WHERE " + w + ";"
		q += "SELECT JSON_ARRAY('dynamic',PRIV,WITH_GRANT_OPTION) FROM mysql.global_grants WHERE " + w + ";"
	}
	q += "SELECT JSON_ARRAY('proxy',Proxied_user,Proxied_host,CAST(With_grant AS CHAR)) FROM mysql.proxies_priv WHERE " + w + ";"
	q += "SELECT JSON_ARRAY('role',FROM_USER,FROM_HOST,WITH_ADMIN_OPTION) FROM mysql.role_edges WHERE BINARY TO_USER=BINARY " + mysqlUTF8Literal(a.User) + " AND BINARY TO_HOST=BINARY " + mysqlUTF8Literal(a.Host) + ";"
	q += "SELECT JSON_ARRAY('default_role',DEFAULT_ROLE_USER,DEFAULT_ROLE_HOST) FROM mysql.default_roles WHERE " + w + ";\n"
	return q
}

func parseMySQLAuthorizationNode(raw string, a core.DatabaseBackupDefiner, controlled bool) (mysqlAuthorizationNode, []core.DatabaseBackupDefiner, error) {
	n := mysqlAuthorizationNode{Account: a, Rows: []string{}}
	refs := []core.DatabaseBackupDefiner{}
	bad := errors.New("目标授权元数据不完整、重复或超出已知格式")
	if len(raw) > 65536 || raw == "" {
		return n, nil, bad
	}
	seen, identity := map[string]bool{}, false
	lengths := map[string]int{"identity": 6, "database": 3, "table": 5, "column": 5, "routine": 5, "dynamic": 3, "proxy": 4, "role": 4, "default_role": 3}
	for _, line := range strings.Split(raw, "\n") {
		var fields []any
		if !json.Valid([]byte(line)) || json.Unmarshal([]byte(line), &fields) != nil || len(fields) == 0 {
			return n, nil, bad
		}
		tag, ok := fields[0].(string)
		if !ok || lengths[tag] != len(fields) || controlled && tag != "identity" && tag != "role" && tag != "default_role" && tag != "proxy" {
			return n, nil, bad
		}
		if tag == "identity" {
			if identity || fields[1] != a.User || fields[2] != a.Host {
				return n, nil, bad
			}
			identity = true
			if controlled {
				if fields[3] != "controlled_application" || fields[4] != nil || fields[5] != nil {
					return n, nil, bad
				}
			} else {
				priv, ok := fields[3].(string)
				if !ok || len(priv) != len(mysqlAuthorizationGlobals) || strings.Trim(priv, "YN") != "" || fields[4] != "Y" && fields[4] != "N" {
					return n, nil, bad
				}
				if fields[5] != nil {
					if _, ok := fields[5].([]any); !ok {
						return n, nil, bad
					}
				}
			}
		} else {
			for _, field := range fields[1:] {
				if _, ok := field.(string); !ok {
					return n, nil, bad
				}
			}
			if tag == "proxy" {
				selector := core.DatabaseBackupDefiner{User: fields[1].(string), Host: fields[2].(string)}
				if !validMySQLProxySelector(selector) || fields[3] != "0" && fields[3] != "1" {
					return n, nil, bad
				}
				// A proxy scope (including ''@'') is not a mysql.user identity.
				// The observer includes the complete actual inventory instead.
			} else if tag == "role" || tag == "default_role" {
				ref := core.DatabaseBackupDefiner{User: fields[1].(string), Host: fields[2].(string)}
				if !core.ValidDatabaseBackupDefiner(ref) || tag == "role" && fields[3] != "Y" && fields[3] != "N" {
					return n, nil, bad
				}
				refs = append(refs, ref)
			}
		}
		canonical, _ := json.Marshal(fields)
		row := string(canonical)
		if seen[row] {
			return n, nil, bad
		}
		seen[row] = true
		n.Rows = append(n.Rows, row)
	}
	if !identity {
		return n, nil, bad
	}
	sort.Strings(n.Rows)
	return n, refs, nil
}

type mysqlAuthorizationQuery func(string) (string, error)

func mysqlAuthorizationFullInventory(mode string) bool {
	return mode == "mandatory_roles_all_principals" || mode == "proxy_all_principals" || mode == mysqlAuthorizationDependencyInventory
}
func validMySQLProxySelector(a core.DatabaseBackupDefiner) bool {
	if a.Host == "" {
		a.Host = "%"
	}
	return core.ValidDatabaseBackupDefiner(a)
}
func mysqlAuthorizationHasProxy(n mysqlAuthorizationNode) bool {
	for _, row := range n.Rows {
		var f []any
		if json.Unmarshal([]byte(row), &f) == nil && len(f) > 0 && f[0] == "proxy" {
			return true
		}
	}
	return false
}
func mysqlAuthorizationInventory(query mysqlAuthorizationQuery) ([]core.DatabaseBackupDefiner, error) {
	return mysqlAuthorizationInventoryBound(query, false)
}

func mysqlAuthorizationInventoryBound(query mysqlAuthorizationQuery, ownedExtra bool) ([]core.DatabaseBackupDefiner, error) {
	raw, e := query("SELECT JSON_ARRAY(User,Host) FROM mysql.user;\n")
	if e != nil {
		return nil, e
	}
	bad := errors.New("完整账号范围未知、重复或超过原核对界限")
	limit, byteLimit := mysqlAuthorizationMaxNodes, 65536
	if ownedExtra {
		limit++
		byteLimit += 512
	}
	if raw == "" || len(raw) > byteLimit {
		return nil, bad
	}
	all := []core.DatabaseBackupDefiner{}
	seen := map[core.DatabaseBackupDefiner]bool{}
	for _, line := range strings.Split(raw, "\n") {
		var f []string
		if json.Unmarshal([]byte(line), &f) != nil || len(f) != 2 {
			return nil, bad
		}
		a := core.DatabaseBackupDefiner{User: f[0], Host: f[1]}
		if !core.ValidDatabaseBackupDefiner(a) || seen[a] || len(all) >= limit {
			return nil, bad
		}
		seen[a] = true
		all = append(all, a)
	}
	return all, nil
}

func observeMySQLRestoreAuthorization(in mysqlRehearsalRequest, query mysqlAuthorizationQuery) (*mysqlRestoreAuthorization, error) {
	return observeMySQLRestoreAuthorizationMode(in, query, false)
}

func observeMySQLRestoreAuthorizationMode(in mysqlRehearsalRequest, query mysqlAuthorizationQuery, dependencies bool) (*mysqlRestoreAuthorization, error) {
	return observeMySQLRestoreAuthorizationProjected(in, query, dependencies, nil)
}

func observeMySQLRestoreAuthorizationProjected(in mysqlRehearsalRequest, query mysqlAuthorizationQuery, dependencies bool, projection *mysqlMaintenancePrivilegeProjection) (*mysqlRestoreAuthorization, error) {
	roots, err := mysqlAuthorizationRoots(in)
	if err != nil {
		return nil, err
	}
	if projection != nil {
		for _, a := range roots {
			if a == projection.origin.Administrator {
				return nil, errors.New("历史归档引用本次临时管理员，不能省略定义者")
			}
		}
	}
	a := &mysqlRestoreAuthorization{Format: 1, Basis: mysqlRestoreAuthorizationBasis, Roots: roots, Mode: "no_definers", SHA256: core.Hash("mysql-restore-no-definers-v1")}
	if len(roots) == 0 && !dependencies {
		return a, nil
	}
	raw, err := query("SELECT JSON_ARRAY(@@version,@@GLOBAL.partial_revokes,@@GLOBAL.activate_all_roles_on_login,@@GLOBAL.mandatory_roles);\n")
	if err != nil {
		return nil, err
	}
	var globals []any
	if len(raw) > 65536 || json.Unmarshal([]byte(raw), &globals) != nil || len(globals) != 4 || globals[0] != runtimecatalog.MySQLReportedVersion(in.Backup.Version) || globals[1] != float64(0) && globals[1] != float64(1) || globals[2] != float64(0) && globals[2] != float64(1) {
		return nil, errors.New("目标授权版本或全局角色模式未知")
	}
	mandatory, ok := globals[3].(string)
	if !ok {
		return nil, errors.New("目标必选角色模式未知")
	}
	a.Mode = "reachable_roles_and_proxies"
	pending := append([]core.DatabaseBackupDefiner{}, roots...)
	if strings.TrimSpace(mandatory) != "" || dependencies {
		// Mandatory roles are not role_edges. Avoid an incomplete SQL identifier
		// parser: conservatively include every principal and all its grant metadata.
		// This can reject an unrelated administrator change; it never omits a role.
		a.Mode = "mandatory_roles_all_principals"
		if dependencies {
			a.Mode = mysqlAuthorizationDependencyInventory
		}
		all, e := mysqlAuthorizationInventoryBound(query, projection != nil)
		if e != nil {
			return nil, e
		}
		if projection != nil {
			all, e = projection.inventory(in, all)
			if e != nil {
				return nil, e
			}
		}
		pending = append(pending, all...)

	}
	seen := map[core.DatabaseBackupDefiner]bool{}
	nodes := []mysqlAuthorizationNode{}
	bytes := 0
	for i := 0; i < len(pending); i++ {
		name := pending[i]
		if seen[name] {
			continue
		}
		if len(seen) >= mysqlAuthorizationMaxNodes {
			return nil, errors.New("目标授权角色图超过512个账号，未保存不完整摘要")
		}
		seen[name] = true
		controlled := name.User == in.Database.Username && (name.Host == "localhost" || name.Host == "127.0.0.1")
		raw, err := query(mysqlAuthorizationNodeSQL(name, controlled))
		if err != nil {
			return nil, err
		}
		bytes += len(raw)
		if bytes > mysqlAuthorizationMaxBytes {
			return nil, errors.New("目标授权角色图超过4MiB，未保存不完整摘要")
		}
		node, refs, err := parseMySQLAuthorizationNode(raw, name, controlled)
		if err != nil {
			return nil, err
		}
		if projection != nil {
			node, err = projection.node(node, controlled)
			if err != nil {
				return nil, err
			}
			for _, ref := range refs {
				if ref == projection.origin.Administrator {
					return nil, errors.New("授权关系引用本次临时管理员，未省略")
				}
			}
		}
		nodes = append(nodes, node)
		if !mysqlAuthorizationFullInventory(a.Mode) && mysqlAuthorizationHasProxy(node) {
			all, e := mysqlAuthorizationInventoryBound(query, projection != nil)
			if e != nil {
				return nil, e
			}
			if projection != nil {
				all, e = projection.inventory(in, all)
				if e != nil {
					return nil, e
				}
			}
			a.Mode = "proxy_all_principals"
			refs = append(refs, all...)
		}
		// Avoid unbounded duplicate edge accumulation, including cyclic graphs.
		queued := map[core.DatabaseBackupDefiner]bool{}
		for _, other := range pending[i+1:] {
			queued[other] = true
		}
		for _, ref := range refs {
			if !seen[ref] && !queued[ref] {
				if len(seen)+len(queued) >= mysqlAuthorizationMaxNodes {
					return nil, errors.New("目标授权角色图超过512个账号")
				}
				pending = append(pending, ref)
				queued[ref] = true
			}
		}
	}
	sort.Slice(nodes, func(i, j int) bool { return mysqlAuthorizationLess(nodes[i].Account, nodes[j].Account) })
	canonical, err := json.Marshal(struct {
		Format  int                          `json:"format"`
		Mode    string                       `json:"mode"`
		Roots   []core.DatabaseBackupDefiner `json:"roots"`
		Globals []any                        `json:"globals"`
		Nodes   []mysqlAuthorizationNode     `json:"nodes"`
	}{1, a.Mode, roots, globals, nodes})
	if err != nil {
		return nil, err
	}
	a.Nodes, a.SHA256 = len(nodes), core.Hash(string(canonical))
	return a, nil
}

func captureMySQLRestoreAuthorization(in mysqlRehearsalRequest, query mysqlAuthorizationQuery) (*mysqlRestoreAuthorization, error) {
	return captureMySQLRestoreAuthorizationMode(in, query, false)
}

func captureMySQLRestoreAuthorizationMode(in mysqlRehearsalRequest, query mysqlAuthorizationQuery, dependencies bool) (*mysqlRestoreAuthorization, error) {
	return captureMySQLRestoreAuthorizationProjected(in, query, dependencies, nil)
}

func captureMySQLRestoreAuthorizationProjected(in mysqlRehearsalRequest, query mysqlAuthorizationQuery, dependencies bool, projection *mysqlMaintenancePrivilegeProjection) (*mysqlRestoreAuthorization, error) {
	first, err := observeMySQLRestoreAuthorizationProjected(in, query, dependencies, projection)
	if err != nil {
		return nil, err
	}
	second, err := observeMySQLRestoreAuthorizationProjected(in, query, dependencies, projection)
	if err != nil {
		return nil, err
	}
	x, _ := json.Marshal(first)
	y, _ := json.Marshal(second)
	if string(x) != string(y) {
		return nil, errors.New("目标授权在连续观察中变化，未绑定不稳定条件")
	}
	first.ObservedAt = core.Now()
	if !validMySQLRestoreAuthorization(in, first) {
		return nil, errors.New("目标授权快照绑定无效")
	}
	return first, nil
}

func verifyMySQLRestoreAuthorization(ctx context.Context, p mysqlRestoreRehearsalPlan) error {
	if !validRestoreRehearsalPlan(p) {
		return errors.New("原恢复授权计划无效")
	}
	if p.Format == 1 {
		return nil // Never manufacture new conditions for an old recovery journal.
	}
	actual, err := captureMySQLRestoreAuthorizationMode(p.Request, func(sql string) (string, error) { return mysqlQuery(ctx, p.Operation.Server, sql) }, p.CurrentTargetAuthorization.Mode == mysqlAuthorizationDependencyInventory)
	if err != nil {
		return err
	}
	want := p.CurrentTargetAuthorization
	if actual.SHA256 != want.SHA256 || actual.Mode != want.Mode || actual.Nodes != want.Nodes {
		return errors.New("原恢复计划的定义者、角色或授权内容已变化；未接受新的授权条件，请核对原任务")
	}
	return nil
}
