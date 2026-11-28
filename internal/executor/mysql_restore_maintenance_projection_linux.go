//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"reflect"
	"sort"
)

type mysqlMaintenancePrivilegeAccount struct {
	Account core.DatabaseBackupDefiner `json:"account"`
	Locked  string                     `json:"original_locked"`
}

// This is current execution ownership, never archive provenance. The plan's
// context binding seals it; private clones consume the already projected graph
// and do not acquire permission to edit a real source's grant tables.
type mysqlMaintenancePrivilegeOrigin struct {
	Format               int                                `json:"format"`
	Basis                string                             `json:"basis"`
	JobID                string                             `json:"job_id"`
	ServerID             string                             `json:"server_id"`
	DatabaseID           string                             `json:"database_id"`
	BackupID             string                             `json:"backup_id"`
	BackupSHA            string                             `json:"backup_SHA256"`
	Administrator        core.DatabaseBackupDefiner         `json:"administrator"`
	AdministratorBinding string                             `json:"administrator_binding"`
	MaintenanceBinding   string                             `json:"maintenance_binding"`
	OriginalSHA          string                             `json:"original_observation_SHA256"`
	Accounts             []mysqlMaintenancePrivilegeAccount `json:"original_accounts"`
	Binding              string                             `json:"binding"`
}

func mysqlMaintenancePrivilegeOriginBinding(v mysqlMaintenancePrivilegeOrigin) string {
	v.Binding = ""
	raw, _ := json.Marshal(v)
	return core.Hash(string(raw))
}

func validMySQLMaintenancePrivilegeOrigin(in mysqlRehearsalRequest, v *mysqlMaintenancePrivilegeOrigin) bool {
	if v == nil || v.Format != 1 || v.Basis != "current_maintenance_ownership_not_backup_history" || v.JobID != in.JobID || v.ServerID != in.Server.ID || v.DatabaseID != in.Database.ID || v.BackupID != in.Backup.ID || v.BackupSHA != in.Backup.SHA256 || !core.ValidDatabaseBackupDefiner(v.Administrator) || v.Administrator.Host != "localhost" || v.Administrator.User == in.Database.Username || !validMySQLPrivilegeSHA(v.AdministratorBinding) || !validMySQLPrivilegeSHA(v.MaintenanceBinding) || !validMySQLPrivilegeSHA(v.OriginalSHA) || len(v.Accounts) < 1 || len(v.Accounts) > mysqlAuthorizationMaxNodes || v.Binding != mysqlMaintenancePrivilegeOriginBinding(*v) {
		return false
	}
	for i, a := range v.Accounts {
		if !core.ValidDatabaseBackupDefiner(a.Account) || a.Account == v.Administrator || a.Locked != "N" && a.Locked != "Y" || i > 0 && !mysqlAuthorizationLess(v.Accounts[i-1].Account, a.Account) {
			return false
		}
	}
	raw, _ := json.Marshal(v)
	return len(raw) <= 256<<10
}

type mysqlMaintenancePrivilegeProjection struct {
	origin    mysqlMaintenancePrivilegeOrigin
	base      string
	operation core.DatabaseOperation
	phase     string
	query     mysqlAuthorizationQuery
	rollback  *mysqlRollbackViewScope
}

func mysqlMaintenancePrivilegeOriginFor(r mysqlMaintenanceAdminRecord, g mysqlRestoreMaintenance) mysqlMaintenancePrivilegeOrigin {
	raw, _ := json.Marshal(r.Original)
	v := mysqlMaintenancePrivilegeOrigin{Format: 1, Basis: "current_maintenance_ownership_not_backup_history", JobID: r.Operation.JobID, ServerID: r.Operation.Server.ID, DatabaseID: r.Operation.Database.ID, BackupID: r.Operation.Backup.ID, BackupSHA: r.Operation.Backup.SHA256, Administrator: r.Administrator, AdministratorBinding: r.Binding, MaintenanceBinding: g.Binding, OriginalSHA: core.Hash(string(raw)), Accounts: []mysqlMaintenancePrivilegeAccount{}}
	for _, a := range r.Original.Accounts {
		v.Accounts = append(v.Accounts, mysqlMaintenancePrivilegeAccount{Account: a.Account, Locked: a.Locked})
	}
	v.Binding = mysqlMaintenancePrivilegeOriginBinding(v)
	return v
}

// Caller retains the original instance/runtime/retention locks. Only this exact
// persisted administrator and these exact owned locks are projected away.
func mysqlMaintenanceRestoreClientAt(ctx context.Context, base string, op core.DatabaseOperation, client mysqlBackupClient) (mysqlBackupClient, error) {
	return mysqlMaintenanceRestoreClientUsing(ctx, base, op, client, nil)
}

func mysqlMaintenanceRestoreClientUsing(ctx context.Context, base string, op core.DatabaseOperation, client mysqlBackupClient, rollback *mysqlRollbackViewScope) (mysqlBackupClient, error) {
	if client.query == nil || client.command == nil || client.maintenance != nil {
		return mysqlBackupClient{}, errors.New("缺少原维护密封客户端或重复投影")
	}
	r, e := readMySQLMaintenanceAdminAt(base, op.JobID)
	if e != nil {
		return mysqlBackupClient{}, e
	}
	g, e := readMySQLRestoreMaintenanceAt(base, op.JobID)
	if e != nil {
		return mysqlBackupClient{}, e
	}
	if !sameOverwriteOperation(r.Operation, op) || !mysqlMaintenanceAdminMatchesGuard(r, g) || r.Format != 2 || r.Phase != "ready" || g.Phase != "prepared" && g.Phase != "quiescent" {
		return mysqlBackupClient{}, errors.New("没有本任务已就绪管理员及明确持有的维护状态")
	}
	p := &mysqlMaintenancePrivilegeProjection{origin: mysqlMaintenancePrivilegeOriginFor(r, g), base: base, operation: op, phase: g.Phase, query: client.query, rollback: rollback}
	if e = p.fence(ctx); e != nil {
		return mysqlBackupClient{}, e
	}
	client.maintenance = p
	return client, nil
}

func (p *mysqlMaintenancePrivilegeProjection) fence(ctx context.Context) error {
	if p == nil {
		return errors.New("原维护投影缺失")
	}
	r, e := readMySQLMaintenanceAdminAt(p.base, p.operation.JobID)
	if e != nil {
		return e
	}
	g, e := readMySQLRestoreMaintenanceAt(p.base, p.operation.JobID)
	if e != nil {
		return e
	}
	if !sameOverwriteOperation(r.Operation, p.operation) || r.Phase != "ready" || g.Phase != p.phase || g.Phase != "prepared" && g.Phase != "quiescent" || !mysqlMaintenanceAdminMatchesGuard(r, g) || !reflect.DeepEqual(mysqlMaintenancePrivilegeOriginFor(r, g), p.origin) {
		return errors.New("原维护管理员、阶段、账号原态或守卫绑定变化，未采集授权")
	}
	q := func(c context.Context, sql string) (string, error) {
		if e := c.Err(); e != nil {
			return "", e
		}
		return p.query(sql)
	}
	if _, e = verifyMySQLMaintenanceAdminReady(ctx, r, q); e != nil {
		return e
	}
	o, e := mysqlMaintenanceObserve(ctx, q)
	if e != nil {
		return e
	}
	if g.Phase == "prepared" {
		if !sameJournalValue(o, g.Original) {
			return errors.New("尚未持有维护锁，不能归一化外部账号变化")
		}
	} else if e = mysqlMaintenanceAccountState(g, o, true); e != nil {
		return e
	}
	if p.rollback != nil {
		if p.phase != "quiescent" || p.rollback.fs.Authority.Guards != p.base || core.DatabaseRestoreOperationSHA256(p.operation) != p.rollback.operationSHA {
			return errors.New("回滚专用视图权限不属于原静止客户端")
		}
		if e = p.rollback.dependencies(ctx, r, q); e != nil {
			return e
		}
	} else if e = mysqlMaintenanceAdminHasDependencies(ctx, r, q); e != nil {
		return e
	}
	// Mandatory roles need no role_edges row. Read the current actor's complete
	// applicable-role metadata rather than parsing or guessing SQL account text.
	w := mysqlDefinerWhere(r.Administrator)
	u, h := mysqlUTF8Literal(r.Administrator.User), mysqlUTF8Literal(r.Administrator.Host)
	sql := "SELECT (SELECT COUNT(*) FROM mysql.role_edges WHERE BINARY TO_USER=BINARY " + u + " AND BINARY TO_HOST=BINARY " + h + ")+(SELECT COUNT(*) FROM mysql.default_roles WHERE (" + w + ") OR (BINARY DEFAULT_ROLE_USER=BINARY " + u + " AND BINARY DEFAULT_ROLE_HOST=BINARY " + h + "))+(SELECT COUNT(*) FROM information_schema.APPLICABLE_ROLES WHERE BINARY ROLE_NAME=BINARY " + u + " AND BINARY ROLE_HOST=BINARY " + h + " AND IS_MANDATORY='YES');\n"
	got, e := p.query(sql)
	if e != nil || got != "0" {
		return errors.New("本次临时管理员具有角色、默认角色或必选角色引用，不能省略")
	}
	return nil
}

func (p *mysqlMaintenancePrivilegeProjection) inventory(in mysqlRehearsalRequest, all []core.DatabaseBackupDefiner) ([]core.DatabaseBackupDefiner, error) {
	if !validMySQLMaintenancePrivilegeOrigin(in, &p.origin) {
		return nil, errors.New("原维护投影脱离恢复请求")
	}
	out := []core.DatabaseBackupDefiner{}
	own := 0
	for _, a := range all {
		if a == p.origin.Administrator {
			own++
			continue
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return mysqlAuthorizationLess(out[i], out[j]) })
	if own != 1 || len(out) != len(p.origin.Accounts) {
		return nil, errors.New("本次管理员或完整原账号清单变化")
	}
	for i, a := range out {
		if a != p.origin.Accounts[i].Account {
			return nil, errors.New("存在非原账号，未按用户名前缀省略")
		}
	}
	return out, nil
}

func (p *mysqlMaintenancePrivilegeProjection) node(n mysqlAuthorizationNode, controlled bool) (mysqlAuthorizationNode, error) {
	if n.Account == p.origin.Administrator {
		return n, errors.New("原归档或授权图引用本次临时管理员，不能省略")
	}
	var original *mysqlMaintenancePrivilegeAccount
	for i, a := range p.origin.Accounts {
		if a.Account == n.Account {
			original = &p.origin.Accounts[i]
			break
		}
	}
	if original == nil {
		return n, errors.New("授权节点不是原完整维护账号")
	}
	if controlled {
		return n, nil
	} // Full direct rows are separately projected below.
	out := mysqlAuthorizationNode{Account: n.Account, Rows: append([]string{}, n.Rows...)}
	for i, row := range out.Rows {
		var f []any
		if json.Unmarshal([]byte(row), &f) != nil || len(f) < 1 {
			return n, errors.New("未知原授权行")
		}
		if f[0] == "identity" {
			want := original.Locked
			if p.phase == "quiescent" {
				want = "Y"
			}
			if len(f) != 6 || f[4] != want {
				return n, errors.New("账号锁不属于原已持有维护状态")
			}
			f[4] = original.Locked
			raw, _ := json.Marshal(f)
			out.Rows[i] = string(raw)
		}
	}
	sort.Strings(out.Rows)
	return out, nil
}

func validateMySQLMaintenancePrivilegeGraph(in mysqlRehearsalRequest, c mysqlRehearsalPrivilegeContext) error {
	if c.Maintenance == nil {
		return nil
	}
	if !validMySQLMaintenancePrivilegeOrigin(in, c.Maintenance) || c.Environment == nil || c.Graph.Mode != mysqlAuthorizationDependencyInventory || len(c.Graph.Nodes) != len(c.Maintenance.Accounts) {
		return errors.New("原维护投影未绑定完整依赖权限环境")
	}
	for i, n := range c.Graph.Nodes {
		if n.Account != c.Maintenance.Accounts[i].Account {
			return errors.New("原维护权限图省略其他主体或包含临时管理员")
		}
		for _, row := range n.Rows {
			var f []any
			json.Unmarshal([]byte(row), &f)
			if len(f) == 6 && f[0] == "identity" && f[4] != c.Maintenance.Accounts[i].Locked {
				return errors.New("原完整权限图误记录维护期间锁态")
			}
		}
	}
	for _, a := range c.Graph.Roots {
		if a == c.Maintenance.Administrator {
			return errors.New("历史归档引用临时管理员")
		}
	}
	return nil
}

func (p *mysqlMaintenancePrivilegeProjection) matches(origin *mysqlMaintenancePrivilegeOrigin) bool {
	return p != nil && origin != nil && reflect.DeepEqual(p.origin, *origin)
}

func prepareRestoreRehearsalPlanWithMaintenanceAt(ctx context.Context, plans, backups, environments string, op core.DatabaseOperation, confirmed bool) (mysqlRestoreRehearsalPlan, error) {
	// Existing/partial intents are handled by the original locked reader. Do not
	// reopen an administrator, recapture SQL or enlarge an old plan on observation.
	for _, suffix := range []string{".json", ".privileges.json", ".capture-intent.json"} {
		if _, e := rehearsalPrivateBytes(plans, op.JobID+suffix, 8<<20); e == nil || !errors.Is(e, os.ErrNotExist) {
			return prepareRestoreRehearsalPlanSourceAt(ctx, plans, backups, environments, op, confirmed, true, mysqlBackupClient{})
		}
	}
	client, e := mysqlMaintenanceAdminClientAt(ctx, mysqlRestoreMaintenanceGuards, op.JobID)
	if e != nil {
		return mysqlRestoreRehearsalPlan{}, e
	}
	client, e = mysqlMaintenanceRestoreClientAt(ctx, mysqlRestoreMaintenanceGuards, op, client)
	if e != nil {
		return mysqlRestoreRehearsalPlan{}, e
	}
	return prepareRestoreRehearsalPlanSourceAt(ctx, plans, backups, environments, op, confirmed, true, client)
}
