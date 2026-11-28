//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"reflect"
	"strings"
)

func mysqlMaintenanceAdminEndpointMatches(r mysqlMaintenanceAdminRecord, ep mysqlMaintenanceEndpoint, actor string) bool {
	want := r.Target.Endpoint
	want.Actor = actor
	return ep == want
}

func mysqlMaintenanceAdminOwnAccount(ctx context.Context, r mysqlMaintenanceAdminRecord, query mysqlRestoreQuery) (mysqlMaintenanceAccount, bool, error) {
	o, e := mysqlMaintenanceObserve(ctx, query)
	if e != nil {
		return mysqlMaintenanceAccount{}, false, e
	}
	if o.UUID != r.Original.UUID || o.Version != r.Original.Version {
		return mysqlMaintenanceAccount{}, false, errors.New("原维护管理员所处实例已变化")
	}
	for _, a := range o.Accounts {
		if a.Account != r.Administrator {
			continue
		}
		raw, e := query(ctx, "SELECT ATTRIBUTE FROM information_schema.USER_ATTRIBUTES WHERE BINARY USER=BINARY "+mysqlUTF8Literal(a.Account.User)+" AND BINARY HOST=BINARY "+mysqlUTF8Literal(a.Account.Host)+";\n")
		var got, want any
		if e != nil || len(raw) > 4096 || json.Unmarshal([]byte(raw), &got) != nil || json.Unmarshal([]byte(mysqlMaintenanceAdminAttribute(r)), &want) != nil || !reflect.DeepEqual(got, want) {
			return a, true, errors.New("同名账号缺少原创建标记，拒绝接管或删除")
		}
		return a, true, nil
	}
	return mysqlMaintenanceAccount{}, false, nil
}

func mysqlMaintenanceAdminOriginalSource(ctx context.Context, r mysqlMaintenanceAdminRecord, bootstrap mysqlRestoreQuery) (bool, error) {
	ep, e := observeMySQLMaintenanceEndpoint(ctx, bootstrap)
	if e != nil || !mysqlMaintenanceAdminEndpointMatches(r, ep, r.Original.Actor) {
		return false, errors.New("原root登录未核对相同实例、端点与身份")
	}
	o, e := mysqlMaintenanceObserve(ctx, bootstrap)
	if e != nil {
		return false, e
	}
	accounts := []mysqlMaintenanceAccount{}
	present := false
	for _, a := range o.Accounts {
		if a.Account == r.Administrator {
			present = true
			continue
		}
		accounts = append(accounts, a)
	}
	o.Accounts = accounts
	if !sameJournalValue(o, r.Original) {
		return present, errors.New("原账号认证、锁定或全局状态尚未恢复，未退出维护")
	}
	return present, nil
}

func verifyMySQLMaintenanceAdminReady(ctx context.Context, r mysqlMaintenanceAdminRecord, authenticated mysqlRestoreQuery) (string, error) {
	ep, e := observeMySQLMaintenanceEndpoint(ctx, authenticated)
	if e != nil || !mysqlMaintenanceAdminEndpointMatches(r, ep, r.Administrator.User+"@localhost") {
		return "", errors.New("原新凭据未认证为同一实例的专用管理员")
	}
	a, present, e := mysqlMaintenanceAdminOwnAccount(ctx, r, authenticated)
	if e != nil || !present || a.Locked != "N" || r.ReadyAuthSHA != "" && a.AuthSHA != r.ReadyAuthSHA {
		return "", errors.New("原管理员认证摘要、锁定或创建标记未完整核对")
	}
	where := mysqlDefinerWhere(r.Administrator)
	ps, e := mysqlMaintenanceAdminDynamicPrivileges(r.Operation.Backup.Version)
	if e != nil {
		return "", e
	}
	raw, e := authenticated(ctx, "SELECT CONCAT("+strings.Join(mysqlAuthorizationGlobals, ",")+"),account_locked FROM mysql.user WHERE "+where+";SELECT JSON_ARRAY(PRIV,WITH_GRANT_OPTION) FROM mysql.global_grants WHERE "+where+" ORDER BY BINARY PRIV;\n")
	lines := strings.Split(raw, "\n")
	if e != nil || len(lines) != len(ps)+1 || lines[0] != strings.Repeat("Y", len(mysqlAuthorizationGlobals))+"\tN" {
		return "", errors.New("原管理员完整静态/动态授权未完成，未补授或重放SQL")
	}
	for i, p := range ps {
		var f []string
		if json.Unmarshal([]byte(lines[i+1]), &f) != nil || len(f) != 2 || f[0] != p || f[1] != "Y" {
			return "", errors.New("原管理员动态授权偏离原固定清单")
		}
	}
	return a.AuthSHA, nil
}

// Caller owns the original instance/dispatch/runtime locks. A creating record
// only observes the same identity/secret/permissions. It never replays CREATE or
// completes a partial GRANT. Ordinary error text contains no SQL or credential.
func ensureMySQLMaintenanceAdminSourceAt(ctx context.Context, base, id string, bootstrap, authenticated mysqlRestoreQuery) error {
	r, e := readMySQLMaintenanceAdminAt(base, id)
	if e != nil {
		return e
	}
	if r.Phase == "retired" || r.Phase == "dropping" {
		return errors.New("原维护管理员已进入退役，不能重新启用")
	}
	if r.Phase == "ready" {
		_, e = verifyMySQLMaintenanceAdminReady(ctx, r, authenticated)
		return e // No write, timestamp refresh, bootstrap login or new SQL intent.
	}
	present, e := mysqlMaintenanceAdminOriginalSource(ctx, r, bootstrap)
	if e != nil {
		return e
	}
	if r.Phase == "prepared" {
		if r.Format != 2 {
			return errors.New("旧格式创建意图仅保留原记录，拒绝重发未绑定本实例日志范围的ACL")
		}
		if present {
			return errors.New("创建意图前存在同名账号，未接管")
		}
		if e = mysqlMaintenanceAdminHasDependencies(ctx, r, bootstrap); e != nil {
			return e // Do not adopt an existing orphan DEFINER via CREATE USER.
		}
		r.Phase = "creating"
		if e = saveMySQLMaintenanceAdminAt(base, r); e != nil {
			return e
		}
		sql, e := mysqlMaintenanceAdminCreationSQL(r)
		if e != nil {
			return e
		}
		_, _ = bootstrap(ctx, sql)
	}
	// This also handles a real committed CREATE/GRANT with a lost response.
	// A bare successful command is never the ready decision.
	auth, e := verifyMySQLMaintenanceAdminReady(ctx, r, authenticated)
	if e != nil {
		return errors.New("原管理员创建结果尚未完整核对，保留creating；只能观察或按原记录清理")
	}
	r.Phase, r.ReadyAuthSHA = "ready", auth
	return saveMySQLMaintenanceAdminAt(base, r)
}

func ensureMySQLMaintenanceAdminAt(ctx context.Context, base, id string, bootstrap mysqlRestoreQuery) error {
	return ensureMySQLMaintenanceAdminSourceAt(ctx, base, id, bootstrap, func(c context.Context, sql string) (string, error) {
		return mysqlMaintenanceAdminQueryAt(c, base, id, sql)
	})
}

func mysqlMaintenanceAdminRetirementBindingAt(base string, r mysqlMaintenanceAdminRecord, decision mysqlMaintenanceDecision) (string, error) {
	g, e := readMySQLRestoreMaintenanceAt(base, r.Operation.JobID)
	if errors.Is(e, os.ErrNotExist) {
		if decision.Outcome != "original_preserved" {
			return "", errors.New("没有原实例维护守卫，不能补造数据提交/回滚决定")
		}
		return "", nil
	}
	if e != nil {
		return "", e
	}
	if g.Phase != "released" || g.Decision == nil || *g.Decision != decision || !sameOverwriteOperation(g.Operation, r.Operation) || g.Consent != r.Consent {
		return "", errors.New("原数据/访问维护尚未完成，未删除恢复所需管理员")
	}
	o := g.Original
	o.Actor = r.Original.Actor
	accounts := []mysqlMaintenanceAccount{}
	for _, a := range o.Accounts {
		if a.Account == r.Administrator {
			if a.AuthSHA != r.ReadyAuthSHA || a.Locked != "N" {
				return "", errors.New("实例维护守卫未绑定原专用管理员")
			}
			continue
		}
		accounts = append(accounts, a)
	}
	o.Accounts = accounts
	if !sameJournalValue(o, r.Original) {
		return "", errors.New("维护管理员原源状态与访问守卫不同")
	}
	return g.Binding, nil
}

func mysqlMaintenanceAdminHasDependencies(ctx context.Context, r mysqlMaintenanceAdminRecord, bootstrap mysqlRestoreQuery) error {
	definer := mysqlUTF8Literal(r.Administrator.User + "@localhost")
	where := mysqlDefinerWhere(r.Administrator)
	// Own routine grants may be assigned automatically when importing explicit
	// historical DEFINERs. DROP USER removes those own grants only. Definitions
	// using this temporary identity, role users and proxy users may not be orphaned.
	sql := "SELECT (SELECT COUNT(*) FROM information_schema.VIEWS WHERE BINARY DEFINER=BINARY " + definer + ")+(SELECT COUNT(*) FROM information_schema.ROUTINES WHERE BINARY DEFINER=BINARY " + definer + ")+(SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE BINARY DEFINER=BINARY " + definer + ")+(SELECT COUNT(*) FROM information_schema.EVENTS WHERE BINARY DEFINER=BINARY " + definer + ")+(SELECT COUNT(*) FROM mysql.role_edges WHERE BINARY FROM_USER=BINARY " + mysqlUTF8Literal(r.Administrator.User) + " AND BINARY FROM_HOST=BINARY 'localhost')+(SELECT COUNT(*) FROM mysql.proxies_priv WHERE (" + where + ") OR (BINARY Proxied_user=BINARY " + mysqlUTF8Literal(r.Administrator.User) + " AND BINARY Proxied_host=BINARY 'localhost'));\n"
	got, e := bootstrap(ctx, sql)
	if e != nil || got != "0" {
		return errors.New("专用管理员仍被定义者、角色或代理引用，未制造孤立对象")
	}
	return nil
}

// This is called only after the original worker/clients/cgroup have stopped or
// by that same still-owning worker after its durable data/access decision.
// It does not authorize replay of the restore. An unknown DROP is observation
// only; an absent original account finishes the original teardown.
func retireMySQLMaintenanceAdminSourceAt(ctx context.Context, base, id string, decision mysqlMaintenanceDecision, bootstrap, authenticated mysqlRestoreQuery) error {
	r, e := readMySQLMaintenanceAdminAt(base, id)
	if e != nil {
		return e
	}
	if r.Retirement != nil && r.Retirement.Decision != decision {
		return errors.New("原管理员退役的数据决定不能替换")
	}
	if r.Phase == "retired" {
		return nil // Original receipt only; no new login, DROP, credential or write.
	}
	maintenance, e := mysqlMaintenanceAdminRetirementBindingAt(base, r, decision)
	if e != nil {
		return e
	}
	present, e := mysqlMaintenanceAdminOriginalSource(ctx, r, bootstrap)
	if e != nil {
		return e
	}
	if r.Phase == "dropping" {
		if present {
			return errors.New("原DROP结果仍未确认，不重放；保留原管理员退役意图")
		}
		if r.Format == 2 {
			if e = mysqlMaintenanceCleanupObserveClosed(ctx, base, r, bootstrap); e != nil {
				return e
			}
		}
	} else {
		retirement := &mysqlMaintenanceAdminRetirement{Decision: decision, MaintenanceBinding: maintenance, WasAbsent: !present}
		if present {
			if r.Format != 2 {
				return errors.New("旧格式活动管理员缺少持久排空协议，不能直接删除；保留原记录")
			}
			if r.Phase == "prepared" {
				return errors.New("原创建意图前已有账号，不能按本任务删除")
			}
			a, exists, e := mysqlMaintenanceAdminOwnAccount(ctx, r, bootstrap)
			if e != nil || !exists || r.ReadyAuthSHA != "" && r.ReadyAuthSHA != a.AuthSHA {
				return errors.New("原临时账号创建标记或认证摘要变化，未删除")
			}
			ep, e := observeMySQLMaintenanceEndpoint(ctx, authenticated)
			if e != nil || !mysqlMaintenanceAdminEndpointMatches(r, ep, r.Administrator.User+"@localhost") {
				return errors.New("原新凭据未证实账号所有权，未删除同名账号")
			}
			if e = mysqlMaintenanceAdminHasDependencies(ctx, r, bootstrap); e != nil {
				return e
			}
			retirement.AccountAuthSHA = a.AuthSHA
		}
		r.Phase, r.Retirement = "dropping", retirement
		if e = saveMySQLMaintenanceAdminAt(base, r); e != nil {
			return e
		}
		if present {
			if r.Format == 2 {
				if e = runMySQLMaintenanceCleanupAt(ctx, base, r, core.Hash(r.Binding + "initial cleanup")[:32], bootstrap, nil); e != nil {
					return e
				}
			}
		}
		present, e = mysqlMaintenanceAdminOriginalSource(ctx, r, bootstrap)
		if e != nil || present {
			return errors.New("原临时账号删除结果尚未确认，保留dropping与凭据；未重放DROP")
		}
		if r.Format == 2 {
			if e = mysqlMaintenanceCleanupObserveClosed(ctx, base, r, bootstrap); e != nil {
				return e
			}
		}
	}
	r.Phase, r.Secret = "retired", ""
	return saveMySQLMaintenanceAdminAt(base, r)
}

func retireMySQLMaintenanceAdminAt(ctx context.Context, base, id string, decision mysqlMaintenanceDecision, bootstrap mysqlRestoreQuery) error {
	return retireMySQLMaintenanceAdminSourceAt(ctx, base, id, decision, bootstrap, func(c context.Context, sql string) (string, error) {
		return mysqlMaintenanceAdminQueryAt(c, base, id, sql)
	})
}

func mysqlMaintenanceAdminMatchesGuard(r mysqlMaintenanceAdminRecord, g mysqlRestoreMaintenance) bool {
	if !sameOverwriteOperation(r.Operation, g.Operation) || r.Consent != g.Consent || r.Administrator != g.Administrator || r.ReadyAuthSHA == "" {
		return false
	}
	o := g.Original
	o.Actor = r.Original.Actor
	accounts := []mysqlMaintenanceAccount{}
	found := false
	for _, a := range o.Accounts {
		if a.Account == r.Administrator {
			if a.Locked != "N" || a.AuthSHA != r.ReadyAuthSHA {
				return false
			}
			found = true
			continue
		}
		accounts = append(accounts, a)
	}
	o.Accounts = accounts
	return found && sameJournalValue(o, r.Original)
}

// A new guard may not silently capture an original account change occurring
// after the administrator intent. Existing guards keep their original bytes.
func prepareMySQLRestoreMaintenanceWithAdminAt(ctx context.Context, base, id string) (mysqlRestoreMaintenance, error) {
	r, e := readMySQLMaintenanceAdminAt(base, id)
	if e != nil || r.Phase != "ready" {
		return mysqlRestoreMaintenance{}, errors.New("原维护管理员尚未完整就绪")
	}
	client, e := mysqlMaintenanceAdminClientAt(ctx, base, id)
	if e != nil {
		return mysqlRestoreMaintenance{}, e
	}
	g, e := prepareMySQLRestoreMaintenanceAt(ctx, base, r.Operation, r.Consent, func(_ context.Context, sql string) (string, error) { return client.query(sql) })
	if e != nil {
		return g, e
	}
	if !mysqlMaintenanceAdminMatchesGuard(r, g) {
		return g, errors.New("原账号状态在管理员准备后变化，未接受新状态或进入维护")
	}
	return g, nil
}
