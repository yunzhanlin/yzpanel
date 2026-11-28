//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// This is private component state, not an HTTP retry capability. A new attempt
// requires the caller's original instance lock and a fresh worker/cgroup fence.
// Older ambiguous attempts are retained verbatim and never replayed.
type mysqlMaintenanceCleanupAttempt struct {
	ID       string   `json:"id"`
	Created  string   `json:"created_at"`
	Phase    string   `json:"phase"`
	Sessions []uint64 `json:"sessions"`
}

type mysqlMaintenanceCleanup struct {
	Format       int                              `json:"format"`
	AdminBinding string                           `json:"administrator_binding"`
	Retirement   mysqlMaintenanceAdminRetirement  `json:"retirement"`
	Attempts     []mysqlMaintenanceCleanupAttempt `json:"attempts"`
}

func mysqlMaintenanceCleanupPhase(s string) int {
	return slices.Index([]string{"intent", "locking", "draining", "dropping", "completed"}, s)
}

func readMySQLMaintenanceCleanupAt(base string, r mysqlMaintenanceAdminRecord) (mysqlMaintenanceCleanup, error) {
	var v mysqlMaintenanceCleanup
	raw, e := rehearsalPrivateBytes(base, r.Operation.JobID+".administrator-cleanup.json", 128<<10)
	if e != nil {
		return v, e
	}
	if decodeNginxGuardObject(raw, &v) != nil || v.Format != 1 || r.Retirement == nil || v.AdminBinding != r.Binding || v.Retirement != *r.Retirement || len(v.Attempts) < 1 || len(v.Attempts) > 16 {
		return v, errors.New("原管理员清理历史不完整或绑定变化")
	}
	seen := map[string]bool{}
	for _, a := range v.Attempts {
		_, e := time.Parse(time.RFC3339, a.Created)
		if !core.ValidID(a.ID) || seen[a.ID] || e != nil || mysqlMaintenanceCleanupPhase(a.Phase) < 0 || a.Sessions == nil || len(a.Sessions) > 1024 || !slices.IsSorted(a.Sessions) {
			return v, errors.New("原管理员清理尝试或连接清单无效")
		}
		seen[a.ID] = true
		for i, id := range a.Sessions {
			if id == 0 || i > 0 && id == a.Sessions[i-1] {
				return v, errors.New("原管理员清理连接重复或无效")
			}
		}
	}
	return v, nil
}

func saveMySQLMaintenanceCleanupAt(base string, r mysqlMaintenanceAdminRecord, v mysqlMaintenanceCleanup) error {
	if r.Retirement == nil || v.Format != 1 || v.AdminBinding != r.Binding || v.Retirement != *r.Retirement || len(v.Attempts) == 0 || len(v.Attempts) > 16 {
		return errors.New("清理历史缺少完整原管理员绑定")
	}
	seen := map[string]bool{}
	for _, a := range v.Attempts {
		_, e := time.Parse(time.RFC3339, a.Created)
		if !core.ValidID(a.ID) || seen[a.ID] || e != nil || mysqlMaintenanceCleanupPhase(a.Phase) < 0 || a.Sessions == nil || len(a.Sessions) > 1024 || !slices.IsSorted(a.Sessions) {
			return errors.New("无效清理尝试或连接清单")
		}
		seen[a.ID] = true
		for i, id := range a.Sessions {
			if id == 0 || i > 0 && id == a.Sessions[i-1] {
				return errors.New("无效清理连接")
			}
		}
	}
	old, e := readMySQLMaintenanceCleanupAt(base, r)
	if e == nil {
		if old.Format != v.Format || old.AdminBinding != v.AdminBinding || old.Retirement != v.Retirement || len(v.Attempts) < len(old.Attempts) || len(v.Attempts) > len(old.Attempts)+1 {
			return errors.New("不能替换原清理绑定或删除旧尝试")
		}
		for i, a := range old.Attempts {
			b := v.Attempts[i]
			if sameJournalValue(a, b) {
				continue
			}
			if i != len(old.Attempts)-1 || len(v.Attempts) != len(old.Attempts) || a.ID != b.ID || a.Created != b.Created || mysqlMaintenanceCleanupPhase(b.Phase) != mysqlMaintenanceCleanupPhase(a.Phase)+1 {
				return errors.New("不能改写旧清理尝试或跳过持久阶段")
			}
			for _, id := range a.Sessions {
				if !slices.Contains(b.Sessions, id) {
					return errors.New("不能丢弃原清理连接")
				}
			}
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	} else if len(v.Attempts) != 1 || v.Attempts[0].Phase != "intent" {
		return errors.New("没有原清理意图，不能补造执行阶段")
	}
	if len(v.Attempts) > 16 || len(v.Attempts) == 0 || v.Attempts[len(v.Attempts)-1].Sessions == nil {
		return errors.New("管理员清理历史超限")
	}
	raw, e := json.Marshal(v)
	if e != nil || len(raw) > 128<<10 {
		return errors.New("管理员清理历史超过128KiB")
	}
	return atomicWrite(filepath.Join(base, r.Operation.JobID+".administrator-cleanup.json"), raw, 0600)
}

func mysqlMaintenanceAdminSessions(ctx context.Context, r mysqlMaintenanceAdminRecord, query mysqlRestoreQuery, requireRootQuiet bool) ([]uint64, error) {
	raw, e := query(ctx, "SELECT JSON_OBJECT('threads',COALESCE((SELECT JSON_ARRAYAGG(JSON_OBJECT('id',ID,'user',USER,'command',COMMAND)) FROM information_schema.PROCESSLIST WHERE ID<>CONNECTION_ID()),JSON_ARRAY()));\n")
	var v struct {
		Threads []struct {
			ID      uint64 `json:"id"`
			User    string `json:"user"`
			Command string `json:"command"`
		} `json:"threads"`
	}
	if e != nil || len(raw) > 128<<10 || !mysqlMaintenanceRequiredJSONFields([]byte(raw), "threads") || decodeNginxGuardObject([]byte(raw), &v) != nil || len(v.Threads) > 1024 {
		return nil, errors.New("无法完整核对原管理员连接")
	}
	ids, seen := []uint64{}, map[uint64]bool{}
	for _, t := range v.Threads {
		if t.ID == 0 || seen[t.ID] || t.User == "" || t.Command == "" {
			return nil, errors.New("管理员清理连接身份不完整")
		}
		seen[t.ID] = true
		if requireRootQuiet && t.User == "root" {
			return nil, errors.New("仍有其他root连接，未确认旧服务器端命令已结束")
		}
		if t.User == r.Administrator.User {
			if t.Command == "Connect" || t.Command == "Daemon" || strings.HasPrefix(t.Command, "Binlog Dump") {
				return nil, errors.New("原管理员存在未知或内部连接，未猜测为普通客户端")
			}
			ids = append(ids, t.ID)
		}
	}
	slices.Sort(ids)
	return ids, nil
}

func mysqlMaintenanceCleanupQuiet(ctx context.Context, r mysqlMaintenanceAdminRecord, v mysqlMaintenanceCleanup, query mysqlRestoreQuery) error {
	ids, e := mysqlMaintenanceAdminSessions(ctx, r, query, false)
	if e != nil || len(ids) != 0 {
		return errors.New("原管理员仍有客户端，未退役凭据")
	}
	all := []uint64{}
	for _, a := range v.Attempts {
		all = append(all, a.Sessions...)
	}
	slices.Sort(all)
	all = slices.Compact(all)
	if len(all) == 0 {
		return nil
	}
	nums := make([]string, len(all))
	for i, id := range all {
		nums[i] = strconv.FormatUint(id, 10)
	}
	raw, e := query(ctx, "SELECT COUNT(*) FROM information_schema.INNODB_TRX WHERE trx_mysql_thread_id IN ("+strings.Join(nums, ",")+");\n")
	if e != nil || raw != "0" {
		return errors.New("原管理员事务尚未完整回滚")
	}
	return nil
}

func mysqlMaintenanceCleanupObserveClosed(ctx context.Context, base string, r mysqlMaintenanceAdminRecord, query mysqlRestoreQuery) error {
	v, e := readMySQLMaintenanceCleanupAt(base, r)
	if errors.Is(e, os.ErrNotExist) && r.Retirement.WasAbsent {
		v = mysqlMaintenanceCleanup{}
	} else if e != nil {
		return e
	}
	return mysqlMaintenanceCleanupQuiet(ctx, r, v, query)
}

// Executed once per freshly persisted attempt, never by observing an existing
// attempt. A new explicit retry must fence the original producer freshly before
// both locking and DROP. The same worker may use nil only for its first attempt.
func runMySQLMaintenanceCleanupAt(ctx context.Context, base string, r mysqlMaintenanceAdminRecord, attempt string, query mysqlRestoreQuery, fence func(context.Context) error) error {
	if r.Format != 2 || r.Phase != "dropping" || r.Retirement == nil || r.Retirement.WasAbsent || !core.ValidID(attempt) {
		return errors.New("缺少原格式2管理员退役意图")
	}
	v, e := readMySQLMaintenanceCleanupAt(base, r)
	if e == nil {
		for _, a := range v.Attempts {
			if a.Phase == "completed" {
				return errors.New("原清理已完成，不能重新接管同名账号")
			}
			if a.ID == attempt {
				return errors.New("原清理尝试只观察，不重放LOCK/KILL/DROP")
			}
		}
		if fence == nil {
			return errors.New("明确新清理尝试缺少原工作进程停机围栏")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	} else {
		v = mysqlMaintenanceCleanup{Format: 1, AdminBinding: r.Binding, Retirement: *r.Retirement, Attempts: []mysqlMaintenanceCleanupAttempt{}}
		// A missing old journal is not permission to invent a new first attempt.
		if attempt != core.Hash(r.Binding + "initial cleanup")[:32] {
			return errors.New("原首次清理意图缺失，不能新建替代尝试")
		}
	}
	if len(v.Attempts) >= 16 {
		return errors.New("原清理尝试超过16次")
	}
	if fence != nil {
		if e = fence(ctx); e != nil {
			return e
		}
	}
	present, e := mysqlMaintenanceAdminOriginalSource(ctx, r, query)
	if e != nil || !present {
		return errors.New("原管理员或源状态变化，未创建新清理尝试")
	}
	a, present, e := mysqlMaintenanceAdminOwnAccount(ctx, r, query)
	if e != nil || !present || a.AuthSHA != r.Retirement.AccountAuthSHA {
		return errors.New("原管理员创建标记或认证摘要变化")
	}
	if e = mysqlMaintenanceAdminHasDependencies(ctx, r, query); e != nil {
		return e
	}
	ids, e := mysqlMaintenanceAdminSessions(ctx, r, query, true)
	if e != nil {
		return e
	}
	v.Attempts = append(v.Attempts, mysqlMaintenanceCleanupAttempt{ID: attempt, Created: core.Now(), Phase: "intent", Sessions: []uint64{}})
	if e = saveMySQLMaintenanceCleanupAt(base, r, v); e != nil {
		return e
	}
	idx := len(v.Attempts) - 1
	v.Attempts[idx].Phase, v.Attempts[idx].Sessions = "locking", ids
	if e = saveMySQLMaintenanceCleanupAt(base, r, v); e != nil {
		return e
	}
	if a.Locked != "Y" {
		_, _ = query(ctx, mysqlMaintenanceLocalACL+"ALTER USER "+mysqlAccountNoBackslash(r.Administrator)+" ACCOUNT LOCK;\n")
	}
	a, present, e = mysqlMaintenanceAdminOwnAccount(ctx, r, query)
	if e != nil || !present || a.AuthSHA != r.Retirement.AccountAuthSHA || a.Locked != "Y" {
		return errors.New("原管理员锁定结果未知，未重放锁定SQL")
	}
	ids, e = mysqlMaintenanceAdminSessions(ctx, r, query, true)
	if e != nil {
		return e
	}
	v.Attempts[idx].Sessions = append(append([]uint64{}, v.Attempts[idx].Sessions...), ids...)
	sort.Slice(v.Attempts[idx].Sessions, func(i, j int) bool { return v.Attempts[idx].Sessions[i] < v.Attempts[idx].Sessions[j] })
	v.Attempts[idx].Sessions = slices.Compact(v.Attempts[idx].Sessions)
	v.Attempts[idx].Phase = "draining"
	if e = saveMySQLMaintenanceCleanupAt(base, r, v); e != nil {
		return e
	}
	for _, id := range ids {
		_, _ = query(ctx, "KILL CONNECTION "+strconv.FormatUint(id, 10)+";\n")
	}
	wait, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for {
		if e = mysqlMaintenanceCleanupQuiet(wait, r, v, query); e == nil {
			break
		}
		select {
		case <-wait.Done():
			return e
		case <-time.After(100 * time.Millisecond):
		}
	}
	if fence != nil {
		if e = fence(ctx); e != nil {
			return e
		}
	}
	if _, e = mysqlMaintenanceAdminSessions(ctx, r, query, true); e != nil {
		return e
	}
	if e = mysqlMaintenanceAdminHasDependencies(ctx, r, query); e != nil {
		return e
	}
	// Recheck after the drain, not just before LOCK. An external administrator
	// may have changed authentication, ownership, another host alias or access
	// while the old transaction was rolling back. No DROP may cover that drift.
	present, e = mysqlMaintenanceAdminOriginalSource(ctx, r, query)
	if e != nil || !present {
		return errors.New("清理排空期间原账号或实例状态变化，未删除管理员")
	}
	a, present, e = mysqlMaintenanceAdminOwnAccount(ctx, r, query)
	if e != nil || !present || a.AuthSHA != r.Retirement.AccountAuthSHA || a.Locked != "Y" {
		return errors.New("清理排空期间管理员标记、认证或锁定变化，未删除")
	}
	v.Attempts[idx].Phase = "dropping"
	if e = saveMySQLMaintenanceCleanupAt(base, r, v); e != nil {
		return e
	}
	_, _ = query(ctx, mysqlMaintenanceLocalACL+"DROP USER "+mysqlAccountNoBackslash(r.Administrator)+";\n")
	present, e = mysqlMaintenanceAdminOriginalSource(ctx, r, query)
	if e != nil || present {
		return errors.New("原DROP结果未知，保留原尝试，不重放")
	}
	if e = mysqlMaintenanceCleanupQuiet(ctx, r, v, query); e != nil {
		return e
	}
	v.Attempts[idx].Phase = "completed"
	return saveMySQLMaintenanceCleanupAt(base, r, v)
}

// The caller must re-open the original root credential and acquire the original
// instance/runtime locks before calling. It supplies a LIVE, original dispatch
// fence, not a saved boolean. Normal Core/Root integration remains separate.
func resumeMySQLMaintenanceAdminRetirementAt(ctx context.Context, base, id, attempt string, decision mysqlMaintenanceDecision, bootstrap mysqlRestoreQuery, fence func(context.Context) error) error {
	r, e := readMySQLMaintenanceAdminAt(base, id)
	if e != nil {
		return e
	}
	if r.Phase == "retired" {
		return nil
	}
	if r.Format != 2 || r.Phase != "dropping" || r.Retirement == nil || r.Retirement.Decision != decision || fence == nil {
		return errors.New("没有原退役决定或原工作进程围栏")
	}
	if e = fence(ctx); e != nil {
		return e
	}
	if _, e = mysqlMaintenanceAdminRetirementBindingAt(base, r, decision); e != nil {
		return e
	}
	present, e := mysqlMaintenanceAdminOriginalSource(ctx, r, bootstrap)
	if e != nil {
		return e
	}
	if present {
		if e = runMySQLMaintenanceCleanupAt(ctx, base, r, attempt, bootstrap, fence); e != nil {
			return e
		}
	}
	if e = mysqlMaintenanceCleanupObserveClosed(ctx, base, r, bootstrap); e != nil {
		return e
	}
	r.Phase, r.Secret = "retired", ""
	return saveMySQLMaintenanceAdminAt(base, r)
}
