//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// This is deliberately separate from the installed target-account/event-only
// confirmation. Admission of the full restore protocol must obtain all three
// acknowledgements, persist its dedicated administrator before using this guard,
// and retain the instance lock until the data/revision decision and release.
// No public route selects this component yet.
type mysqlRestoreMaintenanceConsent struct {
	Format            int    `json:"format"`
	JobID             string `json:"job_id"`
	AttemptID         string `json:"attempt_id"`
	ServerID          string `json:"server_id"`
	DisconnectClients bool   `json:"disconnect_all_instance_clients"`
	LockAccounts      bool   `json:"temporarily_lock_all_instance_accounts"`
	PauseEvents       bool   `json:"pause_all_instance_events"`
}

type mysqlMaintenanceAccount struct {
	Account core.DatabaseBackupDefiner `json:"account"`
	Locked  string                     `json:"locked"`
	AuthSHA string                     `json:"authentication_SHA256"`
}

type mysqlMaintenanceObservation struct {
	Actor         string                    `json:"actor"`
	UUID          string                    `json:"uuid"`
	Version       string                    `json:"version"`
	Offline       int                       `json:"offline"`
	ReadOnly      int                       `json:"read_only"`
	SuperReadOnly int                       `json:"super_read_only"`
	Events        string                    `json:"events"`
	Accounts      []mysqlMaintenanceAccount `json:"accounts"`
}

type mysqlMaintenanceDecision struct {
	Outcome  string `json:"outcome"`
	Revision int64  `json:"revision"`
	ImageSHA string `json:"image_SHA256"`
}

type mysqlRestoreMaintenance struct {
	Format        int                            `json:"format"`
	Operation     core.DatabaseOperation         `json:"operation"`
	Consent       mysqlRestoreMaintenanceConsent `json:"consent"`
	Administrator core.DatabaseBackupDefiner     `json:"administrator"`
	Original      mysqlMaintenanceObservation    `json:"original"`
	CreatedAt     string                         `json:"created_at"`
	Binding       string                         `json:"binding"`
	Phase         string                         `json:"phase"`
	Decision      *mysqlMaintenanceDecision      `json:"decision,omitempty"`
}

const maxMySQLRestoreMaintenance = 512 << 10
const mysqlRestoreMaintenanceGuards = "/var/lib/panel-executor/mysql-restore-maintenance"

// Temporary access changes belong to this server, never its replicas. Keep the
// setting in the same connection as the ACL statement; ordinary data sessions
// retain their normal binary logging and GTID behavior.
const mysqlMaintenanceLocalACL = "SET SESSION sql_log_bin=OFF;SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';"

func mysqlMaintenanceAdministrator(attempt string) core.DatabaseBackupDefiner {
	if !core.ValidID(attempt) {
		return core.DatabaseBackupDefiner{}
	}
	return core.DatabaseBackupDefiner{User: "p_m_" + attempt[:24], Host: "localhost"}
}

// Only hashes of authentication metadata are observed. Passwords, plugin state,
// grants and authentication strings are neither saved nor rewritten by this
// guard. ALTER USER below changes only ACCOUNT LOCK/UNLOCK.
const mysqlMaintenanceObservationSQL = "SELECT JSON_OBJECT('actor',CURRENT_USER(),'uuid',@@GLOBAL.server_uuid,'version',@@version,'offline',@@GLOBAL.offline_mode,'read_only',@@GLOBAL.read_only,'super_read_only',@@GLOBAL.super_read_only,'events',@@GLOBAL.event_scheduler,'accounts',(SELECT JSON_ARRAYAGG(JSON_OBJECT('account',JSON_OBJECT('user',User,'host',Host),'locked',account_locked,'authentication_SHA256',SHA2(CAST(JSON_ARRAY(plugin,authentication_string,password_expired,password_last_changed,password_lifetime,Password_reuse_history,Password_reuse_time,Password_require_current,User_attributes) AS CHAR CHARACTER SET utf8mb4),256))) FROM mysql.user));\n"

func mysqlMaintenanceCheckAdministrator(ctx context.Context, g mysqlRestoreMaintenance, query mysqlRestoreQuery) error {
	where := mysqlDefinerWhere(g.Administrator)
	sql := "SELECT Create_user_priv,Process_priv,(SELECT COUNT(*) FROM mysql.global_grants WHERE " + where + " AND PRIV='SYSTEM_USER'),(SELECT COUNT(*) FROM mysql.global_grants WHERE " + where + " AND PRIV='CONNECTION_ADMIN'),(SELECT COUNT(*) FROM mysql.global_grants WHERE " + where + " AND PRIV='SYSTEM_VARIABLES_ADMIN') FROM mysql.user WHERE " + where + ";\n"
	got, e := query(ctx, sql)
	if e != nil || got != "Y\tY\t1\t1\t1" {
		return errors.New("专用管理员缺少直接账号管理、连接管理、系统账号或全局状态权限，未操作实例")
	}
	return nil
}

func validMySQLMaintenanceObservation(o mysqlMaintenanceObservation) bool {
	if len(o.UUID) != 36 || o.UUID[8] != '-' || o.UUID[13] != '-' || o.UUID[18] != '-' || o.UUID[23] != '-' || !core.ValidID(strings.ReplaceAll(o.UUID, "-", "")) || o.Version == "" || !validMySQLRestoreEventState(o.Events) || o.Offline < 0 || o.Offline > 1 || o.ReadOnly < 0 || o.ReadOnly > 1 || o.SuperReadOnly < 0 || o.SuperReadOnly > 1 || o.SuperReadOnly > o.ReadOnly || len(o.Accounts) < 1 || len(o.Accounts) > mysqlAuthorizationMaxNodes+1 {
		return false
	}
	for i, a := range o.Accounts {
		if !core.ValidDatabaseBackupDefiner(a.Account) || a.Locked != "Y" && a.Locked != "N" || !validMySQLPrivilegeSHA(a.AuthSHA) || i > 0 && !mysqlAuthorizationLess(o.Accounts[i-1].Account, a.Account) {
			return false
		}
	}
	return true
}

func mysqlMaintenanceObserve(ctx context.Context, query mysqlRestoreQuery) (mysqlMaintenanceObservation, error) {
	var o mysqlMaintenanceObservation
	if e := ctx.Err(); e != nil {
		return o, e
	}
	raw, e := query(ctx, mysqlMaintenanceObservationSQL)
	if e != nil {
		return o, e
	}
	if len(raw) > maxMySQLRestoreMaintenance || !mysqlMaintenanceRequiredJSONFields([]byte(raw), "actor", "uuid", "version", "offline", "read_only", "super_read_only", "events", "accounts") || decodeNginxGuardObject([]byte(raw), &o) != nil {
		return o, errors.New("实例维护账号状态不完整，未推断账号或锁定状态")
	}
	slices.SortFunc(o.Accounts, func(a, b mysqlMaintenanceAccount) int {
		if a.Account == b.Account {
			return 0
		}
		if mysqlAuthorizationLess(a.Account, b.Account) {
			return -1
		}
		return 1
	})
	if !validMySQLMaintenanceObservation(o) {
		return o, errors.New("实例维护账号、版本或全局状态无效")
	}
	return o, nil
}

func mysqlMaintenanceRequiredJSONFields(raw []byte, fields ...string) bool {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || len(object) != len(fields) {
		return false
	}
	for _, field := range fields {
		if len(object[field]) == 0 || string(object[field]) == "null" {
			return false
		}
	}
	return true
}

func mysqlMaintenanceBinding(g mysqlRestoreMaintenance) string {
	g.Binding, g.Phase, g.Decision = "", "", nil
	raw, _ := json.Marshal(g)
	return core.Hash(string(raw))
}

func validMySQLRestoreMaintenance(g mysqlRestoreMaintenance) bool {
	c := g.Consent
	if g.Format != 1 || !validDatabaseRestoreOperation(g.Operation) || c.Format != 1 || c.JobID != g.Operation.JobID || c.ServerID != g.Operation.Server.ID || !core.ValidID(c.AttemptID) || !c.DisconnectClients || !c.LockAccounts || !c.PauseEvents || g.Administrator != mysqlMaintenanceAdministrator(c.AttemptID) || !validMySQLMaintenanceObservation(g.Original) || g.Original.Version != runtimecatalog.MySQLReportedVersion(g.Operation.Backup.Version) || g.Original.Actor != g.Administrator.User+"@localhost" || g.Binding != mysqlMaintenanceBinding(g) {
		return false
	}
	if _, e := time.Parse(time.RFC3339, g.CreatedAt); e != nil {
		return false
	}
	admin := false
	for _, a := range g.Original.Accounts {
		if a.Account == g.Administrator {
			admin = a.Locked == "N"
		}
	}
	if !admin || !slices.Contains([]string{"prepared", "locking", "isolated", "draining", "quiescent", "releasing", "released"}, g.Phase) {
		return false
	}
	if g.Decision == nil {
		return g.Phase != "releasing" && g.Phase != "released"
	}
	d := g.Decision
	want := g.Operation.PreviousDatabase.Revision
	if d.Outcome == "committed" {
		want = g.Operation.Database.Revision
	} else if d.Outcome != "original_preserved" && d.Outcome != "original_restored" {
		return false
	}
	return (g.Phase == "releasing" || g.Phase == "released") && d.Revision == want && validMySQLPrivilegeSHA(d.ImageSHA)
}

func readMySQLRestoreMaintenanceAt(base, id string) (mysqlRestoreMaintenance, error) {
	var g mysqlRestoreMaintenance
	if !core.ValidID(id) {
		return g, errors.New("维护任务身份无效")
	}
	raw, e := rehearsalPrivateBytes(base, id+".maintenance.json", maxMySQLRestoreMaintenance)
	if e != nil {
		return g, e
	}
	if decodeNginxGuardObject(raw, &g) != nil || !validMySQLRestoreMaintenance(g) || g.Operation.JobID != id {
		return g, errors.New("原实例维护守卫损坏或身份不符")
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || !mysqlMaintenanceRequiredJSONFields(fields["original"], "actor", "uuid", "version", "offline", "read_only", "super_read_only", "events", "accounts") {
		return g, errors.New("原维护守卫缺少明确保存的全局状态")
	}
	return g, nil
}

func saveMySQLRestoreMaintenanceAt(base string, g mysqlRestoreMaintenance) error {
	if !validMySQLRestoreMaintenance(g) {
		return errors.New("拒绝保存无效实例维护守卫")
	}
	old, e := readMySQLRestoreMaintenanceAt(base, g.Operation.JobID)
	if e == nil {
		if old.Binding != g.Binding || old.Decision != nil && !sameJournalValue(old.Decision, g.Decision) {
			return errors.New("原维护意图或数据决定已变化")
		}
		allowed := map[string][]string{"prepared": {"locking", "releasing"}, "locking": {"isolated", "releasing"}, "isolated": {"draining", "releasing"}, "draining": {"quiescent", "releasing"}, "quiescent": {"releasing"}, "releasing": {"released"}}
		if old.Phase != g.Phase && !slices.Contains(allowed[old.Phase], g.Phase) {
			return errors.New("维护阶段不能跳转或重放")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	} else if g.Phase != "prepared" || g.Decision != nil {
		return errors.New("没有原准备记录，不能补造维护或交付阶段")
	}
	raw, e := json.Marshal(g)
	if e != nil || len(raw) > maxMySQLRestoreMaintenance {
		return errors.New("实例维护守卫超过完整记录上限")
	}
	// Establish the same root-owned private ancestor check used for reading,
	// including on first publication. Caller owns the instance execution lock.
	root, e := importRoot(base)
	if e != nil {
		return e
	}
	root.Close()
	return atomicWrite(filepath.Join(base, g.Operation.JobID+".maintenance.json"), raw, 0600)
}

func prepareMySQLRestoreMaintenanceAt(ctx context.Context, base string, op core.DatabaseOperation, consent mysqlRestoreMaintenanceConsent, query mysqlRestoreQuery) (mysqlRestoreMaintenance, error) {
	if old, e := readMySQLRestoreMaintenanceAt(base, op.JobID); e == nil {
		if !sameOverwriteOperation(old.Operation, op) || old.Consent != consent {
			return old, errors.New("原维护任务或明确确认已变化")
		}
		return old, nil // Observation only; never recapture mutable source state.
	} else if !errors.Is(e, os.ErrNotExist) {
		return old, e
	}
	g := mysqlRestoreMaintenance{Format: 1, Operation: op, Consent: consent, Administrator: mysqlMaintenanceAdministrator(consent.AttemptID), Phase: "prepared", CreatedAt: core.Now()}
	// Validate caller authority before even querying a server.
	if !validDatabaseRestoreOperation(op) || consent.Format != 1 || consent.JobID != op.JobID || consent.ServerID != op.Server.ID || !core.ValidID(consent.AttemptID) || !consent.DisconnectClients || !consent.LockAccounts || !consent.PauseEvents {
		return g, errors.New("必须单独确认断开本实例全部客户端、临时锁定账号并暂停事件")
	}
	o, e := mysqlMaintenanceObserve(ctx, query)
	if e != nil {
		return g, e
	}
	g.Original = o
	g.Binding = mysqlMaintenanceBinding(g)
	if !validMySQLRestoreMaintenance(g) {
		return g, errors.New("专用维护管理员、完整原状态或实例版本不匹配")
	}
	if e = mysqlMaintenanceCheckAdministrator(ctx, g, query); e != nil {
		return g, e
	}
	// Offline mode does not stop replication. Prepared XA transactions survive
	// client disconnection. Neither may be silently treated as a quiet instance.
	for _, sql := range []string{"SHOW REPLICA STATUS;\n", "XA RECOVER;\n"} {
		raw, e := query(ctx, sql)
		if e != nil {
			return g, fmt.Errorf("无法核对实例复制/预备事务条件，未开始维护：%w", e)
		}
		if raw != "" {
			return g, errors.New("实例存在复制、预备事务或不可核对的后台写入条件，未开始维护")
		}
	}
	return g, saveMySQLRestoreMaintenanceAt(base, g)
}

// exactAccountState accepts only original -> owned locked -> original states.
// Added/deleted/renamed accounts, authentication drift and foreign unlocks of
// originally locked accounts all stop release instead of guessing ownership.
func mysqlMaintenanceAccountState(g mysqlRestoreMaintenance, o mysqlMaintenanceObservation, locked bool) error {
	want := g.Original
	if o.Actor != want.Actor || o.UUID != want.UUID || o.Version != want.Version || o.ReadOnly != want.ReadOnly || o.SuperReadOnly != want.SuperReadOnly || len(o.Accounts) != len(want.Accounts) {
		return errors.New("原实例、管理员、只读配置或完整账号清单已变化")
	}
	for i, a := range o.Accounts {
		old := want.Accounts[i]
		if a.Account != old.Account || a.AuthSHA != old.AuthSHA || a.Account == g.Administrator && a.Locked != "N" || old.Locked == "Y" && a.Locked != "Y" || locked && a.Account != g.Administrator && a.Locked != "Y" {
			return errors.New("账号身份、认证摘要或维护锁定状态已变化")
		}
	}
	quiet := "OFF"
	if want.Events == "DISABLED" {
		quiet = "DISABLED"
	}
	if o.Events != want.Events && o.Events != quiet || o.Offline != want.Offline && o.Offline != 1 || locked && (o.Offline != 1 || o.Events != quiet) {
		return errors.New("维护离线或事件调度状态超出原守卫")
	}
	return nil
}

func enterMySQLRestoreMaintenanceAt(ctx context.Context, base, id string, query mysqlRestoreQuery) error {
	g, e := readMySQLRestoreMaintenanceAt(base, id)
	if e != nil {
		return e
	}
	if g.Phase == "quiescent" {
		return verifyMySQLRestoreMaintenanceQuiet(ctx, g, query)
	}
	if g.Phase != "prepared" {
		return errors.New("原维护准备已执行或结果未知，只能观察并按原数据决定恢复，不能重放")
	}
	if e = mysqlMaintenanceCheckAdministrator(ctx, g, query); e != nil {
		return e
	}
	o, e := mysqlMaintenanceObserve(ctx, query)
	if e != nil || !sameJournalValue(o, g.Original) {
		return errors.New("维护准备后的原实例条件已变化，未锁定或断开客户端")
	}
	g.Phase = "locking"
	if e = saveMySQLRestoreMaintenanceAt(base, g); e != nil {
		return e
	}
	if e = pauseAndDrainMySQLRestoreEvents(ctx, query, g.Original.Events); e != nil {
		return e
	}
	for _, a := range g.Original.Accounts {
		if a.Account == g.Administrator || a.Locked == "Y" {
			continue
		}
		if _, e = query(ctx, mysqlMaintenanceLocalACL+"ALTER USER "+mysqlAccountNoBackslash(a.Account)+" ACCOUNT LOCK;\n"); e != nil {
			return e // Original locking phase remains; never replay this batch.
		}
	}
	if _, e = query(ctx, "SET GLOBAL offline_mode=ON;\n"); e != nil {
		return e
	}
	o, e = mysqlMaintenanceObserve(ctx, query)
	if e != nil {
		return e
	}
	if e = mysqlMaintenanceAccountState(g, o, true); e != nil {
		return e
	}
	g.Phase = "isolated"
	if e = saveMySQLRestoreMaintenanceAt(base, g); e != nil {
		return e
	}
	g.Phase = "draining"
	if e = saveMySQLRestoreMaintenanceAt(base, g); e != nil {
		return e
	}
	threads, _, e := observeMySQLMaintenanceThreads(ctx, query)
	if e != nil {
		return e
	}
	for _, id := range threads {
		if _, e = query(ctx, "KILL CONNECTION "+strconv.FormatUint(id, 10)+";\n"); e != nil {
			// A thread can exit itself; do not repeat KILL or guess from stderr.
			// A subsequent read must prove this exact ID absent before proceeding.
			now, _, inspect := observeMySQLMaintenanceThreads(ctx, query)
			if inspect != nil || slices.Contains(now, id) {
				return errors.New("原客户端断开结果尚未确认，保持维护状态")
			}
		}
	}
	wait, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for {
		if e = verifyMySQLRestoreMaintenanceQuiet(wait, g, query); e == nil {
			break
		}
		// Only lingering rollback transactions can be waited on. Identity drift,
		// a new client or unknown thread shape is a real refusal, not a retry.
		threads, transactions, observe := observeMySQLMaintenanceThreads(wait, query)
		if observe != nil || len(threads) != 0 || transactions == 0 {
			return e
		}
		select {
		case <-wait.Done():
			return errors.New("等待原事务回滚完成超时，未确认可替换数据")
		case <-time.After(100 * time.Millisecond):
		}
	}
	g.Phase = "quiescent"
	return saveMySQLRestoreMaintenanceAt(base, g)
}

func observeMySQLMaintenanceThreads(ctx context.Context, query mysqlRestoreQuery) ([]uint64, uint64, error) {
	raw, e := query(ctx, "SELECT JSON_OBJECT('transactions',(SELECT COUNT(*) FROM information_schema.INNODB_TRX),'threads',COALESCE((SELECT JSON_ARRAYAGG(JSON_OBJECT('id',ID,'user',USER,'command',COMMAND)) FROM information_schema.PROCESSLIST WHERE ID<>CONNECTION_ID()),JSON_ARRAY()));\n")
	if e != nil {
		return nil, 0, e
	}
	var o struct {
		Transactions uint64 `json:"transactions"`
		Threads      []struct {
			ID      uint64 `json:"id"`
			User    string `json:"user"`
			Command string `json:"command"`
		} `json:"threads"`
	}
	if len(raw) > 128<<10 || !mysqlMaintenanceRequiredJSONFields([]byte(raw), "transactions", "threads") || decodeNginxGuardObject([]byte(raw), &o) != nil || len(o.Threads) > 1024 {
		return nil, 0, errors.New("实例连接清单不完整或超过维护上限")
	}
	ids := []uint64{}
	seen := map[uint64]bool{}
	for _, t := range o.Threads {
		if t.ID == 0 || seen[t.ID] || t.User == "system user" || t.User == "event_scheduler" || t.Command == "Daemon" || t.Command == "Connect" || strings.HasPrefix(t.Command, "Binlog Dump") || t.Command == "" {
			return nil, 0, errors.New("存在内部、复制或未知连接，未猜测为可断开的普通客户端")
		}
		seen[t.ID] = true
		ids = append(ids, t.ID)
	}
	return ids, o.Transactions, nil
}

func verifyMySQLRestoreMaintenanceQuiet(ctx context.Context, g mysqlRestoreMaintenance, query mysqlRestoreQuery) error {
	if !validMySQLRestoreMaintenance(g) || !slices.Contains([]string{"draining", "quiescent"}, g.Phase) {
		return errors.New("没有原完整维护守卫，不能核对静止条件")
	}
	if e := mysqlMaintenanceCheckAdministrator(ctx, g, query); e != nil {
		return e
	}
	o, e := mysqlMaintenanceObserve(ctx, query)
	if e != nil {
		return e
	}
	if e = mysqlMaintenanceAccountState(g, o, true); e != nil {
		return e
	}
	ids, tx, e := observeMySQLMaintenanceThreads(ctx, query)
	if e != nil {
		return e
	}
	if len(ids) != 0 || tx != 0 {
		return fmt.Errorf("实例尚有 %d 个客户端或 %d 个事务，未确认可替换数据", len(ids), tx)
	}
	for _, sql := range []string{"SHOW REPLICA STATUS;\n", "XA RECOVER;\n"} {
		raw, e := query(ctx, sql)
		if e != nil {
			return fmt.Errorf("无法核对复制/预备事务静止条件：%w", e)
		}
		if raw != "" {
			return errors.New("存在复制、预备事务或未知后台写入，未确认静止条件")
		}
	}
	return nil
}

// Caller must already have durably resolved the original data/revision image.
// A saved release decision cannot be changed to another outcome or refreshed.
// The administrator remains available until the encompassing guard has proved
// original credentials usable and safely removed its separately owned identity.
func releaseMySQLRestoreMaintenanceAt(ctx context.Context, base, id string, decision mysqlMaintenanceDecision, query mysqlRestoreQuery) error {
	g, e := readMySQLRestoreMaintenanceAt(base, id)
	if e != nil {
		return e
	}
	if g.Decision != nil && *g.Decision != decision {
		return errors.New("原维护退出的数据决定已存在，不能改写")
	}
	if e = mysqlMaintenanceCheckAdministrator(ctx, g, query); e != nil {
		return e
	}
	o, e := mysqlMaintenanceObserve(ctx, query)
	if e != nil {
		return e
	}
	if e = mysqlMaintenanceAccountState(g, o, false); e != nil {
		return e
	}
	if g.Phase == "released" {
		if !sameJournalValue(o, g.Original) {
			return errors.New("维护已结束后的状态变化不属于原任务，未覆盖或重开")
		}
		return nil
	}
	// No access-changing statement is issued before the durable locking phase.
	// A new lock/offline/event change while merely prepared is therefore foreign.
	if g.Phase == "prepared" && !sameJournalValue(o, g.Original) {
		return errors.New("准备阶段尚未拥有实例变更，拒绝撤销外部账号锁或全局状态")
	}
	g.Phase, g.Decision = "releasing", &decision
	if e = saveMySQLRestoreMaintenanceAt(base, g); e != nil {
		return e
	}
	for i, a := range o.Accounts {
		if a.Account != g.Administrator && a.Locked == "Y" && g.Original.Accounts[i].Locked == "N" {
			if _, e = query(ctx, mysqlMaintenanceLocalACL+"ALTER USER "+mysqlAccountNoBackslash(a.Account)+" ACCOUNT UNLOCK;\n"); e != nil {
				return e
			}
		}
	}
	if o.Offline != g.Original.Offline {
		if _, e = query(ctx, "SET GLOBAL offline_mode=OFF;\n"); e != nil {
			return e
		}
	}
	if e = restoreMySQLRestoreEventState(ctx, query, g.Original.Events); e != nil {
		return e
	}
	o, e = mysqlMaintenanceObserve(ctx, query)
	if e != nil {
		return e
	}
	if !sameJournalValue(o, g.Original) {
		return errors.New("原实例账号、认证摘要和全局状态尚未完整恢复")
	}
	g.Phase = "released"
	return saveMySQLRestoreMaintenanceAt(base, g)
}
