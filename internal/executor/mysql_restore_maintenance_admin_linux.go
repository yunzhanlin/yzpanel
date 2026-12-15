//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"
)

type mysqlMaintenanceEndpoint struct {
	Version string `json:"version"`
	UUID    string `json:"uuid"`
	DataDir string `json:"datadir"`
	Socket  string `json:"socket"`
	Port    int    `json:"port"`
	Actor   string `json:"actor"`
}

type mysqlMaintenanceAdminTarget struct {
	Endpoint  mysqlMaintenanceEndpoint `json:"endpoint"`
	ClientSHA string                   `json:"mysql_SHA256"`
	DumpSHA   string                   `json:"mysqldump_SHA256"`
}

type mysqlMaintenanceAdminRetirement struct {
	Decision           mysqlMaintenanceDecision `json:"decision"`
	MaintenanceBinding string                   `json:"maintenance_binding,omitempty"`
	AccountAuthSHA     string                   `json:"account_authentication_SHA256,omitempty"`
	WasAbsent          bool                     `json:"was_absent"`
}

// The private record atomically publishes both the original creation intent
// and a NEW secret. It is never a Core/API result or an audit payload. After
// retirement the secret is redacted; immutable bindings retain only its hash.
type mysqlMaintenanceAdminRecord struct {
	Format             int                              `json:"format"`
	Operation          core.DatabaseOperation           `json:"operation"`
	Consent            mysqlRestoreMaintenanceConsent   `json:"consent"`
	Target             mysqlMaintenanceAdminTarget      `json:"target"`
	BootstrapConfigSHA string                           `json:"original_client_config_SHA256"`
	Original           mysqlMaintenanceObservation      `json:"original"`
	Administrator      core.DatabaseBackupDefiner       `json:"administrator"`
	Secret             string                           `json:"secret,omitempty"`
	SecretSHA          string                           `json:"secret_SHA256"`
	CreatedAt          string                           `json:"created_at"`
	IntentBinding      string                           `json:"intent_binding"`
	CreationSQLSHA     string                           `json:"creation_SQL_SHA256"`
	Binding            string                           `json:"binding"`
	Phase              string                           `json:"phase"`
	ReadyAuthSHA       string                           `json:"ready_authentication_SHA256,omitempty"`
	Retirement         *mysqlMaintenanceAdminRetirement `json:"retirement,omitempty"`
}

const mysqlMaintenanceEndpointSQL = "SELECT JSON_OBJECT('version',@@version,'uuid',@@GLOBAL.server_uuid,'datadir',@@datadir,'socket',@@socket,'port',@@port,'actor',CURRENT_USER());\n"

func validMySQLMaintenanceEndpoint(v mysqlMaintenanceEndpoint) bool {
	return v.Version != "" && len(v.UUID) == 36 && v.UUID[8] == '-' && v.UUID[13] == '-' && v.UUID[18] == '-' && v.UUID[23] == '-' && core.ValidID(strings.ReplaceAll(v.UUID, "-", "")) && v.Port >= 0 && v.Port <= 65535 && filepath.IsAbs(v.DataDir) && v.DataDir == filepath.Clean(v.DataDir)+"/" && v.DataDir != "/" && len(v.DataDir) <= 512 && filepath.IsAbs(v.Socket) && v.Socket == filepath.Clean(v.Socket) && len(v.Socket) <= 256 && !strings.ContainsAny(v.DataDir+v.Socket, "\x00\r\n") && v.Actor != ""
}

func observeMySQLMaintenanceEndpoint(ctx context.Context, query mysqlRestoreQuery) (mysqlMaintenanceEndpoint, error) {
	var v mysqlMaintenanceEndpoint
	raw, e := query(ctx, mysqlMaintenanceEndpointSQL)
	if e != nil {
		return v, e
	}
	if len(raw) > 4096 || !mysqlMaintenanceRequiredJSONFields([]byte(raw), "version", "uuid", "datadir", "socket", "port", "actor") || decodeNginxGuardObject([]byte(raw), &v) != nil || !validMySQLMaintenanceEndpoint(v) {
		return v, errors.New("实例维护的实际程序端点、UUID或身份不完整")
	}
	return v, nil
}

func mysqlMaintenanceAdminIntentBinding(r mysqlMaintenanceAdminRecord) string {
	r.Secret, r.IntentBinding, r.CreationSQLSHA, r.Binding, r.Phase, r.ReadyAuthSHA, r.Retirement = "", "", "", "", "", "", nil
	raw, _ := json.Marshal(r)
	return core.Hash(string(raw))
}

func mysqlMaintenanceAdminBinding(r mysqlMaintenanceAdminRecord) string {
	r.Secret, r.Binding, r.Phase, r.ReadyAuthSHA, r.Retirement = "", "", "", "", nil
	raw, _ := json.Marshal(r)
	return core.Hash(string(raw))
}

func mysqlMaintenanceAdminDynamicPrivileges(version string) ([]string, error) {
	ps := []string{"CONNECTION_ADMIN", "ROLE_ADMIN", "SESSION_VARIABLES_ADMIN", "SYSTEM_USER", "SYSTEM_VARIABLES_ADMIN", "XA_RECOVER_ADMIN"}
	if strings.HasPrefix(version, "8.0.") {
		ps = append(ps, "SET_USER_ID")
	} else if strings.HasPrefix(version, "8.4.") {
		ps = append(ps, "SET_ANY_DEFINER", "ALLOW_NONEXISTENT_DEFINER")
	} else {
		return nil, errors.New("该MySQL系列尚无受控维护管理员授权契约")
	}
	sort.Strings(ps)
	return ps, nil
}

func mysqlMaintenanceAdminAttribute(r mysqlMaintenanceAdminRecord) string {
	v := struct {
		Ownership struct {
			Format  int    `json:"format"`
			Job     string `json:"job_id"`
			Attempt string `json:"attempt_id"`
			Server  string `json:"server_id"`
			Intent  string `json:"intent_binding"`
		} `json:"panel_restore_maintenance"`
	}{}
	v.Ownership.Format, v.Ownership.Job, v.Ownership.Attempt, v.Ownership.Server, v.Ownership.Intent = 1, r.Operation.JobID, r.Consent.AttemptID, r.Operation.Server.ID, r.IntentBinding
	raw, _ := json.Marshal(v)
	return string(raw)
}

func mysqlMaintenanceAdminCreationSQL(r mysqlMaintenanceAdminRecord) (string, error) {
	if !validMySQLMaintenanceAdminSecret(r.Secret) || core.Hash(r.Secret) != r.SecretSHA {
		return "", errors.New("原维护新凭据缺失，未生成替代密码")
	}
	ps, e := mysqlMaintenanceAdminDynamicPrivileges(r.Operation.Backup.Version)
	if e != nil {
		return "", e
	}
	static := []string{}
	for _, p := range mysqlRehearsalGlobalPrivileges {
		if p != "" {
			static = append(static, p)
		}
	}
	a := mysqlAccountNoBackslash(r.Administrator)
	attribute := strings.ReplaceAll(mysqlMaintenanceAdminAttribute(r), "'", "''")
	prefix := "SET SESSION sql_mode='NO_BACKSLASH_ESCAPES';"
	if r.Format == 2 {
		prefix = mysqlMaintenanceLocalACL
	}
	return prefix + "CREATE USER " + a + " IDENTIFIED BY '" + r.Secret + "' ATTRIBUTE '" + attribute + "';GRANT " + strings.Join(static, ",") + " ON *.* TO " + a + " WITH GRANT OPTION;GRANT " + strings.Join(ps, ",") + " ON *.* TO " + a + " WITH GRANT OPTION;\n", nil
}

func validMySQLMaintenanceAdminSecret(secret string) bool {
	// Four guaranteed classes, 240 random bits, and no option/SQL quoting chars.
	return len(secret) == 64 && strings.HasPrefix(secret, "Pm!1") && strings.Trim(secret[4:], "0123456789abcdef") == ""
}

func validMySQLMaintenanceAdminRecord(r mysqlMaintenanceAdminRecord) bool {
	c, ep := r.Consent, r.Target.Endpoint
	if (r.Format != 1 && r.Format != 2) || !validDatabaseRestoreOperation(r.Operation) || c.Format != 1 || c.JobID != r.Operation.JobID || c.ServerID != r.Operation.Server.ID || !core.ValidID(c.AttemptID) || !c.DisconnectClients || !c.LockAccounts || !c.PauseEvents || r.Administrator != mysqlMaintenanceAdministrator(c.AttemptID) || !validMySQLMaintenanceEndpoint(ep) || ep.Version != runtimecatalog.MySQLReportedVersion(r.Operation.Backup.Version) || ep.Actor != "root@localhost" || !validMySQLPrivilegeSHA(r.Target.ClientSHA) || !validMySQLPrivilegeSHA(r.Target.DumpSHA) || !validMySQLPrivilegeSHA(r.BootstrapConfigSHA) || !validMySQLMaintenanceObservation(r.Original) || r.Original.Actor != ep.Actor || r.Original.UUID != ep.UUID || r.Original.Version != ep.Version || r.IntentBinding != mysqlMaintenanceAdminIntentBinding(r) || r.Binding != mysqlMaintenanceAdminBinding(r) || !validMySQLPrivilegeSHA(r.CreationSQLSHA) || !validMySQLPrivilegeSHA(r.SecretSHA) {
		return false
	}
	if _, e := time.Parse(time.RFC3339, r.CreatedAt); e != nil {
		return false
	}
	root := false
	for _, a := range r.Original.Accounts {
		if a.Account == r.Administrator || r.Format == 2 && a.Account.User == r.Administrator.User {
			return false // Original subjects can never be adopted as this administrator.
		}
		if a.Account == (core.DatabaseBackupDefiner{User: "root", Host: "localhost"}) {
			root = a.Locked == "N"
		}
	}
	if !root || !slices.Contains([]string{"prepared", "creating", "ready", "dropping", "retired"}, r.Phase) {
		return false
	}
	if r.Phase == "retired" {
		if r.Secret != "" {
			return false
		}
	} else if sql, e := mysqlMaintenanceAdminCreationSQL(r); e != nil || core.Hash(sql) != r.CreationSQLSHA {
		return false
	}
	if r.ReadyAuthSHA != "" && !validMySQLPrivilegeSHA(r.ReadyAuthSHA) || (r.Phase == "prepared" || r.Phase == "creating") && r.ReadyAuthSHA != "" || r.Phase == "ready" && !validMySQLPrivilegeSHA(r.ReadyAuthSHA) {
		return false
	}
	if r.Phase != "dropping" && r.Phase != "retired" {
		return r.Retirement == nil
	}
	if r.Retirement == nil {
		return false
	}
	v := r.Retirement
	want := r.Operation.PreviousDatabase.Revision
	if v.Decision.Outcome == "committed" {
		want = r.Operation.Database.Revision
	} else if v.Decision.Outcome != "original_preserved" && v.Decision.Outcome != "original_restored" {
		return false
	}
	return v.Decision.Revision == want && validMySQLPrivilegeSHA(v.Decision.ImageSHA) && (v.MaintenanceBinding == "" || validMySQLPrivilegeSHA(v.MaintenanceBinding)) && (v.WasAbsent && v.AccountAuthSHA == "" || !v.WasAbsent && validMySQLPrivilegeSHA(v.AccountAuthSHA))
}

func readMySQLMaintenanceAdminAt(base, id string) (mysqlMaintenanceAdminRecord, error) {
	var r mysqlMaintenanceAdminRecord
	if !core.ValidID(id) {
		return r, errors.New("维护管理员原任务无效")
	}
	raw, e := rehearsalPrivateBytes(base, id+".administrator.json", maxMySQLRestoreMaintenance)
	if e != nil {
		return r, e
	}
	if decodeNginxGuardObject(raw, &r) != nil || !validMySQLMaintenanceAdminRecord(r) || r.Operation.JobID != id {
		return r, errors.New("维护管理员原私有记录不完整或绑定变化")
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || !mysqlMaintenanceRequiredJSONFields(fields["original"], "actor", "uuid", "version", "offline", "read_only", "super_read_only", "events", "accounts") {
		return r, errors.New("维护管理员原全局状态缺字段")
	}
	var target map[string]json.RawMessage
	if json.Unmarshal(fields["target"], &target) != nil || !mysqlMaintenanceRequiredJSONFields(target["endpoint"], "version", "uuid", "datadir", "socket", "port", "actor") {
		return r, errors.New("原管理员实例端点缺少明确字段")
	}
	return r, nil
}

func saveMySQLMaintenanceAdminAt(base string, r mysqlMaintenanceAdminRecord) error {
	if !validMySQLMaintenanceAdminRecord(r) {
		return errors.New("拒绝保存无效维护管理员意图")
	}
	old, e := readMySQLMaintenanceAdminAt(base, r.Operation.JobID)
	if e == nil {
		allowed := map[string][]string{"prepared": {"creating", "dropping"}, "creating": {"ready", "dropping"}, "ready": {"dropping"}, "dropping": {"retired"}}
		if old.Binding != r.Binding || old.Secret != r.Secret && !(r.Phase == "retired" && r.Secret == "") || old.ReadyAuthSHA != "" && old.ReadyAuthSHA != r.ReadyAuthSHA || old.Retirement != nil && !sameJournalValue(old.Retirement, r.Retirement) || old.Phase != r.Phase && !slices.Contains(allowed[old.Phase], r.Phase) {
			return errors.New("原管理员意图、凭据、交付决定或阶段不能改变/重放")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	} else if r.Phase != "prepared" {
		return errors.New("没有原持久意图，不能补造创建或退役阶段")
	}
	root, e := importRoot(base)
	if e != nil {
		return e
	}
	root.Close()
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > maxMySQLRestoreMaintenance {
		return errors.New("管理员原私有记录超过完整上限")
	}
	return atomicWrite(filepath.Join(base, r.Operation.JobID+".administrator.json"), raw, 0600)
}

// The production wrapper pins the original root.cnf and managed endpoint. QA
// supplies only its already-attested private source; no public request selects
// a path, executable, credential, query callback or arbitrary endpoint.
func prepareMySQLMaintenanceAdminSourceAt(ctx context.Context, base string, op core.DatabaseOperation, consent mysqlRestoreMaintenanceConsent, target mysqlMaintenanceAdminTarget, configSHA string, bootstrap mysqlRestoreQuery) (mysqlMaintenanceAdminRecord, error) {
	if old, e := readMySQLMaintenanceAdminAt(base, op.JobID); e == nil {
		if !sameOverwriteOperation(old.Operation, op) || old.Consent != consent || old.Target != target || old.BootstrapConfigSHA != configSHA {
			return old, errors.New("原管理员绑定不能更换实例、确认或原凭据")
		}
		return old, nil // No source recapture, secret rotation, or SQL on reentry.
	} else if !errors.Is(e, os.ErrNotExist) {
		return old, e
	}
	if !validDatabaseRestoreOperation(op) || consent.Format != 1 || consent.JobID != op.JobID || consent.ServerID != op.Server.ID || !core.ValidID(consent.AttemptID) || !consent.DisconnectClients || !consent.LockAccounts || !consent.PauseEvents || !validMySQLMaintenanceEndpoint(target.Endpoint) || target.Endpoint.Version != runtimecatalog.MySQLReportedVersion(op.Backup.Version) || target.Endpoint.Actor != "root@localhost" || !validMySQLPrivilegeSHA(configSHA) || !validMySQLPrivilegeSHA(target.ClientSHA) || !validMySQLPrivilegeSHA(target.DumpSHA) {
		return mysqlMaintenanceAdminRecord{}, errors.New("缺少管理员的完整原任务、实例或全实例明确确认")
	}
	ep, e := observeMySQLMaintenanceEndpoint(ctx, bootstrap)
	if e != nil || ep != target.Endpoint {
		return mysqlMaintenanceAdminRecord{}, errors.New("原root连接未对应确认的真实实例")
	}
	o, e := mysqlMaintenanceObserve(ctx, bootstrap)
	if e != nil {
		return mysqlMaintenanceAdminRecord{}, e
	}
	r := mysqlMaintenanceAdminRecord{Format: 2, Operation: op, Consent: consent, Target: target, BootstrapConfigSHA: configSHA, Original: o, Administrator: mysqlMaintenanceAdministrator(consent.AttemptID), Secret: "Pm!1" + core.ID() + core.ID()[:28], CreatedAt: core.Now(), Phase: "prepared"}
	r.SecretSHA = core.Hash(r.Secret)
	r.IntentBinding = mysqlMaintenanceAdminIntentBinding(r)
	sql, e := mysqlMaintenanceAdminCreationSQL(r)
	if e != nil {
		return r, e
	}
	r.CreationSQLSHA = core.Hash(sql)
	r.Binding = mysqlMaintenanceAdminBinding(r)
	if !validMySQLMaintenanceAdminRecord(r) {
		return mysqlMaintenanceAdminRecord{}, errors.New("原身份已存在或管理员原状态不完整，未接管")
	}
	if e = mysqlMaintenanceAdminHasDependencies(ctx, r, bootstrap); e != nil {
		return mysqlMaintenanceAdminRecord{}, e
	}
	return r, saveMySQLMaintenanceAdminAt(base, r)
}
