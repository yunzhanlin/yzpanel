//go:build linux

package executor

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"
	"unicode/utf8"
)

const mysqlRestoreEnvironments = "/var/lib/panel-executor/mysql-restore-environments"
const mysqlEnvironmentBasis = "current_target_dependency_context_not_backup_history"

type mysqlRehearsalEnvironmentSchema struct {
	Image   mysqlRehearsalValidation         `json:"image"`
	Objects core.DatabaseBackupStoredObjects `json:"objects"`
}

// All user schemas are deliberately captured, not a guessed SQL-text dependency
// closure. Dynamic SQL may name schemas that information_schema cannot discover.
// This is current target context, never the historical archive's provenance.
type mysqlRehearsalEnvironment struct {
	Format         int                               `json:"format"`
	Basis          string                            `json:"basis"`
	RequestBinding string                            `json:"request_binding"`
	StartedAt      string                            `json:"started_at"`
	CompletedAt    string                            `json:"completed_at"`
	ReadLock       bool                              `json:"connection_global_read_lock"`
	SQLMode        string                            `json:"sql_mode"`
	ToolSHA256     string                            `json:"tool_sha256"`
	ToolVersion    string                            `json:"tool_version"`
	Schemas        []mysqlRehearsalEnvironmentSchema `json:"schemas"`
	Bytes          int64                             `json:"bytes"`
	SHA256         string                            `json:"sha256"`
	Binding        string                            `json:"binding"`
}

func validMySQLEnvironmentSchemaName(name string) bool {
	return utf8.ValidString(name) && name != "" && utf8.RuneCountInString(name) <= 64 && !strings.ContainsAny(name, "\x00/\\.")
}
func mysqlEnvironmentSystemSchema(name string) bool {
	return name == "mysql" || name == "sys" || name == "information_schema" || name == "performance_schema"
}
func mysqlEnvironmentBinding(e mysqlRehearsalEnvironment) string {
	e.Binding = ""
	raw, _ := json.Marshal(e)
	return core.Hash(string(raw))
}
func validateMySQLRehearsalEnvironment(in mysqlRehearsalRequest, e mysqlRehearsalEnvironment) error {
	bad := errors.New("原跨库环境不完整、超过固定预算或脱离恢复请求")
	if e.Format != 1 || e.Basis != mysqlEnvironmentBasis || !e.ReadLock || e.RequestBinding != mysqlRehearsalPrivilegeRequestBinding(in) || e.Binding != mysqlEnvironmentBinding(e) || !validMySQLPrivilegeSHA(e.ToolSHA256) || !validMySQLPrivilegeSHA(e.SHA256) || !strings.Contains(e.ToolVersion, "Ver "+runtimecatalog.MySQLReportedVersion(in.Backup.Version)+" ") || len(e.ToolVersion) > 256 || e.Bytes < 1 || e.Bytes > 4<<30-in.Backup.Bytes || len(e.Schemas) < 1 || len(e.Schemas) > 32 || len(e.SQLMode) > 1024 || strings.Trim(e.SQLMode, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_,") != "" {
		return bad
	}
	a, ae := time.Parse(time.RFC3339, e.StartedAt)
	b, be := time.Parse(time.RFC3339, e.CompletedAt)
	if ae != nil || be != nil || b.Before(a) {
		return bad
	}
	primary := false
	for i, s := range e.Schemas {
		v := s.Image
		if !validMySQLEnvironmentSchemaName(v.Database) || mysqlEnvironmentSystemSchema(v.Database) || i > 0 && e.Schemas[i-1].Image.Database >= v.Database || v.Version != runtimecatalog.MySQLReportedVersion(in.Backup.Version) || v.Rows < 0 || v.BaseTables < 0 || v.NonTransactionalTables < 0 || v.NonTransactionalTables > v.BaseTables || v.Views < 0 || v.Routines < 0 || v.Triggers < 0 || v.Events < 0 || !validMySQLPrivilegeSHA(v.RowSum) || !validMySQLPrivilegeSHA(v.DefinitionSHA256) || v.CharacterSet == "" || v.Collation == "" || s.Objects.Format != 1 || s.Objects.Views != v.Views || s.Objects.Routines != v.Routines || s.Objects.Triggers != v.Triggers || s.Objects.Events != v.Events {
			return bad
		}
		if _, err := core.EncodeDatabaseBackupStoredObjects(s.Objects); err != nil {
			return bad
		}
		primary = primary || v.Database == in.Database.Name
	}
	raw, _ := json.Marshal(e)
	if !primary || len(raw) > 1<<20 {
		return bad
	}
	return nil
}

func mysqlEnvironmentSchemaNames(client mysqlBackupClient) ([]string, error) {
	raw, err := client.query("SELECT JSON_QUOTE(SCHEMA_NAME) FROM information_schema.SCHEMATA WHERE BINARY SCHEMA_NAME NOT IN ('mysql','sys','information_schema','performance_schema') ORDER BY BINARY SCHEMA_NAME;\n")
	names := []string{}
	if err != nil || raw == "" || len(raw) > 32768 {
		return nil, errors.New("无法核完整用户数据库清单")
	}
	for _, line := range strings.Split(raw, "\n") {
		var name string
		if json.Unmarshal([]byte(line), &name) != nil || !validMySQLEnvironmentSchemaName(name) || mysqlEnvironmentSystemSchema(name) || len(names) >= 32 || len(names) > 0 && names[len(names)-1] >= name {
			return nil, errors.New("跨库环境名称重复、未知或超过32库；未交付不完整清单")
		}
		names = append(names, name)
	}
	return names, nil
}

func mysqlEnvironmentObjects(name string, client mysqlBackupClient) (core.DatabaseBackupStoredObjects, error) {
	var v core.DatabaseBackupStoredObjects
	w := "=" + mysqlUTF8Literal(name)
	raw, err := client.query("SELECT JSON_OBJECT('format',1,'views',(SELECT COUNT(*) FROM information_schema.VIEWS WHERE BINARY TABLE_SCHEMA" + w + "),'routines',(SELECT COUNT(*) FROM information_schema.ROUTINES WHERE BINARY ROUTINE_SCHEMA" + w + "),'triggers',(SELECT COUNT(*) FROM information_schema.TRIGGERS WHERE BINARY TRIGGER_SCHEMA" + w + "),'events',(SELECT COUNT(*) FROM information_schema.EVENTS WHERE BINARY EVENT_SCHEMA" + w + "));\n")
	if err != nil || json.Unmarshal([]byte(raw), &v) != nil {
		return v, errors.New("依赖库对象数量未知")
	}
	raw, err = client.query("SELECT DISTINCT JSON_QUOTE(CONVERT(DEFINER USING utf8mb4)) FROM (SELECT BINARY DEFINER AS DEFINER FROM information_schema.VIEWS WHERE BINARY TABLE_SCHEMA" + w + " UNION SELECT BINARY DEFINER FROM information_schema.ROUTINES WHERE BINARY ROUTINE_SCHEMA" + w + " UNION SELECT BINARY DEFINER FROM information_schema.TRIGGERS WHERE BINARY TRIGGER_SCHEMA" + w + " UNION SELECT BINARY DEFINER FROM information_schema.EVENTS WHERE BINARY EVENT_SCHEMA" + w + ") AS d ORDER BY 1;\n")
	if err != nil || len(raw) > 65536 {
		return v, errors.New("依赖库定义者清单不可核对")
	}
	v.Definers = []core.DatabaseBackupDefiner{}
	if raw != "" {
		for _, line := range strings.Split(raw, "\n") {
			var definer string
			if json.Unmarshal([]byte(line), &definer) != nil || len(v.Definers) >= 128 {
				return v, errors.New("依赖库定义者格式未知或超限")
			}
			row, e := client.query("SELECT JSON_OBJECT('user',User,'host',Host) FROM mysql.user WHERE BINARY CONCAT(User,'@',Host)=BINARY " + mysqlUTF8Literal(definer) + ";\n")
			var account core.DatabaseBackupDefiner
			if e != nil || json.Unmarshal([]byte(row), &account) != nil || !core.ValidDatabaseBackupDefiner(account) {
				return v, errors.New("依赖库定义者缺失或不唯一，未猜测账号")
			}
			v.Definers = append(v.Definers, account)
		}
	}
	_, err = core.EncodeDatabaseBackupStoredObjects(v)
	return v, err
}

func observeMySQLEnvironment(client mysqlBackupClient) ([]mysqlRehearsalEnvironmentSchema, string, error) {
	names, err := mysqlEnvironmentSchemaNames(client)
	if err != nil {
		return nil, "", err
	}
	mode, err := client.query("SELECT @@GLOBAL.sql_mode;\n")
	if err != nil {
		return nil, "", err
	}
	out := []mysqlRehearsalEnvironmentSchema{}
	for _, name := range names {
		image, err := inspectMySQLSchemaImage(name, client.query, client.command)
		if err != nil {
			return nil, "", err
		}
		objects, err := mysqlEnvironmentObjects(name, client)
		if err != nil {
			return nil, "", err
		}
		out = append(out, mysqlRehearsalEnvironmentSchema{Image: image, Objects: objects})
	}
	return out, mode, nil
}

// The same fixed client keeps a real connection-scoped FTWRL while all images
// and the one multi-database archive are produced. Losing that client rejects
// publication; a marker without a live command is insufficient.
func withMySQLEnvironmentReadLock(ctx context.Context, client mysqlBackupClient, body func() error) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	in, writer := io.Pipe()
	out, reader := io.Pipe()
	done := make(chan struct{})
	var commandError error
	go func() {
		commandError = client.command("mysql", []string{"--batch", "--skip-column-names", "--unbuffered"}, in, reader)
		in.Close()
		reader.Close()
		close(done)
	}()
	defer func() { cancel(); writer.Close(); out.Close(); <-done }()
	if _, err := io.WriteString(writer, "SET SESSION lock_wait_timeout=10;FLUSH TABLES WITH READ LOCK;SELECT 'panel-dependency-lock-held';\n"); err != nil {
		return err
	}
	ready := make(chan bool, 1)
	go func() {
		s, e := bufio.NewReader(io.LimitReader(out, 128)).ReadString('\n')
		ready <- e == nil && s == "panel-dependency-lock-held\n"
	}()
	select {
	case yes := <-ready:
		if !yes {
			return errors.New("依赖快照读锁未取得")
		}
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(15 * time.Second):
		return errors.New("依赖快照读锁等待超时")
	}
	if err := body(); err != nil {
		return err
	}
	select {
	case <-done:
		return errors.New("依赖快照原读锁连接已结束，未发布")
	default:
	}
	if _, err := io.WriteString(writer, "UNLOCK TABLES;\n"); err != nil {
		return err
	}
	writer.Close()
	select {
	case <-done:
		if commandError != nil {
			return errors.New("依赖快照读锁客户端未正常结束")
		}
	case <-ctx.Done():
		return ctx.Err()
	}
	return nil
}

func readMySQLEnvironmentAt(base string, in mysqlRehearsalRequest) (mysqlRehearsalEnvironment, error) {
	var e mysqlRehearsalEnvironment
	if !core.ValidID(in.AttemptID) {
		return e, errors.New("环境尝试身份无效")
	}
	raw, err := rehearsalPrivateBytes(base, in.AttemptID+".json", 1<<20)
	if err != nil {
		return e, err
	}
	if decodeNginxGuardObject(raw, &e) != nil || validateMySQLRehearsalEnvironment(in, e) != nil {
		return e, errors.New("原跨库环境记录无效")
	}
	return e, nil
}

func openMySQLEnvironmentSQL(base string, in mysqlRehearsalRequest, e mysqlRehearsalEnvironment) (*os.File, error) {
	if err := validateMySQLRehearsalEnvironment(in, e); err != nil {
		return nil, err
	}
	root, err := importRoot(base)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	file, err := openImportFile(root, in.AttemptID+".sql")
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	h := sha256.New()
	var size int64
	if err == nil && info.Size() == e.Bytes {
		size, err = io.Copy(h, io.LimitReader(file, e.Bytes+1))
	}
	if err != nil || size != e.Bytes || hex.EncodeToString(h.Sum(nil)) != e.SHA256 {
		file.Close()
		return nil, errors.New("原跨库环境SQL大小或SHA-256变化")
	}
	if _, err = file.Seek(0, 0); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func captureMySQLEnvironmentAt(ctx context.Context, base string, in mysqlRehearsalRequest, client mysqlBackupClient) (mysqlRehearsalEnvironment, error) {
	return captureMySQLEnvironmentObservedAt(ctx, base, in, client, nil)
}

func captureMySQLEnvironmentObservedAt(ctx context.Context, base string, in mysqlRehearsalRequest, client mysqlBackupClient, observe func() error) (mysqlRehearsalEnvironment, error) {
	var result mysqlRehearsalEnvironment
	if in.Privileges != nil || mysqlRehearsalContract(in) != nil || client.query == nil || client.command == nil {
		return result, errors.New("环境须先于权限上下文绑定到原恢复请求")
	}
	root, err := mysqlRehearsalRoot(base)
	if err != nil {
		return result, err
	}
	defer root.Close()
	old, err := readMySQLEnvironmentAt(base, in)
	if err == nil {
		f, e := openMySQLEnvironmentSQL(base, in, old)
		if e == nil {
			f.Close()
		}
		return old, e // Observe the original, without refreshing SQL or conditions.
	}
	if !errors.Is(err, os.ErrNotExist) {
		return result, err
	}
	for _, suffix := range []string{".sql", ".sql.part"} {
		if _, e := root.Lstat(in.AttemptID + suffix); !errors.Is(e, os.ErrNotExist) {
			return result, errors.New("原环境存在未完成发布，未覆盖或重导出")
		}
	}
	result = mysqlRehearsalEnvironment{Format: 1, Basis: mysqlEnvironmentBasis, RequestBinding: mysqlRehearsalPrivilegeRequestBinding(in), StartedAt: core.Now(), ReadLock: true}
	err = withMySQLEnvironmentReadLock(ctx, client, func() error {
		var e error
		if observe != nil {
			if e = observe(); e != nil {
				return e
			}
		}
		result.Schemas, result.SQLMode, e = observeMySQLEnvironment(client)
		if e != nil {
			return e
		}
		r, _ := runtimecatalog.Find(in.Server.ReleaseID)
		result.ToolSHA256, e = verifiedRuntimeFileSHA(r.Prefix() + "/bin/mysqldump")
		if e != nil {
			return e
		}
		version := &boundedBuffer{max: 256}
		if e = client.command("mysqldump", []string{"--version"}, nil, version); e != nil || version.truncated {
			return errors.New("依赖快照工具版本不可核对")
		}
		result.ToolVersion = strings.TrimSpace(version.String())
		args := []string{"--single-transaction", "--skip-lock-tables", "--default-character-set=utf8mb4", "--routines", "--triggers", "--events", "--hex-blob", "--set-gtid-purged=OFF", "--no-tablespaces", "--column-statistics=0", "--databases", "--"}
		for _, s := range result.Schemas {
			args = append(args, s.Image.Database)
		}
		file, e := root.OpenFile(in.AttemptID+".sql.part", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return e
		}
		defer file.Close()
		h := sha256.New()
		limit := int64(4<<30) - in.Backup.Bytes
		out := &limitBackupWriter{w: io.MultiWriter(file, h), remaining: limit}
		if e = client.command("mysqldump", args, nil, out); e != nil {
			return e
		}
		after, mode, e := observeMySQLEnvironment(client)
		if e != nil || !reflect.DeepEqual(after, result.Schemas) || mode != result.SQLMode {
			return errors.New("读锁期间依赖清单、数据或定义变化，未交付环境")
		}
		result.Bytes, result.SHA256 = limit-out.remaining, hex.EncodeToString(h.Sum(nil))
		if observe != nil {
			if e = observe(); e != nil {
				return e
			}
		}
		return file.Sync()
	})
	if err != nil {
		return result, err
	}
	result.CompletedAt = core.Now()
	result.Binding = mysqlEnvironmentBinding(result)
	if err = validateMySQLRehearsalEnvironment(in, result); err != nil {
		return result, err
	}
	if err = root.Rename(in.AttemptID+".sql.part", in.AttemptID+".sql"); err != nil {
		return result, err
	}
	return result, writeJSON(filepath.Join(base, in.AttemptID+".json"), result)
}

func validateMySQLEnvironmentPrivileges(in mysqlRehearsalRequest, c mysqlRehearsalPrivilegeContext) error {
	if c.Environment == nil {
		return nil
	}
	if err := validateMySQLRehearsalEnvironment(in, *c.Environment); err != nil {
		return err
	}
	names := map[core.DatabaseBackupDefiner]bool{}
	for _, node := range c.Graph.Nodes {
		names[node.Account] = true
	}
	for _, schema := range c.Environment.Schemas {
		for _, definer := range schema.Objects.Definers {
			if !names[definer] {
				return errors.New("依赖定义者不在原完整权限图内，未使用临时宽权限替代")
			}
		}
	}
	return nil
}

func verifyPrivateMySQLEnvironment(ctx context.Context, dir string, p mysqlRehearsalPlan, e mysqlRehearsalEnvironment, replaced string) error {
	client := mysqlBackupClient{query: func(sql string) (string, error) { return mysqlRehearsalQuery(ctx, dir, p, true, sql) }, command: func(tool string, args []string, in io.Reader, out io.Writer) error {
		return mysqlRehearsalCommand(ctx, dir, p, tool, true, args, in, out)
	}}
	names, err := mysqlEnvironmentSchemaNames(client)
	if err != nil || len(names) != len(e.Schemas) {
		return errors.New("私有依赖环境库清单不完整或出现额外库")
	}
	for i, schema := range e.Schemas {
		if names[i] != schema.Image.Database {
			return errors.New("私有依赖环境数据库名称变化")
		}
		if names[i] == replaced {
			continue // The selected historical image is validated separately.
		}
		actual, err := inspectMySQLSchemaImage(names[i], client.query, client.command)
		if err != nil || actual != schema.Image {
			return errors.New("非目标依赖库数据、对象或选项与原环境不同")
		}
	}
	return verifyMySQLEnvironmentForeignKeys(names, client.query)
}

// CHECK TABLE does not validate rows loaded while foreign_key_checks=0.
// Check every complete FK tuple, retaining MySQL's nullable-child semantics.
func verifyMySQLEnvironmentForeignKeys(names []string, query mysqlAuthorizationQuery) error {
	raw, err := query("SELECT JSON_ARRAY(CONSTRAINT_SCHEMA,TABLE_NAME,CONSTRAINT_NAME,ORDINAL_POSITION,COLUMN_NAME,REFERENCED_TABLE_SCHEMA,REFERENCED_TABLE_NAME,REFERENCED_COLUMN_NAME) FROM information_schema.KEY_COLUMN_USAGE WHERE REFERENCED_TABLE_SCHEMA IS NOT NULL ORDER BY BINARY CONSTRAINT_SCHEMA,BINARY TABLE_NAME,BINARY CONSTRAINT_NAME,ORDINAL_POSITION;\n")
	if err != nil || len(raw) > 65536 {
		return errors.New("跨库外键完整清单未知")
	}
	allowed := map[string]bool{}
	for _, name := range names {
		allowed[name] = true
	}
	type foreignKey struct {
		child, parent  string
		joins, notnull []string
		first          string
	}
	groups := map[string]*foreignKey{}
	order := []string{}
	if raw != "" {
		for _, line := range strings.Split(raw, "\n") {
			var row []any
			if json.Unmarshal([]byte(line), &row) != nil || len(row) != 8 {
				return errors.New("外键元数据行无效")
			}
			for _, index := range []int{0, 1, 2, 4, 5, 6, 7} {
				value, ok := row[index].(string)
				if !ok {
					return errors.New("外键元数据类型未知")
				}
				if _, err := mysqlRehearsalQuotedObject(value); err != nil {
					return err
				}
			}
			if !allowed[row[0].(string)] || !allowed[row[5].(string)] {
				return errors.New("外键引用了原依赖环境以外的数据库")
			}
			key, _ := json.Marshal(row[:3])
			k := string(key)
			g := groups[k]
			quote := func(index int) string { v, _ := mysqlRehearsalQuotedObject(row[index].(string)); return v }
			if g == nil {
				if len(groups) >= 256 {
					return errors.New("外键组超过256，未跳过核对")
				}
				g = &foreignKey{child: quote(0) + "." + quote(1), parent: quote(5) + "." + quote(6), first: quote(7)}
				groups[k] = g
				order = append(order, k)
			}
			ordinal, ok := row[3].(float64)
			if !ok || ordinal != float64(len(g.joins)+1) || len(g.joins) >= 64 || g.parent != quote(5)+"."+quote(6) {
				return errors.New("外键列顺序重复、缺失或目标变化")
			}
			g.joins = append(g.joins, "c."+quote(4)+"=p."+quote(7))
			g.notnull = append(g.notnull, "c."+quote(4)+" IS NOT NULL")
		}
	}
	for _, k := range order {
		g := groups[k]
		n, err := query("SELECT COUNT(*) FROM " + g.child + " AS c LEFT JOIN " + g.parent + " AS p ON " + strings.Join(g.joins, " AND ") + " WHERE " + strings.Join(g.notnull, " AND ") + " AND p." + g.first + " IS NULL;\n")
		if err != nil || n != "0" {
			return errors.New("依赖外键存在无父行数据，未将关闭约束检查的导入当作成功")
		}
	}
	return nil
}
