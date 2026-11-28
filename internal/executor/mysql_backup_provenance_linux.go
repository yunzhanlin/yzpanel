//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"strings"
)

type mysqlBackupSource struct {
	ServerVersion          string `json:"server_version"`
	DatabaseName           string `json:"database_name"`
	CharacterSet           string `json:"character_set"`
	Collation              string `json:"collation"`
	SQLMode                string `json:"sql_mode"`
	BaseTables             int64  `json:"base_tables"`
	NonTransactionalTables int64  `json:"non_transactional_tables"`
}

func mysqlBackupSourceQuery(name string) (string, error) {
	if !core.ValidDatabaseName(name) {
		return "", errors.New("备份数据库名无效")
	}
	return "SELECT JSON_OBJECT('server_version',@@version,'database_name',SCHEMA_NAME,'character_set',DEFAULT_CHARACTER_SET_NAME,'collation',DEFAULT_COLLATION_NAME,'sql_mode',@@GLOBAL.sql_mode,'base_tables',(SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=SCHEMA_NAME AND TABLE_TYPE='BASE TABLE'),'non_transactional_tables',(SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA=SCHEMA_NAME AND TABLE_TYPE='BASE TABLE' AND (ENGINE IS NULL OR ENGINE<>'InnoDB'))) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='" + name + "';\n", nil
}

// Package-private client seam; production always uses the bound managed client.
// Explicit networkless QA sources use their already-attested original socket.
type mysqlBackupClient struct {
	query       func(string) (string, error)
	command     func(string, []string, io.Reader, io.Writer) error
	maintenance *mysqlMaintenancePrivilegeProjection
}

func managedMySQLBackupClient(ctx context.Context, s core.DatabaseServer) mysqlBackupClient {
	return mysqlBackupClient{query: func(sql string) (string, error) { return mysqlQuery(ctx, s, sql) }, command: func(tool string, args []string, in io.Reader, out io.Writer) error {
		return mysqlCommand(ctx, s, tool, args, in, out)
	}}
}
func readMySQLBackupSource(ctx context.Context, s core.DatabaseServer, name string) (mysqlBackupSource, error) {
	return readMySQLBackupSourceWithClient(name, managedMySQLBackupClient(ctx, s))
}
func readMySQLBackupSourceWithClient(name string, client mysqlBackupClient) (mysqlBackupSource, error) {
	var source mysqlBackupSource
	query, err := mysqlBackupSourceQuery(name)
	if err != nil {
		return source, err
	}
	raw, err := client.query(query)
	if err != nil {
		return source, err
	}
	if err = json.Unmarshal([]byte(raw), &source); err != nil || source.DatabaseName != name {
		return source, errors.New("无法核对备份库的真实版本、字符集和存储引擎")
	}
	return source, nil
}

func captureMySQLBackupProvenance(ctx context.Context, s core.DatabaseServer, db core.Database, mode string) (*core.DatabaseBackupProvenance, error) {
	return captureMySQLBackupProvenanceWithClient(s, db, mode, managedMySQLBackupClient(ctx, s))
}
func captureMySQLBackupProvenanceWithClient(s core.DatabaseServer, db core.Database, mode string, client mysqlBackupClient) (*core.DatabaseBackupProvenance, error) {
	r, ok := runtimecatalog.Find(s.ReleaseID)
	if !ok || r.Family != "mysql" || !core.ValidMySQLSnapshotMode(mode) || mode == "" {
		return nil, errors.New("备份版本或一致性方式无效")
	}
	source, err := readMySQLBackupSourceWithClient(db.Name, client)
	if err != nil {
		return nil, err
	}
	sha, err := verifiedRuntimeFileSHA(r.Prefix() + "/bin/mysqldump")
	if err != nil {
		return nil, err
	}
	out := &boundedBuffer{max: 256}
	if err = client.command("mysqldump", []string{"--version"}, nil, out); err != nil || out.truncated {
		return nil, errors.New("无法核对实际 mysqldump 版本")
	}
	p := &core.DatabaseBackupProvenance{
		Format: 1, Engine: "mysql", DatabaseName: source.DatabaseName,
		ServerVersion: source.ServerVersion, Tool: "mysqldump", ToolVersion: strings.TrimSpace(out.String()),
		ToolReleaseID: r.ID, ToolSHA256: sha, CharacterSet: source.CharacterSet, Collation: source.Collation,
		SQLMode: source.SQLMode, SnapshotMode: mode, BaseTables: source.BaseTables, NonTransactionalTables: source.NonTransactionalTables,
		RequiresNoDDL: mode == core.MySQLSnapshotTransaction, RestoreScope: "same_database_exact_version", OverwritesCurrentData: true,
		StartedAt: core.Now(), CompletedAt: core.Now(),
	}
	p.StoredObjectsJSON, err = captureMySQLBackupStoredObjectsWithClient(db.Name, client)
	if err != nil {
		return nil, err
	}
	if err = core.ValidateDatabaseBackupProvenance(core.DatabaseBackup{Version: r.Version, Provenance: p}); err != nil {
		return nil, err
	}
	return p, nil
}

// Restore uses the source charset only when it was actually recorded. Legacy
// archives retain the current target defaults; no historical values are invented.
func mysqlRestoreSchemaOptions(ctx context.Context, s core.DatabaseServer, db core.Database, b core.DatabaseBackup) (string, string, error) {
	if err := core.ValidateDatabaseBackupProvenance(b); err != nil {
		return "", "", err
	}
	if b.Provenance == nil {
		source, err := readMySQLBackupSource(ctx, s, db.Name)
		if err != nil || !mysqlSchemaOption.MatchString(source.CharacterSet) || !mysqlSchemaOption.MatchString(source.Collation) {
			return "", "", errors.New("旧备份未记录字符集，且无法核对目标库当前默认值")
		}
		return source.CharacterSet, source.Collation, nil
	}
	p := b.Provenance
	if p.DatabaseName != db.Name {
		return "", "", errors.New("备份来源数据库名称不一致")
	}
	version, err := mysqlQuery(ctx, s, "SELECT @@version;\n")
	if err != nil || version != p.ServerVersion {
		return "", "", errors.New("实际目标 MySQL 版本与备份来源不一致，请走迁移")
	}
	count, err := mysqlQuery(ctx, s, "SELECT COUNT(*) FROM information_schema.COLLATIONS WHERE COLLATION_NAME='"+p.Collation+"' AND CHARACTER_SET_NAME='"+p.CharacterSet+"';\n")
	if err != nil || count != "1" {
		return "", "", errors.New("目标 MySQL 不支持备份的字符集或排序规则")
	}
	if err = validateMySQLRestoreDefinerRequirements(ctx, s, b); err != nil {
		return "", "", err
	}
	return p.CharacterSet, p.Collation, nil
}

func backupMySQLWithReadLock(ctx context.Context, s core.DatabaseServer, db core.Database, b core.DatabaseBackup) (core.DatabaseBackup, error) {
	return backupMySQLSnapshot(ctx, s, db, b, core.MySQLSnapshotReadLock)
}

func runMySQLBackup(ctx context.Context, s core.DatabaseServer, db core.Database, b core.DatabaseBackup, mode string) (core.DatabaseBackup, error) {
	return runMySQLBackupAt(ctx, mysqlBackups, s, db, b, mode)
}
func runMySQLBackupAt(ctx context.Context, base string, s core.DatabaseServer, db core.Database, b core.DatabaseBackup, mode string) (core.DatabaseBackup, error) {
	if !core.ValidMySQLSnapshotMode(mode) {
		return b, errors.New("不支持的备份一致性方式")
	}
	if mode != core.MySQLSnapshotReadLock {
		return backupMySQLSnapshotAt(ctx, base, s, db, b, core.MySQLSnapshotTransaction)
	}
	unlock, err := mysqlReadLock(ctx, s)
	if err != nil {
		return b, err
	}
	defer unlock()
	return backupMySQLSnapshotAt(ctx, base, s, db, b, core.MySQLSnapshotReadLock)
}
