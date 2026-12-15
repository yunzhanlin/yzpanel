//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"regexp"
	"sort"
	"strings"
	"time"
)

// These are explicitly observed current-target conditions, never provenance of
// an old archive. The original backup and its nil/unknown fields stay unchanged.
type mysqlRehearsalLegacyConditions struct {
	Format       int                          `json:"format"`
	Basis        string                       `json:"basis"`
	ServerID     string                       `json:"server_id"`
	DatabaseID   string                       `json:"database_id"`
	DatabaseName string                       `json:"database_name"`
	BackupID     string                       `json:"backup_id"`
	BackupSHA256 string                       `json:"backup_sha256"`
	ObservedAt   string                       `json:"observed_at"`
	Version      string                       `json:"version"`
	CharacterSet string                       `json:"character_set"`
	Collation    string                       `json:"collation"`
	SQLMode      string                       `json:"sql_mode"`
	AccountNames []core.DatabaseBackupDefiner `json:"current_target_account_names"`
}

var mysqlRehearsalMode = regexp.MustCompile(`^[A-Z0-9_,]*$`)

const mysqlLegacyBasis = "current_target_conditions_not_backup_history"

func validateMySQLRehearsalLegacy(in mysqlRehearsalRequest) error {
	c := in.Legacy
	if c == nil {
		if in.Backup.Provenance == nil {
			return errors.New("旧归档来源未知，须明确绑定当前目标条件后才能演练")
		}
		return nil
	}
	if c.Format != 1 || c.Basis != mysqlLegacyBasis || c.ServerID != in.Server.ID || c.DatabaseID != in.Database.ID || c.DatabaseName != in.Database.Name || c.BackupID != in.Backup.ID || c.BackupSHA256 != in.Backup.SHA256 || c.Version != runtimecatalog.MySQLReportedVersion(in.Backup.Version) || !mysqlSchemaOption.MatchString(c.CharacterSet) || !mysqlSchemaOption.MatchString(c.Collation) || len(c.SQLMode) > 2048 || !mysqlRehearsalMode.MatchString(c.SQLMode) || c.AccountNames == nil || len(c.AccountNames) > 128 {
		return errors.New("旧归档的当前目标条件与原请求不符")
	}
	if _, e := time.Parse(time.RFC3339, c.ObservedAt); e != nil {
		return errors.New("当前目标条件观察时间无效")
	}
	if in.Backup.Provenance != nil && in.Backup.Provenance.StoredObjectsJSON != "" {
		return errors.New("已有归档对象清单不能被当前目标条件覆盖")
	}
	previous := core.DatabaseBackupDefiner{}
	for i, a := range c.AccountNames {
		if !core.ValidDatabaseBackupDefiner(a) || i > 0 && (a.User < previous.User || a.User == previous.User && a.Host <= previous.Host) {
			return errors.New("当前目标账号名称重复或顺序异常")
		}
		previous = a
	}
	raw, _ := json.Marshal(c.AccountNames)
	if len(raw) > 4096 {
		return errors.New("当前目标账号名称快照超过4096字节")
	}
	return nil
}

func captureMySQLRehearsalLegacy(ctx context.Context, s core.DatabaseServer, db core.Database, b core.DatabaseBackup) (*mysqlRehearsalLegacyConditions, error) {
	return captureMySQLRehearsalLegacyWithClient(ctx, s, db, b, managedMySQLBackupClient(ctx, s))
}

func captureMySQLRehearsalLegacyWithClient(ctx context.Context, s core.DatabaseServer, db core.Database, b core.DatabaseBackup, client mysqlBackupClient) (*mysqlRehearsalLegacyConditions, error) {
	if !core.ValidDatabaseServer(s) || !core.ValidID(db.ID) || !core.ValidDatabaseName(db.Name) || db.ServerID != s.ID || b.ServerID != s.ID || b.DatabaseID != db.ID {
		return nil, errors.New("旧归档目标绑定无效")
	}
	if b.Provenance != nil && b.Provenance.StoredObjectsJSON != "" {
		return nil, errors.New("归档已有完整对象信息，无需绑定当前条件")
	}
	if client.query == nil {
		return nil, errors.New("缺少原旧归档条件客户端")
	}
	if client.maintenance != nil {
		if e := client.maintenance.fence(ctx); e != nil {
			return nil, e
		}
	}
	observed, e := readMySQLBackupSourceWithClient(db.Name, client)
	if e != nil {
		return nil, e
	}
	c := &mysqlRehearsalLegacyConditions{Format: 1, Basis: mysqlLegacyBasis, ServerID: s.ID, DatabaseID: db.ID, DatabaseName: db.Name, BackupID: b.ID, BackupSHA256: b.SHA256, ObservedAt: core.Now(), Version: observed.ServerVersion, CharacterSet: observed.CharacterSet, Collation: observed.Collation, SQLMode: observed.SQLMode, AccountNames: []core.DatabaseBackupDefiner{}}
	raw, e := client.query("SELECT JSON_OBJECT('user',User,'host',Host) FROM mysql.user ORDER BY BINARY User,BINARY Host;\n")
	if e != nil {
		return nil, e
	}
	if raw != "" {
		limit := 128
		if client.maintenance != nil {
			limit++
		}
		for _, line := range strings.Split(raw, "\n") {
			var a core.DatabaseBackupDefiner
			if json.Unmarshal([]byte(line), &a) != nil || !core.ValidDatabaseBackupDefiner(a) || len(c.AccountNames) >= limit {
				return nil, errors.New("无法取得完整有界的当前账号名称清单")
			}
			c.AccountNames = append(c.AccountNames, a)
		}
	}
	sort.Slice(c.AccountNames, func(i, j int) bool {
		a, b := c.AccountNames[i], c.AccountNames[j]
		if a.User != b.User {
			return a.User < b.User
		}
		return a.Host < b.Host
	})
	if client.maintenance != nil {
		in := mysqlRehearsalRequest{JobID: client.maintenance.operation.JobID, Server: s, Database: db, Backup: b}
		c.AccountNames, e = client.maintenance.inventory(in, c.AccountNames)
		if e != nil {
			return nil, e
		}
		if e = client.maintenance.fence(ctx); e != nil {
			return nil, e
		}
	}
	if e = validateMySQLRehearsalLegacy(mysqlRehearsalRequest{Server: s, Database: db, Backup: b, Legacy: c}); e != nil {
		return nil, e
	}
	return c, nil
}

func mySQLRehearsalSchemaConditions(in mysqlRehearsalRequest) (version, charset, collation, mode string, baseTables, nonTransactional int64) {
	if p := in.Backup.Provenance; p != nil {
		return p.ServerVersion, p.CharacterSet, p.Collation, p.SQLMode, p.BaseTables, p.NonTransactionalTables
	}
	c := in.Legacy
	return c.Version, c.CharacterSet, c.Collation, c.SQLMode, -1, -1
}
func mySQLRehearsalDefinerInventory(in mysqlRehearsalRequest) (*core.DatabaseBackupStoredObjects, []core.DatabaseBackupDefiner, error) {
	if p := in.Backup.Provenance; p != nil {
		v, e := core.ParseDatabaseBackupStoredObjects(p.StoredObjectsJSON)
		if e != nil {
			return nil, nil, e
		}
		if v != nil {
			return v, v.Definers, nil
		}
	}
	if in.Legacy != nil {
		return nil, in.Legacy.AccountNames, nil
	}
	return nil, nil, nil
}
