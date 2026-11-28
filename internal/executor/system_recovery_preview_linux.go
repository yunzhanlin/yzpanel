//go:build linux

package executor

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"
)

const recoveryPreviewLimit = 1000

type recoveryCandidate struct {
	item   core.RecoveryComponent
	site   *core.SiteBackup
	mysql  *core.DatabaseBackup
	maria  *core.MariaDBBackup
	system *core.SystemBackup
}

func openRecoveryCandidate(ctx context.Context, c recoveryCandidate) (*os.File, error) {
	var f *os.File
	var err error
	switch c.item.Kind {
	case "site":
		if c.site == nil {
			return nil, errors.New("网站备份身份缺失")
		}
		var actual core.SiteBackup
		f, actual, err = openVerifiedSiteBackup(ctx, *c.site)
		if err == nil && actual != *c.site {
			err = errors.New("网站备份清单不一致")
		}
	case "database":
		if c.mysql == nil {
			return nil, errors.New("数据库备份身份缺失")
		}
		var actual core.DatabaseBackup
		f, actual, err = openVerifiedBackup(ctx, mysqlBackups, *c.mysql)
		if err == nil && !core.SameDatabaseBackup(actual, *c.mysql) {
			err = errors.New("数据库备份清单不一致")
		}
	case "mariadb":
		if c.maria == nil {
			return nil, errors.New("MariaDB 备份身份缺失")
		}
		var actual core.MariaDBBackup
		f, actual, err = openVerifiedMariaDBBackup(ctx, *c.maria)
		if err == nil && actual != *c.maria {
			err = errors.New("MariaDB 备份清单不一致")
		}
	case "system":
		if c.system == nil || !validRecoverySystemBackup(*c.system) {
			return nil, errors.New("invalid historical control backup")
		}
		f, err = openSystemBackup(c.system.ID, c.system.Bytes, c.system.SHA256)
	default:
		return nil, errors.New("备份类型无效")
	}
	if err != nil && f != nil {
		f.Close()
		f = nil
	}
	return f, err
}

// Never run migrations or query the live panel database. Deserialize a private
// copy into SQLite's in-memory connection, then enable query_only. No decrypted
// database, credentials, WAL or SHM is created on disk. SQLite requires rollback
// header bytes for deserialization, including independently checkpointed WAL
// snapshots: https://www.sqlite.org/c3ref/deserialize.html .
func openRecoverySnapshot(ctx context.Context, raw []byte) (*sql.DB, error) {
	if len(raw) < 100 || len(raw) > 64*1024*1024 || string(raw[:16]) != "SQLite format 3\x00" {
		return nil, errors.New("快照中的 SQLite 数据库无效")
	}
	if (raw[18] != 1 && raw[18] != 2) || (raw[19] != 1 && raw[19] != 2) {
		return nil, errors.New("快照 SQLite 文件格式无效")
	}
	image := make([]byte, len(raw)+32)
	copy(image, raw)
	image[18], image[19] = 1, 1
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(ctx)
	if err != nil {
		db.Close()
		return nil, err
	}
	err = conn.Raw(func(driverConn any) error {
		loader, ok := driverConn.(interface{ Deserialize([]byte) error })
		if !ok {
			return errors.New("SQLite 驱动不支持内存恢复")
		}
		return loader.Deserialize(image)
	})
	if err == nil {
		_, err = conn.ExecContext(ctx, "PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")
	}
	conn.Close()
	if err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func recoverySnapshotInventory(ctx context.Context, v verifiedSystemBundle) (core.SystemRecoveryPreview, []recoveryCandidate, error) {
	report := core.SystemRecoveryPreview{SnapshotSHA256: v.digest, SnapshotCreatedAt: v.manifest.CreatedAt, Schema: v.manifest.Schema, Architecture: v.manifest.Arch, ArchitectureMatches: v.manifest.Arch == runtime.GOARCH, Components: []core.RecoveryComponent{}, Runtimes: []core.RecoveryRuntime{}, Limitations: []string{
		"网站与 SQL 来自各自备份时间点，未保证跨组件事务一致。仅使用此快照登记的最新归档；不自动替换为其他时间点的归档。",
		"网站 ZIP 覆盖 public 目录；该目录以外的站点文件、Redis、Docker、Node.js 等业务数据尚未纳入此集合。已归档网站单独排除。",
		"MariaDB 仅关联快照登记的 SQL 备份；未登记的归档不自动合并。",
		"这里只核验本机归档，尚未验证异地副本、目标系统与运行版本兼容、用户和服务重建、干净机器恢复。",
	}}
	db, err := openRecoverySnapshot(ctx, v.files["var/lib/panel/panel.db"])
	if err != nil {
		return report, nil, err
	}
	defer db.Close()
	var integrity string
	var schema int
	if err = db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&integrity); err != nil || integrity != "ok" {
		return report, nil, errors.New("快照 SQLite 完整性检查失败")
	}
	if err = db.QueryRowContext(ctx, "SELECT max(version) FROM schema_migrations").Scan(&schema); err != nil || schema != v.manifest.Schema {
		return report, nil, errors.New("快照数据库与清单 schema 不一致")
	}
	if schema < 38 {
		return report, nil, errors.New("恢复集合预览需要 schema 38 或更新的快照")
	}
	rows, err := db.QueryContext(ctx, `SELECT i.id,v.family,v.version,i.architecture FROM runtime_installations i JOIN runtime_versions v ON v.id=i.version_id ORDER BY i.id LIMIT 201`)
	if err != nil {
		return report, nil, errors.New("快照缺少运行环境登记")
	}
	for rows.Next() {
		var r core.RecoveryRuntime
		if err = rows.Scan(&r.ID, &r.Family, &r.Version, &r.Architecture); err != nil {
			rows.Close()
			return report, nil, err
		}
		if len(report.Runtimes) >= 200 || len(r.ID) > 120 || len(r.Family) > 40 || len(r.Version) > 40 || len(r.Architecture) > 20 {
			rows.Close()
			return report, nil, errors.New("运行环境清单超限")
		}
		report.Runtimes = append(report.Runtimes, r)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return report, nil, err
	}
	if err = db.QueryRowContext(ctx, "SELECT count(*) FROM sites WHERE status='archived'").Scan(&report.ArchivedSitesExcluded); err != nil {
		return report, nil, err
	}
	var candidates []recoveryCandidate
	rows, err = db.QueryContext(ctx, `SELECT s.id,s.name,s.php_version_id,b.id,b.format,b.files,b.source_bytes,b.bytes,b.sha256,b.created_at FROM sites s LEFT JOIN site_backups b ON b.id=(SELECT id FROM site_backups WHERE site_id=s.id ORDER BY created_at DESC,id DESC LIMIT 1) WHERE s.status!='archived' ORDER BY s.id LIMIT 1001`)
	if err != nil {
		return report, nil, errors.New("快照网站清单不完整")
	}
	for rows.Next() {
		var c recoveryCandidate
		var id, format, sha, at sql.NullString
		var files, source, size sql.NullInt64
		c.item.Kind = "site"
		if err = rows.Scan(&c.item.TargetID, &c.item.Name, &c.item.ReleaseID, &id, &format, &files, &source, &size, &sha, &at); err != nil {
			break
		}
		if id.Valid {
			c.site = &core.SiteBackup{ID: id.String, SiteID: c.item.TargetID, Format: format.String, Files: int(files.Int64), SourceBytes: source.Int64, Bytes: size.Int64, SHA256: sha.String, CreatedAt: at.String}
			c.item.BackupID, c.item.Bytes, c.item.SHA256, c.item.CreatedAt = id.String, size.Int64, sha.String, at.String
		}
		candidates = append(candidates, c)
	}
	rowErr := rows.Err()
	rows.Close()
	if err != nil || rowErr != nil {
		return report, nil, errors.New("读取快照网站备份关联失败")
	}
	provenance := "''"
	if v.manifest.Schema >= 63 {
		provenance = "b.provenance_json"
	}
	rows, err = db.QueryContext(ctx, `SELECT d.id,d.name,d.server_id,s.name,s.release_id,COALESCE(v.version,''),b.id,b.version,b.bytes,b.sha256,b.created_at,`+provenance+` FROM mysql_databases d JOIN mysql_servers s ON s.id=d.server_id LEFT JOIN runtime_installations i ON i.id=s.release_id LEFT JOIN runtime_versions v ON v.id=i.version_id LEFT JOIN mysql_backups b ON b.id=(SELECT id FROM mysql_backups WHERE database_id=d.id AND server_id=d.server_id ORDER BY created_at DESC,id DESC LIMIT 1) ORDER BY d.id LIMIT 1001`)
	if err != nil {
		return report, nil, errors.New("快照 MySQL 清单不完整")
	}
	for rows.Next() {
		var c recoveryCandidate
		var id, version, sha, at, provenanceJSON sql.NullString
		var size sql.NullInt64
		c.item.Kind = "database"
		if err = rows.Scan(&c.item.TargetID, &c.item.Name, &c.item.ParentID, &c.item.ParentName, &c.item.ReleaseID, &c.item.RequiredVersion, &id, &version, &size, &sha, &at, &provenanceJSON); err != nil {
			break
		}
		if id.Valid {
			c.mysql = &core.DatabaseBackup{ID: id.String, DatabaseID: c.item.TargetID, ServerID: c.item.ParentID, Version: version.String, Bytes: size.Int64, SHA256: sha.String, CreatedAt: at.String}
			c.mysql.Provenance, err = core.ParseDatabaseBackupProvenance(provenanceJSON.String, version.String)
			if err != nil {
				break
			}
			c.item.BackupID, c.item.BackupVersion, c.item.Bytes, c.item.SHA256, c.item.CreatedAt = id.String, version.String, size.Int64, sha.String, at.String
		}
		candidates = append(candidates, c)
	}
	rowErr = rows.Err()
	rows.Close()
	if err != nil || rowErr != nil {
		return report, nil, errors.New("读取快照 MySQL 备份关联失败")
	}
	// MariaDB's resource identities live in authenticated /etc/panel manifests,
	// not mysql_databases. Never use today's live instance or same-name database.
	names := make([]string, 0, len(v.files))
	for name := range v.files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		parts := strings.Split(name, "/")
		if len(parts) != 6 || strings.Join(parts[:3], "/") != "etc/panel/mariadb" || parts[4] != "databases" || !strings.HasSuffix(parts[5], ".json") {
			continue
		}
		instanceID, databaseID := parts[3], strings.TrimSuffix(parts[5], ".json")
		var manifest struct {
			Database core.MariaDBDatabase `json:"database"`
		}
		var instance core.MariaDBInstance
		if !core.ValidID(instanceID) || !core.ValidID(databaseID) || json.Unmarshal(v.files[name], &manifest) != nil || manifest.Database.ID != databaseID || manifest.Database.InstanceID != instanceID || !core.ValidDatabaseName(manifest.Database.Name) || json.Unmarshal(v.files["etc/panel/mariadb/"+instanceID+"/instance.json"], &instance) != nil || instance.ID != instanceID {
			return report, nil, errors.New("快照 MariaDB 资源清单不一致")
		}
		c := recoveryCandidate{item: core.RecoveryComponent{Kind: "mariadb", TargetID: databaseID, ParentID: instanceID, Name: manifest.Database.Name, ParentName: instance.Name, ReleaseID: instance.ReleaseID}}
		for _, r := range report.Runtimes {
			if r.ID == instance.ReleaseID && r.Family == "mariadb" {
				c.item.RequiredVersion = r.Version
			}
		}
		var b core.MariaDBBackup
		var releaseID string
		backupTable := "mariadb_schedule_backups"
		if schema >= 53 {
			backupTable = "mariadb_registered_backups"
		}
		err = db.QueryRowContext(ctx, `SELECT id,database_id,instance_id,database_name,release_id,bytes,sha256,created_at FROM `+backupTable+` WHERE database_id=? AND instance_id=? ORDER BY created_at DESC,id DESC LIMIT 1`, databaseID, instanceID).Scan(&b.ID, &b.DatabaseID, &b.InstanceID, &b.DatabaseName, &releaseID, &b.Bytes, &b.SHA256, &b.CreatedAt)
		if err == nil {
			b.Version = strings.TrimPrefix(releaseID, "mariadb-")
			c.maria = &b
			c.item.BackupID, c.item.BackupVersion, c.item.Bytes, c.item.SHA256, c.item.CreatedAt = b.ID, b.Version, b.Bytes, b.SHA256, b.CreatedAt
			if b.DatabaseName != c.item.Name {
				return report, nil, errors.New("快照 MariaDB 备份库名不匹配")
			}
		} else if !errors.Is(err, sql.ErrNoRows) {
			return report, nil, errors.New("读取快照 MariaDB 备份关联失败")
		}
		candidates = append(candidates, c)
		if len(candidates) > recoveryPreviewLimit {
			return report, nil, errors.New("恢复资源超过 1000 项")
		}
	}
	if len(candidates) > recoveryPreviewLimit {
		return report, nil, errors.New("恢复资源超过 1000 项")
	}
	for _, c := range candidates {
		if !core.ValidID(c.item.TargetID) || len(c.item.Name) > 512 || len(c.item.ParentName) > 128 || c.item.ParentID != "" && !core.ValidID(c.item.ParentID) || len(c.item.BackupID) > 32 || len(c.item.SHA256) > 64 || c.item.Bytes < 0 || c.item.Bytes > 4*1024*1024*1024 || len(c.item.ReleaseID) > 120 || len(c.item.RequiredVersion) > 40 || len(c.item.BackupVersion) > 40 || len(c.item.CreatedAt) > 40 {
			return report, nil, errors.New("恢复资源身份或字段长度无效")
		}
	}
	return report, candidates, nil
}

func verifyRecoveryCandidates(ctx context.Context, report core.SystemRecoveryPreview, candidates []recoveryCandidate) (core.SystemRecoveryPreview, error) {
	for _, c := range candidates {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		c.item.Status, c.item.Detail = "missing", "快照未登记该资源的备份"
		if c.item.BackupID != "" {
			c.item.Status, c.item.Detail = "invalid", "本地归档缺失，或大小、摘要、权限、清单与快照不匹配"
			if c.item.Kind != "site" && (c.item.RequiredVersion == "" || c.item.RequiredVersion != c.item.BackupVersion) {
				c.item.Status, c.item.Detail = "version_mismatch", "SQL 版本与快照实例版本不一致，需先完成兼容迁移验收"
			} else {
				f, err := openRecoveryCandidate(ctx, c)
				if f != nil {
					f.Close()
				}
				if err == nil {
					c.item.Status, c.item.Detail = "verified", "本机归档身份、大小与 SHA-256 核验通过"
				}
			}
		}
		if c.item.Status == "verified" {
			report.Verified++
		} else {
			report.Blocked++
		}
		report.Components = append(report.Components, c.item)
	}
	report.AllComponentsVerified = report.Blocked == 0
	return report, ctx.Err()
}

func previewSystemRecovery(ctx context.Context, in core.SystemRecoveryPreviewRequest) (core.SystemRecoveryPreview, error) {
	var empty core.SystemRecoveryPreview
	b := in.Backup
	if !core.ValidID(b.ID) || !core.ValidSystemBackupFormat(b.Format) || len(in.Passphrase) < 12 || len(in.Passphrase) > 256 {
		return empty, errors.New("恢复预览请求无效")
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	f, err := openSystemBackup(b.ID, b.Bytes, b.SHA256)
	if err != nil {
		return empty, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, systemBackupMax+1))
	if err != nil || int64(len(raw)) != b.Bytes {
		return empty, errors.New("控制面快照读取不完整")
	}
	v, err := verifySystemBundle(raw, in.Passphrase)
	if err != nil {
		return empty, errors.New("恢复密码不正确或控制面快照已损坏")
	}
	if v.manifest.Format != b.Format || v.manifest.Schema != b.Schema || v.manifest.Arch != b.Arch || len(v.manifest.Entries) != b.Files || v.manifest.CreatedAt != b.CreatedAt {
		return empty, errors.New("控制面快照清单与登记记录不匹配")
	}
	report, candidates, err := recoverySnapshotInventory(ctx, v)
	if err != nil {
		return empty, err
	}
	report.SnapshotID = b.ID
	report, err = verifyRecoveryCandidates(ctx, report, candidates)
	if err != nil {
		return empty, err
	}
	encoded, err := json.Marshal(report)
	if err != nil || len(encoded) > 900*1024 {
		return empty, errors.New("恢复预览报告超过响应上限，请使用离线恢复集合工具")
	}
	return report, nil
}
