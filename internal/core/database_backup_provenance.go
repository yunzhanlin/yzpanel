package core

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"

	"local/panel/internal/runtimecatalog"
)

const (
	MySQLSnapshotTransaction = "single_transaction"
	MySQLSnapshotReadLock    = "global_read_lock"
)

// Nil provenance means the historical archive did not record this information.
// It must never be reconstructed from the server's current configuration.
type DatabaseBackupProvenance struct {
	Format                 int    `json:"format"`
	Engine                 string `json:"engine"`
	DatabaseName           string `json:"database_name"`
	ServerVersion          string `json:"server_version"`
	Tool                   string `json:"tool"`
	ToolVersion            string `json:"tool_version"`
	ToolReleaseID          string `json:"tool_release_id"`
	ToolSHA256             string `json:"tool_sha256"`
	CharacterSet           string `json:"character_set"`
	Collation              string `json:"collation"`
	SQLMode                string `json:"sql_mode"`
	SnapshotMode           string `json:"snapshot_mode"`
	BaseTables             int64  `json:"base_tables"`
	NonTransactionalTables int64  `json:"non_transactional_tables"`
	RequiresNoDDL          bool   `json:"requires_no_ddl"`
	RestoreScope           string `json:"restore_scope"`
	OverwritesCurrentData  bool   `json:"overwrites_current_data"`
	StartedAt              string `json:"started_at"`
	CompletedAt            string `json:"completed_at"`
	// Optional canonical inventory. Empty means the older archive did not
	// record stored-object/definer requirements; do not infer them later.
	StoredObjectsJSON string `json:"stored_objects_json,omitempty"`
}

var mysqlBackupVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?$`)
var mysqlBackupToolVersion = regexp.MustCompile(`\bVer ([^ ]+)(?: |$)`)
var mysqlBackupSQLToken = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
var mysqlBackupSQLMode = regexp.MustCompile(`^[A-Z0-9_,]*$`)
var mysqlBackupSHA = regexp.MustCompile(`^[0-9a-f]{64}$`)

func ValidMySQLSnapshotMode(mode string) bool {
	return mode == "" || mode == MySQLSnapshotTransaction || mode == MySQLSnapshotReadLock
}

func NormalizeMySQLSnapshotMode(mode string) string {
	if mode == "" {
		return MySQLSnapshotTransaction
	}
	return mode
}

func ValidateDatabaseBackupProvenance(b DatabaseBackup) error {
	p := b.Provenance
	if p == nil {
		return nil
	}
	version := mysqlBackupToolVersion.FindStringSubmatch(p.ToolVersion)
	reported := runtimecatalog.MySQLReportedVersion(b.Version)
	if p.Format != 1 || p.Engine != "mysql" || !ValidDatabaseName(p.DatabaseName) ||
		!mysqlBackupVersion.MatchString(b.Version) || p.ServerVersion != reported ||
		p.Tool != "mysqldump" || p.ToolReleaseID != "mysql-"+b.Version ||
		len(p.ToolVersion) > 256 || len(version) != 2 || version[1] != reported ||
		!mysqlBackupSHA.MatchString(p.ToolSHA256) ||
		!mysqlBackupSQLToken.MatchString(p.CharacterSet) || !mysqlBackupSQLToken.MatchString(p.Collation) ||
		len(p.SQLMode) > 2048 || !mysqlBackupSQLMode.MatchString(p.SQLMode) ||
		p.SnapshotMode == "" || !ValidMySQLSnapshotMode(p.SnapshotMode) ||
		p.BaseTables < 0 || p.BaseTables > 1000000 || p.NonTransactionalTables < 0 || p.NonTransactionalTables > p.BaseTables ||
		p.RequiresNoDDL != (p.SnapshotMode == MySQLSnapshotTransaction) ||
		p.RestoreScope != "same_database_exact_version" || !p.OverwritesCurrentData {
		return errors.New("MySQL 备份来源信息或恢复条件无效")
	}
	if b.Version == runtimecatalog.MySQLNovemberPatchVersion &&
		p.ToolSHA256 != runtimecatalog.MySQLNovemberPatchProgram("arm64", "mysqldump").SHA256 &&
		p.ToolSHA256 != runtimecatalog.MySQLNovemberPatchProgram("amd64", "mysqldump").SHA256 {
		return errors.New("MySQL 安全补丁备份工具摘要与签名归档不符")
	}
	for _, c := range p.ToolVersion {
		if c < 32 || c > 126 {
			return errors.New("MySQL 备份工具版本含无效字符")
		}
	}
	start, err := time.Parse(time.RFC3339, p.StartedAt)
	end, endErr := time.Parse(time.RFC3339, p.CompletedAt)
	if err != nil || endErr != nil || end.Before(start) {
		return errors.New("MySQL 备份来源时间无效")
	}
	if _, err := ParseDatabaseBackupStoredObjects(p.StoredObjectsJSON); err != nil {
		return err
	}
	if raw, err := json.Marshal(p); err != nil || len(raw) > 8192 {
		return errors.New("MySQL 备份来源清单超过8192字节")
	}
	return nil
}

// Compare values, not pointer identity, across independent JSON reads.
func SameDatabaseBackup(a, b DatabaseBackup) bool {
	ap, bp := a.Provenance, b.Provenance
	a.Provenance, b.Provenance = nil, nil
	if a != b || (ap == nil) != (bp == nil) {
		return false
	}
	return ap == nil || *ap == *bp
}

func DatabaseBackupProvenanceJSON(b DatabaseBackup) (string, error) {
	if err := ValidateDatabaseBackupProvenance(b); err != nil {
		return "", err
	}
	if b.Provenance == nil {
		return "", nil
	}
	raw, err := json.Marshal(b.Provenance)
	return string(raw), err
}

func DatabaseBackupProvenanceDigest(b DatabaseBackup) (string, error) {
	raw, err := DatabaseBackupProvenanceJSON(b)
	if err != nil {
		return "", err
	}
	if raw == "" {
		return "legacy", nil
	}
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:]), nil
}

// Export/recovery readers use the same closed parser as live SQLite rows.
func ParseDatabaseBackupProvenance(raw, version string) (*DatabaseBackupProvenance, error) {
	if raw == "" {
		return nil, nil
	}
	if len(raw) > 8192 {
		return nil, errors.New("MySQL 备份来源清单过大")
	}
	var p DatabaseBackupProvenance
	d := json.NewDecoder(strings.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return nil, err
	}
	if d.Decode(new(any)) != io.EOF {
		return nil, errors.New("MySQL 备份来源清单含额外内容")
	}
	if err := ValidateDatabaseBackupProvenance(DatabaseBackup{Version: version, Provenance: &p}); err != nil {
		return nil, err
	}
	return &p, nil
}

const DatabaseBackupColumns = "id,database_id,server_id,version,bytes,sha256,created_at,provenance_json"

func ScanDatabaseBackup(row interface{ Scan(...any) error }) (DatabaseBackup, error) {
	var b DatabaseBackup
	var raw string
	err := row.Scan(&b.ID, &b.DatabaseID, &b.ServerID, &b.Version, &b.Bytes, &b.SHA256, &b.CreatedAt, &raw)
	if err == nil {
		b.Provenance, err = ParseDatabaseBackupProvenance(raw, b.Version)
	}
	return b, err
}

const mysqlBackupTableV62DDL = `CREATE TABLE mysql_backups(id TEXT PRIMARY KEY,database_id TEXT NOT NULL REFERENCES mysql_databases(id),server_id TEXT NOT NULL REFERENCES mysql_servers(id),version TEXT NOT NULL,bytes INTEGER NOT NULL,sha256 TEXT NOT NULL,created_at TEXT NOT NULL)`
const mysqlBackupProvenanceColumnDDL = `provenance_json TEXT NOT NULL DEFAULT '' CHECK(length(provenance_json)<=8192 AND (provenance_json='' OR json_valid(provenance_json)))`

// Additive and transactional: no archive, historical row or rowid is rewritten.
// Recovery projects this exact migration on private copies only.
func MigrateDatabaseBackupProvenance(db *sql.DB, appliedAt string) error {
	if _, err := time.Parse(time.RFC3339, appliedAt); err != nil {
		return err
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var applied, prior int
	if err = tx.QueryRow("SELECT count(*) FROM schema_migrations WHERE version=63").Scan(&applied); err != nil {
		return err
	}
	if applied != 0 {
		return nil
	}
	if err = tx.QueryRow("SELECT count(*) FROM schema_migrations WHERE version=62").Scan(&prior); err != nil || prior != 1 {
		return errors.New("backup provenance migration requires schema62")
	}
	var ddl string
	if err = tx.QueryRow("SELECT sql FROM sqlite_master WHERE type='table' AND name='mysql_backups'").Scan(&ddl); err != nil {
		return err
	}
	if ddl != mysqlBackupTableV62DDL {
		return errors.New("unrecognized MySQL backup schema; original table preserved")
	}
	if _, err = tx.Exec("ALTER TABLE mysql_backups ADD COLUMN " + mysqlBackupProvenanceColumnDDL); err != nil {
		return err
	}
	if _, err = tx.Exec("INSERT INTO schema_migrations VALUES(63,?)", appliedAt); err != nil {
		return err
	}
	return tx.Commit()
}
