package core

import (
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"local/panel/internal/runtimecatalog"
)

func provenanceTestBackup() DatabaseBackup {
	return DatabaseBackup{ID: ID(), DatabaseID: ID(), ServerID: ID(), Version: "8.4.11", Bytes: 42, SHA256: Hash("archive"), CreatedAt: "2026-10-29T00:00:00Z", Provenance: &DatabaseBackupProvenance{
		Format: 1, Engine: "mysql", DatabaseName: "original_db", ServerVersion: "8.4.11",
		Tool: "mysqldump", ToolVersion: "mysqldump  Ver 8.4.11 for Linux on x86_64 (MySQL Community Server - GPL)", ToolReleaseID: "mysql-8.4.11", ToolSHA256: Hash("actual tool"),
		CharacterSet: "latin1", Collation: "latin1_swedish_ci", SQLMode: "STRICT_TRANS_TABLES,NO_ENGINE_SUBSTITUTION",
		SnapshotMode: MySQLSnapshotTransaction, BaseTables: 3, NonTransactionalTables: 1, RequiresNoDDL: true,
		RestoreScope: "same_database_exact_version", OverwritesCurrentData: true,
		StartedAt: "2026-10-29T00:00:00Z", CompletedAt: "2026-10-29T00:00:02Z",
	}}
}

func TestDatabaseBackupProvenanceClosedValidationAndValueIdentity(t *testing.T) {
	b := provenanceTestBackup()
	raw, err := DatabaseBackupProvenanceJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParseDatabaseBackupProvenance(raw, b.Version)
	copy := b
	copy.Provenance = p
	if err != nil || p == b.Provenance || !SameDatabaseBackup(b, copy) {
		t.Fatal("independent JSON read lost value identity", err)
	}
	before, _ := DatabaseBackupProvenanceDigest(b)
	copy.Provenance.CharacterSet, copy.Provenance.Collation = "utf8mb4", "utf8mb4_0900_ai_ci"
	after, _ := DatabaseBackupProvenanceDigest(copy)
	if SameDatabaseBackup(b, copy) || before == after {
		t.Fatal("changed charset did not change identity")
	}
	for name, change := range map[string]func(*DatabaseBackupProvenance){
		"future format":        func(p *DatabaseBackupProvenance) { p.Format = 2 },
		"server mismatch":      func(p *DatabaseBackupProvenance) { p.ServerVersion = "8.0.46" },
		"tool mismatch":        func(p *DatabaseBackupProvenance) { p.ToolVersion = "mysqldump Ver 8.0.46" },
		"unverifiable tool":    func(p *DatabaseBackupProvenance) { p.ToolSHA256 = "" },
		"injected charset":     func(p *DatabaseBackupProvenance) { p.CharacterSet = "latin1; DROP DATABASE victim" },
		"injected collation":   func(p *DatabaseBackupProvenance) { p.Collation = "latin1_swedish_ci`" },
		"control in tool":      func(p *DatabaseBackupProvenance) { p.ToolVersion += "\nsecret" },
		"overlarge sql mode":   func(p *DatabaseBackupProvenance) { p.SQLMode = strings.Repeat("A", 2049) },
		"unsupported mode":     func(p *DatabaseBackupProvenance) { p.SnapshotMode = "unlocked_consistent" },
		"false ddl guarantee":  func(p *DatabaseBackupProvenance) { p.RequiresNoDDL = false },
		"invalid engine count": func(p *DatabaseBackupProvenance) { p.NonTransactionalTables = 4 },
		"wrong restore scope":  func(p *DatabaseBackupProvenance) { p.RestoreScope = "any_version" },
		"hidden overwrite":     func(p *DatabaseBackupProvenance) { p.OverwritesCurrentData = false },
		"backdated completion": func(p *DatabaseBackupProvenance) { p.CompletedAt = "2026-10-28T00:00:00Z" },
	} {
		t.Run(name, func(t *testing.T) {
			v := provenanceTestBackup()
			change(v.Provenance)
			if ValidateDatabaseBackupProvenance(v) == nil {
				t.Fatal("invalid provenance accepted")
			}
		})
	}
	for _, invalid := range []string{"null", "{}", raw + raw, raw[:len(raw)-1] + `,"unpublished":true}`, strings.Repeat(" ", 8193)} {
		if _, err := ParseDatabaseBackupProvenance(invalid, b.Version); err == nil {
			t.Fatal("open/invalid manifest accepted")
		}
	}
	legacy := b
	legacy.Provenance = nil
	encoded, err := json.Marshal(legacy)
	if err != nil || strings.Contains(string(encoded), "provenance") || ValidateDatabaseBackupProvenance(legacy) != nil || SameDatabaseBackup(b, legacy) {
		t.Fatal("legacy provenance was fabricated", err)
	}
	if digest, err := DatabaseBackupProvenanceDigest(legacy); err != nil || digest != "legacy" {
		t.Fatal(digest, err)
	}
	locked := provenanceTestBackup()
	locked.Provenance.SnapshotMode = MySQLSnapshotReadLock
	locked.Provenance.RequiresNoDDL = false
	if err = ValidateDatabaseBackupProvenance(locked); err != nil {
		t.Fatal("valid locked archive rejected", err)
	}
}

func backupProvenanceLegacyDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "legacy.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	for _, q := range []string{
		"CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY,applied_at TEXT NOT NULL)",
		"INSERT INTO schema_migrations VALUES(62,'2026-10-28T00:00:00Z')",
		mysqlBackupTableV62DDL,
		"INSERT INTO mysql_backups(rowid,id,database_id,server_id,version,bytes,sha256,created_at) VALUES(27,'original','database','server','8.4.11',19,'original-sha','original-time')",
	} {
		if _, err = db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func TestDatabaseBackupProvenanceMigrationRetainsLegacyRowsAndRollsBack(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(map[bool]string{false: "upgrade-and-reopen", true: "receipt-failure"}[fail], func(t *testing.T) {
			db := backupProvenanceLegacyDB(t)
			if fail {
				if _, err := db.Exec("CREATE TRIGGER refuse_receipt BEFORE INSERT ON schema_migrations WHEN NEW.version=63 BEGIN SELECT RAISE(ABORT,'simulated receipt failure'); END"); err != nil {
					t.Fatal(err)
				}
			}
			original := monthlySQLRows(t, db, "SELECT rowid,id,database_id,server_id,version,bytes,sha256,created_at FROM mysql_backups")
			schemaBefore := monthlySQLRows(t, db, "SELECT type,name,sql FROM sqlite_master ORDER BY type,name")
			err := MigrateDatabaseBackupProvenance(db, "2026-10-29T00:00:00Z")
			if fail {
				if err == nil || schemaBefore != monthlySQLRows(t, db, "SELECT type,name,sql FROM sqlite_master ORDER BY type,name") {
					t.Fatal("failed migration left partial schema", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if original != monthlySQLRows(t, db, "SELECT rowid,id,database_id,server_id,version,bytes,sha256,created_at FROM mysql_backups") {
				t.Fatal("old archive or rowid changed")
			}
			b, err := ScanDatabaseBackup(db.QueryRow("SELECT " + DatabaseBackupColumns + " FROM mysql_backups"))
			if err != nil || b.Provenance != nil {
				t.Fatal("historical evidence invented", b, err)
			}
			if err = MigrateDatabaseBackupProvenance(db, "2026-10-30T00:00:00Z"); err != nil {
				t.Fatal(err)
			}
			var at string
			if db.QueryRow("SELECT applied_at FROM schema_migrations WHERE version=63").Scan(&at) != nil || at != "2026-10-29T00:00:00Z" {
				t.Fatal("receipt rewritten", at)
			}
		})
	}
	db := backupProvenanceLegacyDB(t)
	if _, err := db.Exec("ALTER TABLE mysql_backups ADD COLUMN unexpected TEXT"); err != nil {
		t.Fatal(err)
	}
	before := monthlySQLRows(t, db, "SELECT type,name,sql FROM sqlite_master ORDER BY type,name")
	if MigrateDatabaseBackupProvenance(db, Now()) == nil || before != monthlySQLRows(t, db, "SELECT type,name,sql FROM sqlite_master ORDER BY type,name") {
		t.Fatal("unknown schema accepted or modified")
	}
}

func TestDatabaseBackupProvenanceQueueCompletionRoundTripAndReplay(t *testing.T) {
	s := testStore(t)
	server, db := scheduleDatabaseFixture(t, s)
	request := DatabaseOperation{Action: "backup_database", Server: server, Database: db, BackupConsistency: MySQLSnapshotReadLock}
	id, err := s.QueueDatabase(request, "provenance-backup", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if again, e := s.QueueDatabase(request, "provenance-backup", "admin"); e != nil || again != id {
		t.Fatal("same request lost original job", again, e)
	}
	changed := request
	changed.BackupConsistency = MySQLSnapshotTransaction
	if _, err = s.QueueDatabase(changed, "provenance-backup", "admin"); err == nil {
		t.Fatal("different snapshot mode reused same idempotency key")
	}
	var raw string
	if s.DB.QueryRow("SELECT payload FROM mysql_jobs WHERE id=?", id).Scan(&raw) != nil {
		t.Fatal("job missing")
	}
	var op DatabaseOperation
	if json.Unmarshal([]byte(raw), &op) != nil {
		t.Fatal("job unreadable")
	}
	b := provenanceTestBackup()
	b.ID, b.DatabaseID, b.ServerID = op.Backup.ID, db.ID, server.ID
	b.Provenance.DatabaseName = db.Name
	b.Provenance.SnapshotMode = MySQLSnapshotReadLock
	b.Provenance.RequiresNoDDL = false
	result := DatabaseResult{State: "succeeded", Backup: b}
	if err = s.FinishDatabase(op, result); err != nil {
		t.Fatal(err)
	}
	stored, err := s.DatabaseBackup(b.ID)
	if err != nil || !SameDatabaseBackup(stored, b) {
		t.Fatal("stored evidence lost", err)
	}
	items, err := s.DatabaseBackups()
	if err != nil || len(items) != 1 || !SameDatabaseBackup(items[0], b) {
		t.Fatal("list lost provenance", err)
	}
	center, err := s.BackupItems()
	if err != nil || len(center) != 1 || center[0].Provenance == nil || *center[0].Provenance != *b.Provenance {
		t.Fatal("backup center lost provenance", err)
	}
	if err = s.FinishDatabase(op, result); err != nil {
		t.Fatal("same completed archive rejected", err)
	}
	result.Backup.Provenance.CharacterSet = "utf8mb4"
	result.Backup.Provenance.Collation = "utf8mb4_0900_ai_ci"
	if err = s.FinishDatabase(op, result); err == nil {
		t.Fatal("conflicting result silently replaced original evidence")
	}
	stored, err = s.DatabaseBackup(b.ID)
	if err != nil || stored.Provenance.CharacterSet != "latin1" {
		t.Fatal("conflict changed stored record", err)
	}
}

func TestMySQLBackupProvenanceBindsCompleteSecurityPatchVersion(t *testing.T) {
	const version = "8.4.13.1"
	backup := provenanceTestBackup()
	backup.Version = version
	reported := runtimecatalog.MySQLReportedVersion(version)
	backup.Provenance.ServerVersion = reported
	backup.Provenance.ToolSHA256 = runtimecatalog.MySQLNovemberPatchProgram("amd64", "mysqldump").SHA256
	backup.Provenance.ToolReleaseID = "mysql-" + version
	backup.Provenance.ToolVersion = "mysqldump  Ver " + reported + " for Linux on x86_64 (MySQL Community Server - GPL)"
	raw, err := DatabaseBackupProvenanceJSON(backup)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := ParseDatabaseBackupProvenance(raw, version)
	if err != nil || restored.ServerVersion != reported || restored.ToolReleaseID != "mysql-"+version {
		t.Fatalf("backup lost exact patch version: %+v %v", restored, err)
	}
	original := backup.Provenance.ToolVersion
	for _, mismatch := range []string{"8.4.14", "8.4.13.1", "8.4.13.10", "8.4.13-unknown"} {
		backup.Provenance.ToolVersion = strings.Replace(original, reported, mismatch, 1)
		if ValidateDatabaseBackupProvenance(backup) == nil {
			t.Fatalf("accepted an unrelated mysqldump identity: %s", mismatch)
		}
	}
	backup.Provenance.ToolVersion = original
	backup.Provenance.ToolSHA256 = Hash("another binary with the same CLI version")
	if ValidateDatabaseBackupProvenance(backup) == nil {
		t.Fatal("a non-patch tool borrowed the patch distribution identity")
	}
}
