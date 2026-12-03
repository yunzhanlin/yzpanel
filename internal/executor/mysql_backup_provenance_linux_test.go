//go:build linux

package executor

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mysqlProvenanceFixture() *core.DatabaseBackupProvenance {
	return &core.DatabaseBackupProvenance{Format: 1, Engine: "mysql", DatabaseName: "same_name", ServerVersion: "8.4.11", Tool: "mysqldump", ToolVersion: "mysqldump Ver 8.4.11 for Linux on x86_64", ToolReleaseID: "mysql-8.4.11", ToolSHA256: core.Hash("fixture-tool"), CharacterSet: "latin1", Collation: "latin1_swedish_ci", SQLMode: "STRICT_TRANS_TABLES", SnapshotMode: core.MySQLSnapshotTransaction, BaseTables: 2, NonTransactionalTables: 1, RequiresNoDDL: true, RestoreScope: "same_database_exact_version", OverwritesCurrentData: true, StartedAt: "2026-10-29T00:00:00Z", CompletedAt: "2026-10-29T00:00:01Z"}
}

func TestMySQLBackupProvenanceArchiveIdentityAndDeletionResume(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("private root-owned archive exercised on Debian12")
	}
	base := privateFixtureDir(t)
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	content := []byte("CREATE TABLE original(id INT);\n")
	b := core.DatabaseBackup{ID: core.ID(), DatabaseID: core.ID(), ServerID: core.ID(), Version: "8.4.11", Bytes: int64(len(content)), SHA256: core.Hash(string(content)), CreatedAt: core.Now(), Provenance: mysqlProvenanceFixture()}
	dir := filepath.Join(base, b.ServerID)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	meta := filepath.Join(dir, b.ID+".json")
	raw, _ := json.Marshal(b)
	if err := os.WriteFile(meta, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, b.ID+".sql"), content, 0600); err != nil {
		t.Fatal(err)
	}
	f, actual, err := openVerifiedBackup(t.Context(), base, b)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(f)
	f.Close()
	if err != nil || !bytes.Equal(got, content) || !core.SameDatabaseBackup(b, actual) || b.Provenance == actual.Provenance {
		t.Fatal("archive lost independent provenance", err)
	}
	digest, err := core.DatabaseBackupProvenanceDigest(b)
	if err != nil {
		t.Fatal(err)
	}
	if verifyMySQLProvenanceDigest(actual, digest) != nil || verifyMySQLProvenanceDigest(actual, "legacy") == nil {
		t.Fatal("new provenance stripped or changed")
	}
	wrong := b
	p := *b.Provenance
	wrong.Provenance = &p
	wrong.Provenance.CharacterSet = "utf8mb4"
	wrong.Provenance.Collation = "utf8mb4_0900_ai_ci"
	if f, _, err = openVerifiedBackup(t.Context(), base, wrong); f != nil || err == nil {
		if f != nil {
			f.Close()
		}
		t.Fatal("wrong caller provenance accepted", err)
	}
	if err = deleteVerifiedBackup(t.Context(), base, b, core.Hash("wrong provenance")); err == nil {
		t.Fatal("delete ignored provenance digest")
	}
	if _, err = os.Stat(meta); err != nil {
		t.Fatal("rejected delete removed metadata", err)
	}
	baseExpectation := b
	baseExpectation.Provenance = nil
	baseExpectation.CreatedAt = ""
	if err = deleteVerifiedBackup(t.Context(), base, baseExpectation, digest); err != nil {
		t.Fatal(err)
	}
	if err = deleteVerifiedBackup(t.Context(), base, baseExpectation, digest); err != nil {
		t.Fatal("same deletion did not resume", err)
	}
	if err = deleteVerifiedBackup(t.Context(), base, baseExpectation, "legacy"); err == nil {
		t.Fatal("completed receipt accepted different provenance")
	}
	folder, err := openPrivateBackupDirectory(base, b.ServerID)
	if err != nil {
		t.Fatal(err)
	}
	defer folder.Close()
	receipt, err := readBackupDeletionReceiptAt(folder, baseExpectation)
	if err != nil || !core.SameDatabaseBackup(receipt.Backup, b) {
		t.Fatal("cleanup receipt lost source metadata", err)
	}
}

func TestMySQLBackupProvenanceAuthenticatedRecoveryInventory(t *testing.T) {
	testMySQLBackupProvenanceRecoveryInventory(t, false)
}
func TestMySQLBackupStoredObjectsAuthenticatedRecoveryInventory(t *testing.T) {
	testMySQLBackupProvenanceRecoveryInventory(t, true)
}
func testMySQLBackupProvenanceRecoveryInventory(t *testing.T, objects bool) {
	p := mysqlProvenanceFixture()
	if objects {
		var e error
		p.StoredObjectsJSON, e = core.EncodeDatabaseBackupStoredObjects(core.DatabaseBackupStoredObjects{Format: 1, Views: 2, Routines: 2, Triggers: 1, Events: 1, Definers: []core.DatabaseBackupDefiner{{User: "bound_owner", Host: "localhost"}}})
		if e != nil {
			t.Fatal(e)
		}
	}
	raw, _ := json.Marshal(p)
	extra := "UPDATE schema_migrations SET version=63;ALTER TABLE mysql_backups ADD COLUMN provenance_json TEXT NOT NULL DEFAULT '';ALTER TABLE mariadb_schedule_backups RENAME TO mariadb_registered_backups;CREATE TABLE system_backups(id TEXT,format TEXT,bytes INTEGER,sha256 TEXT,files INTEGER,schema_version INTEGER,architecture TEXT,created_at TEXT);UPDATE mysql_backups SET version='8.4.11',provenance_json='" + strings.ReplaceAll(string(raw), "'", "''") + "' WHERE id='88888888888888888888888888888888';"
	v := recoveryTestSnapshot(t, extra)
	v.manifest.Schema = 63
	_, items, err := recoverySnapshotInventory(t.Context(), v)
	if err != nil {
		t.Fatal(err)
	}
	var found *core.DatabaseBackup
	for _, c := range items {
		if c.mysql != nil && c.mysql.ID == "88888888888888888888888888888888" {
			found = c.mysql
		}
	}
	if found == nil || found.Provenance == nil || *found.Provenance != *p {
		t.Fatal("latest authenticated inventory lost provenance")
	}
	_, history, err := recoveryScopeInventory(t.Context(), v, recoveryHistoryScope)
	if err != nil {
		t.Fatal(err)
	}
	newFound, legacyFound := false, false
	for _, c := range history {
		if c.mysql != nil {
			if c.mysql.ID == found.ID {
				newFound = core.SameDatabaseBackup(*c.mysql, *found)
			} else if c.mysql.ID == "77777777777777777777777777777777" {
				legacyFound = c.mysql.Provenance == nil
			}
		}
	}
	if !newFound || !legacyFound {
		t.Fatal("history stripped new or fabricated old provenance")
	}
	if _, err = recoverySetMembers(items); err == nil {
		t.Fatal("incomplete latest inventory accepted as a complete recovery set")
	}
	members, err := recoverySetMembers(history)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range members {
		if m.MySQL != nil && m.MySQL.ID == found.ID {
			encoded, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			var reread recoverySetMember
			if json.Unmarshal(encoded, &reread) != nil || reread.MySQL == nil || !core.SameDatabaseBackup(*reread.MySQL, *found) {
				t.Fatal("encrypted manifest projection lost provenance")
			}
		}
	}
}

func TestMySQLBackupProvenanceLegacyPendingDeletionCompatibility(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned legacy cleanup receipt exercised on Debian12")
	}
	base := privateFixtureDir(t)
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	content := []byte("legacy QA SQL\n")
	b := core.DatabaseBackup{ID: core.ID(), ServerID: core.ID(), DatabaseID: core.ID(), Version: "8.4.11", Bytes: int64(len(content)), SHA256: core.Hash(string(content)), CreatedAt: core.Now()}
	dir := filepath.Join(base, b.ServerID)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]any{b.ID + ".json": b, ".deleted-" + b.ID + ".json": backupDeletionReceipt{Backup: func() core.DatabaseBackup { v := b; v.CreatedAt = ""; return v }(), State: "pending"}} {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(dir, name), raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, b.ID+".sql"), content, 0600); err != nil {
		t.Fatal(err)
	}
	expected := b
	expected.CreatedAt = ""
	for range 2 {
		if err := deleteVerifiedBackup(t.Context(), base, expected, "legacy"); err != nil {
			t.Fatal("old pending receipt did not resume", err)
		}
	}
	raw, err := os.ReadFile(filepath.Join(dir, ".deleted-"+b.ID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var receipt backupDeletionReceipt
	if json.Unmarshal(raw, &receipt) != nil || receipt.State != "deleted" || !core.SameDatabaseBackup(receipt.Backup, expected) {
		t.Fatal("old receipt was backfilled or lost")
	}
}

func TestRecoveryMySQLBackupProvenanceKnown62To63AndExactSchema(t *testing.T) {
	path := filepath.Join(privateFixtureDir(t), "old.db")
	s, err := core.OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	restoreRecoveryBefore64Fixture(t, s.DB)
	if _, err = s.DB.Exec("ALTER TABLE mysql_backups DROP COLUMN provenance_json;DELETE FROM schema_migrations WHERE version=63"); err != nil {
		t.Fatal(err)
	}
	if err = s.DB.Close(); err != nil {
		t.Fatal(err)
	}
	source, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	livePath := filepath.Join(privateFixtureDir(t), "live.db")
	if err = os.WriteFile(livePath, source, 0600); err != nil {
		t.Fatal(err)
	}
	s, err = core.OpenStore(livePath)
	if err != nil {
		t.Fatal(err)
	}
	s.DB.Close()
	live, err := os.ReadFile(livePath)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = verifyRecoveryCoreDatabase(t.Context(), source, live); err != nil {
			t.Fatal("known additive migration rejected", err)
		}
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(source, after) {
		t.Fatal("comparison changed original snapshot", err)
	}
	db, err := sql.Open("sqlite", livePath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec("ALTER TABLE mysql_backups ADD COLUMN unreviewed TEXT"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	changed, err := os.ReadFile(livePath)
	if err != nil {
		t.Fatal(err)
	}
	if verifyRecoveryCoreDatabase(context.Background(), source, changed) == nil {
		t.Fatal("unknown recovered backup schema accepted")
	}
}

// A read-only opt-in gate against installed real MySQL servers. It probes neither
// fixture responses nor the catalog alone, and creates no archive/database/job.
func TestMySQLBackupProvenanceActualInstalledSourcesReadOnly(t *testing.T) {
	path := os.Getenv("PANEL_MYSQL_PROVENANCE_SOURCE_FILE")
	if path == "" {
		t.Skip("explicit private installed-source inventory required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var inputs []struct {
		Server   core.DatabaseServer `json:"server"`
		Database core.Database       `json:"database"`
	}
	if json.Unmarshal(raw, &inputs) != nil || len(inputs) != 2 {
		t.Fatal("exact two installed MySQL source identities required")
	}
	seen := map[string]bool{}
	for _, in := range inputs {
		if !core.ValidDatabaseServer(in.Server) || !core.ValidID(in.Database.ID) || in.Database.ServerID != in.Server.ID || !core.ValidDatabaseName(in.Database.Name) || seen[in.Server.ReleaseID] {
			t.Fatal("unbound installed source")
		}
		seen[in.Server.ReleaseID] = true
		p, err := captureMySQLBackupProvenance(t.Context(), in.Server, in.Database, core.MySQLSnapshotTransaction)
		if err != nil {
			t.Fatal(in.Server.ReleaseID, err)
		}
		t.Logf("actual source %s server=%s tool=%q SHA=%s charset=%s collation=%s tables=%d nontransactional=%d", in.Server.ReleaseID, p.ServerVersion, p.ToolVersion, p.ToolSHA256, p.CharacterSet, p.Collation, p.BaseTables, p.NonTransactionalTables)
	}
	if !seen["mysql-8.0.46"] || !seen["mysql-8.4.11"] {
		t.Fatal("original two exact versions required")
	}
}
