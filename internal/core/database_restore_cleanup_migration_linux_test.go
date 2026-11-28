//go:build linux

package core

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Uses an explicitly supplied atomic copy, never the installed panel database.
// The report contains digests and counts only; credentials and table bodies
// stay inside the private Debian test directory.
func TestDatabaseRestoreCleanupActualSchema63Copy(t *testing.T) {
	source, expected := os.Getenv("PANEL_RESTORE_CLEANUP_MIGRATION_SNAPSHOT"), os.Getenv("PANEL_RESTORE_CLEANUP_MIGRATION_SHA256")
	if source == "" || expected == "" {
		t.Skip("requires an explicit immutable schema63 snapshot and SHA256")
	}
	if os.Geteuid() != 0 || !mysqlBackupSHA.MatchString(expected) {
		t.Fatal("requires root Debian fixture and exact snapshot digest")
	}
	info, e := os.Lstat(source)
	if e != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > 512<<20 {
		t.Fatal("unsafe or unbounded snapshot", e)
	}
	raw, e := os.ReadFile(source)
	if e != nil {
		t.Fatal(e)
	}
	digest := func(b []byte) string { d := sha256.Sum256(b); return hex.EncodeToString(d[:]) }
	if digest(raw) != expected {
		t.Fatal("original snapshot digest differs")
	}
	path := filepath.Join(t.TempDir(), "candidate.db")
	if e = os.WriteFile(path, raw, 0600); e != nil {
		t.Fatal(e)
	}
	raw = nil
	db, e := sql.Open("sqlite", path)
	if e != nil {
		t.Fatal(e)
	}
	db.SetMaxOpenConns(1)
	var version int
	if e = db.QueryRow("SELECT max(version) FROM schema_migrations").Scan(&version); e != nil || version != 63 {
		t.Fatal("requires actual schema63 copy", version, e)
	}
	rows, e := db.Query("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
	if e != nil {
		t.Fatal(e)
	}
	names := []string{}
	for rows.Next() {
		var name string
		if e = rows.Scan(&name); e != nil {
			t.Fatal(e)
		}
		names = append(names, name)
	}
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	rows.Close()
	if len(names) != 92 {
		t.Fatal("different original table inventory", len(names))
	}
	before := map[string]string{}
	query := func(name string) string {
		q := `SELECT rowid,* FROM "` + strings.ReplaceAll(name, `"`, `""`) + `"`
		if name == "schema_migrations" {
			q += " WHERE version<=63"
		}
		return q + " ORDER BY rowid"
	}
	for _, name := range names {
		before[name] = Hash(monthlySQLRows(t, db, query(name)))
	}
	oldSchema := Hash(monthlySQLRows(t, db, "SELECT type,name,tbl_name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' AND name!='one_active_mysql_job' ORDER BY type,name"))
	if e = db.Close(); e != nil {
		t.Fatal(e)
	}
	s, e := OpenStore(path)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { s.DB.Close() }()
	for _, name := range names {
		if before[name] != Hash(monthlySQLRows(t, s.DB, query(name))) {
			t.Fatal("original rowid or body changed", name)
		}
	}
	if oldSchema != Hash(monthlySQLRows(t, s.DB, "SELECT type,name,tbl_name,sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' AND name NOT IN ('one_active_mysql_job','mysql_restore_cleanup','mysql_restore_no_work','mysql_restore_recovery_requests','one_pending_mysql_restore_recovery') ORDER BY type,name")) {
		t.Fatal("unrelated original schema changed")
	}
	var count, noWorkCount, total int
	var check, index string
	if s.DB.QueryRow("SELECT max(version) FROM schema_migrations").Scan(&version) != nil || version != 66 || s.DB.QueryRow("SELECT count(*) FROM mysql_restore_cleanup").Scan(&count) != nil || count != 0 || s.DB.QueryRow("SELECT count(*) FROM mysql_restore_no_work").Scan(&noWorkCount) != nil || noWorkCount != 0 || s.DB.QueryRow("SELECT count(*) FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").Scan(&total) != nil || total != 95 {
		t.Fatal("wrong copied migration result", version, count, total)
	}
	if s.DB.QueryRow("PRAGMA integrity_check").Scan(&check) != nil || check != "ok" || s.DB.QueryRow("SELECT sql FROM sqlite_master WHERE name='one_active_mysql_job'").Scan(&index) != nil || !strings.Contains(index, "'cleanup_pending'") {
		t.Fatal("copied SQLite integrity or reservation index failed")
	}
	first := monthlySQLRows(t, s.DB, "SELECT * FROM schema_migrations ORDER BY version")
	if e = s.DB.Close(); e != nil {
		t.Fatal(e)
	}
	s, e = OpenStore(path)
	if e != nil {
		t.Fatal(e)
	}
	if first != monthlySQLRows(t, s.DB, "SELECT * FROM schema_migrations ORDER BY version") {
		t.Fatal("reopen refreshed original migration history")
	}
	for _, name := range names {
		if before[name] != Hash(monthlySQLRows(t, s.DB, query(name))) {
			t.Fatal("second open rewrote original data", name)
		}
	}
	afterSource, e := os.ReadFile(source)
	if e != nil || digest(afterSource) != expected {
		t.Fatal("original immutable snapshot was changed", e)
	}
	report := map[string]any{"passed": true, "source_SHA256": expected, "source_schema": 63, "private_copy_schema": version, "original_tables": len(names), "private_copy_tables": total, "original_rowid_and_body_SHA256": before, "original_schema_SHA256_except_reservation_index": oldSchema, "new_receipts": count, "new_no_work_receipts": noWorkCount, "reopen_history_unchanged": true, "source_bytes_unchanged": true, "installed_database_changed": false}
	if output := os.Getenv("PANEL_RESTORE_CLEANUP_MIGRATION_REPORT"); output != "" {
		b, _ := json.MarshalIndent(report, "", "  ")
		f, e := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			t.Fatal(e)
		}
		_, e = f.Write(append(b, '\n'))
		closeErr := f.Close()
		if e != nil || closeErr != nil {
			t.Fatal(e, closeErr)
		}
	}
}
