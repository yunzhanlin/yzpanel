package core

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func monthlyLegacyDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "legacy.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { db.Close() })
	for _, q := range []string{
		"PRAGMA foreign_keys=ON",
		"CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY,applied_at TEXT NOT NULL)",
		"INSERT INTO schema_migrations VALUES(61,'2026-10-24T00:00:00Z')",
		scheduleTableV61DDL, scheduleIndexes[0], scheduleIndexes[1],
		"INSERT INTO schedules(rowid,id,name,kind,target_id,schedule_type,timezone,minute,hour,weekday,retention_count,enabled,revision,next_run_at,last_run_at,deleted_at,created_at,updated_at) VALUES(7,'live','original','admin_script','target','daily','Asia/Shanghai',17,4,1,7,1,9,1793000000,1792000000,0,'original-created','original-updated'),(29,'deleted','archived','site_backup','site','weekly','UTC',19,5,2,3,0,12,1794000000,1791000000,1791500000,'old-created','old-updated')",
		"CREATE TABLE preserved_child(schedule_id TEXT PRIMARY KEY REFERENCES schedules(id) ON DELETE CASCADE,body TEXT NOT NULL)",
		"INSERT INTO preserved_child VALUES('live','original script and run identity'),('deleted','archived reference')",
	} {
		if _, err = db.Exec(q); err != nil {
			t.Fatal(err, q)
		}
	}
	return db
}

func monthlySQLRows(t *testing.T, db *sql.DB, query string) string {
	t.Helper()
	rows, err := db.Query(query)
	if err != nil {
		t.Fatal(err, query)
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	data := [][]any{}
	for rows.Next() {
		v, refs := make([]any, len(cols)), make([]any, len(cols))
		for i := range v {
			refs[i] = &v[i]
		}
		if err = rows.Scan(refs...); err != nil {
			t.Fatal(err)
		}
		data = append(data, v)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(struct {
		Columns []string
		Rows    [][]any
	}{cols, data})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestMonthlyMigrationPreservesRowsReferencesAndFKPolicy(t *testing.T) {
	db := monthlyLegacyDB(t)
	old := monthlySQLRows(t, db, "SELECT rowid,"+scheduleV61Columns+" FROM schedules ORDER BY rowid")
	child := monthlySQLRows(t, db, "SELECT * FROM preserved_child ORDER BY rowid")
	for range 2 {
		if err := MigrateMonthlySchedules(db, "2026-10-25T00:00:00Z"); err != nil {
			t.Fatal(err)
		}
	}
	if old != monthlySQLRows(t, db, "SELECT rowid,"+scheduleV61Columns+" FROM schedules ORDER BY rowid") || child != monthlySQLRows(t, db, "SELECT * FROM preserved_child ORDER BY rowid") {
		t.Fatal("migration changed old rowid, original fields or FK children")
	}
	var enabled, version, zeroDays int
	if db.QueryRow("PRAGMA foreign_keys").Scan(&enabled) != nil || enabled != 1 {
		t.Fatal("FK enforcement was not restored")
	}
	if db.QueryRow("SELECT max(version) FROM schema_migrations").Scan(&version) != nil || version != 62 || db.QueryRow("SELECT count(*) FROM schedules WHERE day_of_month=0").Scan(&zeroDays) != nil || zeroDays != 2 {
		t.Fatal("new schema or neutral old cadence days missing")
	}
	if _, err := db.Exec("INSERT INTO preserved_child VALUES('nonexistent','must reject')"); err == nil {
		t.Fatal("post-migration foreign key enforcement is ineffective")
	}
	if _, err := db.Exec("UPDATE schedules SET schedule_type='monthly',day_of_month=31 WHERE id='live'"); err != nil {
		t.Fatal("new monthly constraint absent", err)
	}
	if _, err := db.Exec("UPDATE schedules SET day_of_month=0 WHERE id='live'"); err == nil {
		t.Fatal("zero monthly day accepted by SQLite")
	}
}

func TestMonthlyMigrationRejectsDriftAndRollsBackLateFailure(t *testing.T) {
	for _, tc := range []struct{ name, setup string }{
		{"extra-column", "ALTER TABLE schedules ADD COLUMN unexpected TEXT"},
		{"custom-index", "CREATE INDEX custom_schedule ON schedules(hour)"},
		{"custom-trigger", "CREATE TRIGGER custom_schedule AFTER UPDATE ON schedules BEGIN SELECT 1; END"},
		{"custom-view", "CREATE VIEW custom_schedule AS SELECT name FROM schedules"},
		{"changed-due-index", "DROP INDEX schedules_due;CREATE INDEX schedules_due ON schedules(hour)"},
		{"late-migration-record-failure", "CREATE TRIGGER reject_monthly BEFORE INSERT ON schema_migrations WHEN NEW.version=62 BEGIN SELECT RAISE(ABORT,'forced migration failure');END"},
		{"old-foreign-key-violation", "PRAGMA foreign_keys=OFF;INSERT INTO preserved_child VALUES('orphan','original invalid evidence');PRAGMA foreign_keys=ON"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := monthlyLegacyDB(t)
			if _, err := db.Exec(tc.setup); err != nil {
				t.Fatal(err)
			}
			queries := []string{"SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name", "SELECT rowid,* FROM schedules ORDER BY rowid", "SELECT rowid,* FROM preserved_child ORDER BY rowid", "SELECT * FROM schema_migrations ORDER BY version"}
			before := []string{}
			for _, query := range queries {
				before = append(before, monthlySQLRows(t, db, query))
			}
			if err := MigrateMonthlySchedules(db, "2026-10-25T00:00:00Z"); err == nil {
				t.Fatal("unsafe schema or injected failure accepted")
			}
			for i, query := range queries {
				if before[i] != monthlySQLRows(t, db, query) {
					t.Fatal("failed migration changed original evidence", query)
				}
			}
			var fk int
			if db.QueryRow("PRAGMA foreign_keys").Scan(&fk) != nil || fk != 1 {
				t.Fatal("failed migration leaked disabled FK policy")
			}
		})
	}
}

func TestMonthlyMigrationActualSchema61Snapshot(t *testing.T) {
	source := os.Getenv("PANEL_MONTHLY_MIGRATION_SNAPSHOT")
	if source == "" {
		t.Skip("requires explicitly provided private atomic schema61 snapshot")
	}
	raw, err := os.ReadFile(source)
	if err != nil || len(raw) == 0 || len(raw) > 512<<20 {
		t.Fatal("private snapshot unavailable or too large", err)
	}
	path := filepath.Join(t.TempDir(), "panel.db")
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	var version int
	if err = db.QueryRow("SELECT max(version) FROM schema_migrations").Scan(&version); err != nil || version != 61 {
		t.Fatal("requires original schema61 snapshot", version, err)
	}
	rows, err := db.Query("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name!='schema_migrations' ORDER BY name")
	if err != nil {
		t.Fatal(err)
	}
	names := []string{}
	for rows.Next() {
		var name string
		if err = rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	if err = rows.Err(); err != nil {
		t.Fatal(err)
	}
	rows.Close()
	queries, before := map[string]string{}, map[string]string{}
	for _, name := range names {
		quoted := `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
		query := "SELECT rowid,* FROM " + quoted + " ORDER BY rowid"
		if name == "schedules" {
			query = "SELECT rowid," + scheduleV61Columns + " FROM schedules ORDER BY rowid"
		}
		if name == "mysql_backups" {
			query = "SELECT rowid,id,database_id,server_id,version,bytes,sha256,created_at FROM mysql_backups ORDER BY rowid"
		}
		queries[name], before[name] = query, monthlySQLRows(t, db, query)
	}
	db.Close()
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	after := map[string]string{}
	for name, query := range queries {
		after[name] = monthlySQLRows(t, s.DB, query)
	}
	if !reflect.DeepEqual(before, after) {
		for name := range before {
			if before[name] != after[name] {
				t.Error("original table changed", name)
			}
		}
	}
	if s.DB.QueryRow("SELECT max(version) FROM schema_migrations").Scan(&version) != nil || version != 65 {
		t.Fatal("known schema62 through65 migrations not applied")
	}
	original, err := os.ReadFile(source)
	if err != nil || string(original) != string(raw) {
		t.Fatal("original authenticated snapshot changed", err)
	}
	t.Logf("schema61-to62 preserved all %d original tables, rowids and private snapshot bytes", len(names))
}
