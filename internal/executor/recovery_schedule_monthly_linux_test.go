//go:build linux

package executor

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func monthlyRecoveryFixture(t *testing.T, sourceVersion, targetVersion int) ([]byte, string) {
	t.Helper()
	sourcePath := filepath.Join(t.TempDir(), "source.db")
	s, err := core.OpenStore(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	restoreRecoveryScheduleV60Fixture(t, s.DB)
	at := time.Now().UTC().Format(time.RFC3339)
	if err = core.MigrateScheduleStatistics(s.DB, at); err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec(`INSERT INTO schedules(rowid,id,name,kind,target_id,schedule_type,timezone,minute,hour,weekday,retention_count,enabled,revision,next_run_at,last_run_at,deleted_at,created_at,updated_at) VALUES(19,'original-plan','original monthly candidate','admin_script','target','daily','Asia/Shanghai',17,4,1,7,0,9,1793000000,1792000000,0,'original-created','original-updated');INSERT INTO schedule_scripts VALUES('original-plan','echo original',10);INSERT INTO schedule_runs(id,schedule_id,schedule_name,trigger,state,scheduled_for,finished_at,created_at)VALUES('original-run','original-plan','old display name','manual','succeeded',1791000000,1791000001,'original-run-created')`); err != nil {
		t.Fatal(err)
	}
	if sourceVersion == 62 {
		if err = core.MigrateMonthlySchedules(s.DB, at); err != nil {
			t.Fatal(err)
		}
		if _, err = s.DB.Exec("UPDATE schedules SET schedule_type='monthly',day_of_month=31 WHERE id='original-plan'"); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.DB.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(sourcePath)
	if err != nil {
		t.Fatal(err)
	}
	livePath := filepath.Join(t.TempDir(), "live.db")
	if err = os.WriteFile(livePath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", livePath)
	if err != nil {
		t.Fatal(err)
	}
	if sourceVersion < targetVersion {
		if err = core.MigrateMonthlySchedules(db, at); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	return raw, livePath
}

func TestRecoveryMonthlyKnown61To62AndSameVersionPreservesSnapshots(t *testing.T) {
	for _, pair := range [][2]int{{61, 61}, {61, 62}, {62, 62}} {
		t.Run(fmt.Sprintf("%d-to-%d", pair[0], pair[1]), func(t *testing.T) {
			source, path := monthlyRecoveryFixture(t, pair[0], pair[1])
			live, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			original := bytes.Clone(source)
			for range 2 {
				if err = verifyRecoveryCoreDatabase(context.Background(), source, live); err != nil {
					t.Fatal("known schedule migration rejected", err)
				}
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(live, after) || !bytes.Equal(source, original) {
				t.Fatal("comparison rewrote original snapshots", err)
			}
		})
	}
}

func TestRecoveryMonthlyRejectsChangedPlansSchemaAndReceipt(t *testing.T) {
	for _, tc := range []struct{ name, query string }{
		{"old-field", "UPDATE schedules SET hour=8 WHERE id='original-plan'"},
		{"new-day", "UPDATE schedules SET schedule_type='monthly',day_of_month=31 WHERE id='original-plan'"},
		{"child-script", "UPDATE schedule_scripts SET script='echo replaced'"},
		{"extra-column", "ALTER TABLE schedules ADD COLUMN unexpected TEXT"},
		{"removed-index", "DROP INDEX schedules_due"},
		{"changed-index", "DROP INDEX schedule_run_stats_completed;CREATE INDEX schedule_run_stats_completed ON schedule_runs(state)"},
		{"extra-trigger", "CREATE TRIGGER unexpected AFTER UPDATE ON schedules BEGIN SELECT 1; END"},
		{"unknown-receipt", "INSERT INTO schema_migrations VALUES(63,'2026-10-25T00:00:00Z')"},
		{"invalid-time", "UPDATE schema_migrations SET applied_at='invalid' WHERE version=62"},
		{"future-time", "UPDATE schema_migrations SET applied_at=strftime('%Y-%m-%dT%H:%M:%SZ','now','+1 hour') WHERE version=62"},
		{"backwards-time", "UPDATE schema_migrations SET applied_at='2000-01-01T00:00:00Z' WHERE version=62"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source, path := monthlyRecoveryFixture(t, 61, 62)
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = db.Exec(tc.query); err != nil {
				t.Fatal(err)
			}
			db.Close()
			live, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err = verifyRecoveryCoreDatabase(context.Background(), source, live); err == nil {
				t.Fatal("different configuration or schema accepted")
			}
		})
	}
}

func TestRecoveryMonthlyExistingDayChangeRejected(t *testing.T) {
	source, path := monthlyRecoveryFixture(t, 62, 62)
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("UPDATE schedules SET day_of_month=28 WHERE id='original-plan'"); err != nil {
		t.Fatal(err)
	}
	db.Close()
	live, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err = verifyRecoveryCoreDatabase(context.Background(), source, live); err == nil {
		t.Fatal("monthly day lost from stable configuration contract")
	}
}
