package core

import (
	"encoding/json"
	"local/panel/internal/runtimecatalog"
	"testing"
)

func TestDatabaseBackupReplayRetainsGeneratedArchive(t *testing.T) {
	s := testStore(t)
	release, ok := runtimecatalog.Find("mysql-8.4.11")
	if !ok {
		t.Fatal("missing MySQL release")
	}
	if err := s.RecordInstallation(release, "amd64"); err != nil {
		t.Fatal(err)
	}
	readOperation := func(tt *testing.T, id string) (DatabaseOperation, string) {
		tt.Helper()
		var raw string
		if err := s.DB.QueryRow(`SELECT payload FROM mysql_jobs WHERE id=?`, id).Scan(&raw); err != nil {
			tt.Fatal(err)
		}
		var op DatabaseOperation
		if err := json.Unmarshal([]byte(raw), &op); err != nil {
			tt.Fatal(err)
		}
		return op, raw
	}
	instanceID, err := s.QueueDatabase(DatabaseOperation{Action: "create_instance", Server: DatabaseServer{Name: "backup-replay", ReleaseID: release.ID, Port: 13306}}, "instance", "admin")
	if err != nil {
		t.Fatal(err)
	}
	instance, _ := readOperation(t, instanceID)
	if err = s.FinishDatabase(instance, DatabaseResult{State: "succeeded", ServerStatus: "running"}); err != nil {
		t.Fatal(err)
	}
	databaseID, err := s.QueueDatabase(DatabaseOperation{Action: "create_database", Server: instance.Server, Database: Database{Name: "replay_data"}}, "database", "admin")
	if err != nil {
		t.Fatal(err)
	}
	database, _ := readOperation(t, databaseID)
	if err = s.FinishDatabase(database, DatabaseResult{State: "succeeded", ServerStatus: "running"}); err != nil {
		t.Fatal(err)
	}
	db, err := s.Database(database.Database.ID)
	if err != nil {
		t.Fatal(err)
	}
	request := DatabaseOperation{Action: "backup_database", Server: instance.Server, Database: db}
	job, err := s.QueueDatabase(request, "backup", "admin")
	if err != nil {
		t.Fatal(err)
	}
	queued, original := readOperation(t, job)
	if !ValidID(queued.Backup.ID) || queued.Backup.DatabaseID != db.ID || queued.Backup.ServerID != instance.Server.ID {
		t.Fatal("generated archive identity is not bound to the requested database")
	}
	assertReplay := func(tt *testing.T) {
		tt.Helper()
		again, err := s.QueueDatabase(request, "backup", "admin")
		if err != nil || again != job {
			tt.Fatalf("same backup request did not return original task: %q %v", again, err)
		}
		_, raw := readOperation(tt, job)
		var count int
		if err = s.DB.QueryRow(`SELECT count(*) FROM mysql_jobs WHERE kind='backup_database'`).Scan(&count); err != nil || count != 1 || raw != original {
			tt.Fatal("replay created work or changed immutable archive ID, timestamp, or request", count, err)
		}
	}
	t.Run("queued_request", func(t *testing.T) { assertReplay(t) })
	backup := queued.Backup
	backup.Version, backup.Bytes, backup.SHA256 = release.Version, 42, Hash("logical dump")
	if err = s.FinishDatabase(queued, DatabaseResult{State: "succeeded", Backup: backup}); err != nil {
		t.Fatal(err)
	}
	t.Run("completed_request", func(t *testing.T) { assertReplay(t) })
	for _, name := range []string{"different_database", "different_server", "different_action", "explicit_other_archive", "different_target"} {
		t.Run(name, func(t *testing.T) {
			changed := request
			switch name {
			case "different_database":
				changed.Database.ID = ID()
			case "different_server":
				changed.Server.ID = ID()
			case "different_action":
				changed.Action = "restore_database"
			case "explicit_other_archive":
				changed.Backup.ID = ID()
			case "different_target":
				changed.TargetServer.ID = ID()
			}
			if _, err := s.QueueDatabase(changed, "backup", "admin"); err == nil {
				t.Fatal("key accepted for a different request")
			}
		})
	}
	t.Run("stored_archive_foreign_ownership", func(t *testing.T) {
		foreign := queued
		foreign.Backup.DatabaseID = ID()
		raw, err := json.Marshal(foreign)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.DB.Exec(`UPDATE mysql_jobs SET payload=? WHERE id=?`, string(raw), job); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if _, err := s.DB.Exec(`UPDATE mysql_jobs SET payload=? WHERE id=?`, original, job); err != nil {
				t.Fatal(err)
			}
		}()
		if _, err := s.QueueDatabase(request, "backup", "admin"); err == nil {
			t.Fatal("foreign stored archive accepted as the original backup request")
		}
	})
	t.Run("restore_source_stays_strict", func(t *testing.T) {
		restore := request
		restore.Action, restore.Backup = "restore_database", backup
		restore.Restore = &DatabaseRestoreConfirmation{Format: 1, CurrentTargetConditions: true, PauseInstanceEvents: true}
		id, err := s.QueueDatabase(restore, "restore", "admin")
		if err != nil {
			t.Fatal(err)
		}
		again, err := s.QueueDatabase(restore, "restore", "admin")
		if err != nil || again != id {
			t.Fatal("same restore request did not return original task", err)
		}
		restore.Backup.ID = ID()
		if _, err = s.QueueDatabase(restore, "restore", "admin"); err == nil {
			t.Fatal("restore key accepted a different source archive")
		}
	})
}
