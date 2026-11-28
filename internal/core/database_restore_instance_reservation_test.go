package core

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWholeRestoreFailedAttentionReservesEntireInstance(t *testing.T) {
	for _, kind := range []string{"stop", "new-database", "other-backup", "as-migration-target", "same-key", "other-instance", "verified-completed"} {
		t.Run(kind, func(t *testing.T) {
			s, op := cleanupStoreFixture(t)
			if e := s.FinishDatabase(op, DatabaseResult{State: "failed", DatabaseStatus: "needs_attention", Error: "original worker interrupted"}); e != nil {
				t.Fatal(e)
			}
			d, e := s.Database(op.Database.ID)
			if e != nil || d.Status != "needs_attention" {
				t.Fatal("not reserved", d, e)
			}
			other := Database{ID: ID(), ServerID: op.Server.ID, Name: "other_business", Status: "ready", Revision: 1, CreatedAt: Now()}
			other.Username = "db_" + other.ID[:20]
			if _, e = s.DB.Exec(`INSERT INTO mysql_databases VALUES(?,?,?,?,?,?)`, other.ID, other.ServerID, other.Name, other.Username, other.Status, other.CreatedAt); e != nil {
				t.Fatal(e)
			}
			request := DatabaseOperation{Action: "stop_instance", Server: op.Server}
			switch kind {
			case "new-database":
				request.Action = "create_database"
				request.Database = Database{Name: "new_business"}
			case "other-backup":
				request.Action = "backup_database"
				request.Database = other
			case "as-migration-target":
				request.Action = "migrate_database"
				request.TargetServer = op.Server
				request.Server.ID = ID()
			case "same-key":
				request = op
				request.PreviousDatabase = nil
				request.Database = *op.PreviousDatabase
			case "other-instance":
				request.Server.ID = ID()
				request.Action = "create_database"
				request.Database = Database{Name: "new_business"}
				server := request.Server
				server.Name = "independent"
				server.Port++
				if _, e = s.DB.Exec(`INSERT INTO mysql_servers VALUES(?,?,?,?,?,?)`, server.ID, server.Name, server.ReleaseID, server.Port, server.Status, server.CreatedAt); e != nil {
					t.Fatal(e)
				}
				request.Server = server
			case "verified-completed":
				if e = s.FinishDatabase(op, cleanupResultFixture(op, "original_restored", "completed")); e != nil {
					t.Fatal(e)
				}
			}
			key := "new-key"
			if kind == "same-key" {
				key = "full-restore"
			}
			got, e := s.QueueDatabase(request, key, "admin")
			allowed := kind == "same-key" || kind == "other-instance" || kind == "verified-completed"
			if (e == nil) != allowed {
				t.Fatal(kind, e)
			}
			if !allowed && !strings.Contains(e.Error(), "源或目标实例已有进行中的任务") {
				t.Fatal("request failed for a different reason, reservation unproven", kind, e)
			}
			if kind == "same-key" && got != op.JobID {
				t.Fatal("original replaced")
			}
			var raw string
			s.DB.QueryRow(`SELECT payload FROM mysql_jobs WHERE id=?`, op.JobID).Scan(&raw)
			var saved DatabaseOperation
			if json.Unmarshal([]byte(raw), &saved) != nil || saved.JobID != op.JobID {
				t.Fatal("original payload lost")
			}
		})
	}
}
