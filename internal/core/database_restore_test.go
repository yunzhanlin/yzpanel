package core

import (
	"context"
	"encoding/json"
	"local/panel/internal/runtimecatalog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func restoreStoreFixture(t *testing.T) (*Store, DatabaseOperation) {
	t.Helper()
	s := testStore(t)
	r, _ := runtimecatalog.Find("mysql-8.4.11")
	if e := s.RecordInstallation(r, "amd64"); e != nil {
		t.Fatal(e)
	}
	server := DatabaseServer{ID: ID(), Name: "restore-guard", ReleaseID: r.ID, Port: 13306, Status: "running", CreatedAt: Now()}
	if _, e := s.DB.Exec(`INSERT INTO mysql_servers VALUES(?,?,?,?,?,?)`, server.ID, server.Name, server.ReleaseID, server.Port, server.Status, server.CreatedAt); e != nil {
		t.Fatal(e)
	}
	d := Database{ID: ID(), ServerID: server.ID, Name: "restore_fixture", Status: "ready", CreatedAt: Now(), Revision: 1}
	d.Username = "db_" + d.ID[:20]
	if _, e := s.DB.Exec(`INSERT INTO mysql_databases VALUES(?,?,?,?,?,?)`, d.ID, d.ServerID, d.Name, d.Username, d.Status, d.CreatedAt); e != nil {
		t.Fatal(e)
	}
	b := DatabaseBackup{ID: ID(), DatabaseID: d.ID, ServerID: server.ID, Version: r.Version, Bytes: 42, SHA256: Hash("retained SQL"), CreatedAt: Now()}
	if _, e := s.DB.Exec(`INSERT INTO mysql_backups(`+DatabaseBackupColumns+`) VALUES(?,?,?,?,?,?,?,?)`, b.ID, b.DatabaseID, b.ServerID, b.Version, b.Bytes, b.SHA256, b.CreatedAt, ""); e != nil {
		t.Fatal(e)
	}
	return s, DatabaseOperation{Action: "restore_database", Server: server, Database: d, Backup: b, Restore: &DatabaseRestoreConfirmation{Format: 1, CurrentTargetConditions: true, PauseInstanceEvents: true}}
}

func TestDatabaseRestoreOriginalProtocolAndDurableDelivery(t *testing.T) {
	for _, outcome := range []string{"succeeded", "rolled_back", "maintenance", "independent_recovery"} {
		t.Run(outcome, func(t *testing.T) {
			s, request := restoreStoreFixture(t)
			job, e := s.QueueDatabase(request, "restore", "admin")
			if e != nil {
				t.Fatal(e)
			}
			var raw string
			if e = s.DB.QueryRow(`SELECT payload FROM mysql_jobs WHERE id=?`, job).Scan(&raw); e != nil {
				t.Fatal(e)
			}
			var op DatabaseOperation
			if json.Unmarshal([]byte(raw), &op) != nil {
				t.Fatal("payload")
			}
			if op.Action != "restore_database" || op.Import != nil || op.PreviousDatabase == nil || op.Database.Revision != 2 || op.Database.LastJobID != job || op.Restore == nil || *op.Restore != *request.Restore || !SameDatabaseBackup(op.Backup, request.Backup) {
				t.Fatal("restore became another action or lost binding")
			}
			current, _ := s.Database(request.Database.ID)
			if current.Status != "updating" || current.Revision != 1 {
				t.Fatal("target reservation")
			}
			if again, e := s.QueueDatabase(request, "restore", "admin"); e != nil || again != job {
				t.Fatal("queued replay", e)
			}
			if _, e = s.QueueDatabase(request, "second-key", "admin"); e == nil {
				t.Fatal("parallel target reuse")
			}
			result := DatabaseResult{State: "failed", DatabaseStatus: "ready"}
			if outcome == "succeeded" {
				result.State = "succeeded"
			}
			if outcome == "maintenance" || outcome == "independent_recovery" {
				result.DatabaseStatus = "needs_attention"
			}
			if e = s.FinishDatabase(op, result); e != nil {
				t.Fatal(e)
			}
			current, _ = s.Database(op.Database.ID)
			rev := int64(1)
			if outcome == "succeeded" {
				rev = 2
			}
			if current.Revision != rev || current.Status != result.DatabaseStatus {
				t.Fatal("data decision not reflected", current)
			}
			if outcome == "maintenance" || outcome == "independent_recovery" {
				if e = s.FinishDatabase(op, DatabaseResult{State: "failed", DatabaseStatus: "ready"}); e != nil {
					t.Fatal(e)
				}
			}
			if e = s.RetryDatabase(job, "admin"); e == nil {
				t.Fatal("delivered/restored task replayed")
			}
			if again, e := s.QueueDatabase(request, "restore", "admin"); e != nil || again != job {
				t.Fatal("terminal original replay", e)
			}
			for _, change := range []string{"archive", "revision", "confirmation"} {
				bad := request
				c := *request.Restore
				bad.Restore = &c
				switch change {
				case "archive":
					bad.Backup.SHA256 = Hash("other")
				case "revision":
					bad.Database.Revision++
				case "confirmation":
					bad.Restore.PauseInstanceEvents = false
				}
				if _, e = s.QueueDatabase(bad, "restore", "admin"); e == nil {
					t.Fatal("changed original request accepted", change)
				}
			}
			if outcome == "independent_recovery" {
				current, _ = s.Database(op.Database.ID)
				next := request
				next.Database = current
				nextID, e := s.QueueDatabase(next, "next-restore", "admin")
				if e != nil {
					t.Fatal(e)
				}
				if e = s.FinishDatabase(op, DatabaseResult{State: "failed", DatabaseStatus: "ready"}); e != nil {
					t.Fatal(e)
				}
				current, _ = s.Database(op.Database.ID)
				if current.Status != "updating" {
					t.Fatal("old result reopened later task", nextID)
				}
			}
		})
	}
}

func TestDatabaseRestoreRequiresExplicitConditionsAndCanonicalArchive(t *testing.T) {
	for _, bad := range []string{"missing-confirmation", "missing-pause", "missing-current", "wrong-revision", "wrong-digest", "foreign-archive", "wrong-version"} {
		t.Run(bad, func(t *testing.T) {
			s, op := restoreStoreFixture(t)
			switch bad {
			case "missing-confirmation":
				op.Restore = nil
			case "missing-pause":
				op.Restore.PauseInstanceEvents = false
			case "missing-current":
				op.Restore.CurrentTargetConditions = false
			case "wrong-revision":
				op.Database.Revision++
			case "wrong-digest":
				op.Backup.SHA256 = Hash("wrong")
			case "foreign-archive":
				op.Backup.DatabaseID = ID()
			case "wrong-version":
				s.DB.Exec(`UPDATE mysql_backups SET version='8.0.46' WHERE id=?`, op.Backup.ID)
			}
			if _, e := s.QueueDatabase(op, "bad", "admin"); e == nil {
				t.Fatal("invalid restore queued")
			}
			current, _ := s.Database(op.Database.ID)
			if current.Status != "ready" || current.Revision != 1 {
				t.Fatal("failed admission changed reservation")
			}
		})
	}
}

func TestDatabaseRestoreObserveOriginalAfterDroppedPostReply(t *testing.T) {
	for _, mode := range []string{"existing", "dropped-post", "corrupt-get", "bare-post"} {
		t.Run(mode, func(t *testing.T) {
			var mu sync.Mutex
			gets, posts := 0, 0
			stored := mode == "existing"
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				if r.Method == "GET" {
					gets++
					if mode == "corrupt-get" {
						w.WriteHeader(409)
						w.Write([]byte(`{"error":"damaged"}`))
						return
					}
					if !stored {
						w.WriteHeader(404)
						w.Write([]byte(`{"error":"missing"}`))
						return
					}
					w.Write([]byte(`{"state":"running"}`))
					return
				}
				posts++
				if mode == "bare-post" {
					w.Write([]byte(`{}`))
					return
				}
				stored = true
				conn, _, e := w.(http.Hijacker).Hijack()
				if e != nil {
					t.Error(e)
					return
				}
				conn.Close()
			})
			ts := httptest.NewServer(handler)
			defer ts.Close()
			client := &ExecutorClient{Client: &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", strings.TrimPrefix(ts.URL, "http://"))
			}}}}
			op := DatabaseOperation{JobID: ID(), Action: "restore_database"}
			var result DatabaseResult
			err := observeOrSubmitDatabaseRestore(t.Context(), client, op, &result)
			mu.Lock()
			defer mu.Unlock()
			if mode == "existing" {
				if err != nil || posts != 0 || gets != 1 {
					t.Fatal("existing attempt resubmitted", err, posts, gets)
				}
			} else if mode == "dropped-post" {
				if err != nil || posts != 1 || gets != 2 || result.State != "running" {
					t.Fatal("lost reply duplicated or not observed", err, posts, gets)
				}
			} else if err == nil || posts > 1 || mode == "corrupt-get" && posts != 0 {
				t.Fatal("bare/unknown state accepted or resubmitted", err, posts, gets)
			}
		})
	}
}
