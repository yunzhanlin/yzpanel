package core

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func cleanupStoreFixture(t *testing.T) (*Store, DatabaseOperation) {
	t.Helper()
	s, request := restoreStoreFixture(t)
	request.Restore.Format = 2
	request.Restore.DisconnectInstanceClients = true
	request.Restore.LockInstanceAccounts = true
	id, e := s.QueueDatabase(request, "full-restore", "admin")
	if e != nil {
		t.Fatal(e)
	}
	var raw string
	if e = s.DB.QueryRow(`SELECT payload FROM mysql_jobs WHERE id=?`, id).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	var op DatabaseOperation
	if json.Unmarshal([]byte(raw), &op) != nil {
		t.Fatal("original payload")
	}
	return s, op
}

func cleanupResultFixture(op DatabaseOperation, outcome, state string) DatabaseResult {
	revision := op.PreviousDatabase.Revision
	if outcome == "committed" {
		revision = op.Database.Revision
	}
	c := &DatabaseRestoreCleanup{Format: 1, JobID: op.JobID, ReceiptBinding: Hash("original data/access closure"), DataBinding: Hash("closed original journal and database"), AdministratorBinding: Hash("original administrator"), MaintenanceBinding: Hash("original released guard"), Outcome: outcome, Revision: revision, State: state, WorkerState: "not_dispatched"}
	before := op.Backup
	before.ID = op.JobID
	before.SHA256 = Hash("original before archive")
	r := DatabaseResult{RestoreCleanup: c, State: DatabaseRestoreCleanupPending, DatabaseStatus: DatabaseRestoreCleanupPending, Error: "cleanup pending", Backup: before}
	if state == "completed" {
		c.WorkerState = "completed"
		r.DatabaseStatus = "ready"
		r.State = "failed"
		r.Error = "original data restored"
		if outcome == "committed" {
			r.State, r.Error = "succeeded", ""
		}
	}
	return r
}

func TestDatabaseRestoreCleanupConfirmationIsSeparate(t *testing.T) {
	for _, kind := range []string{"legacy", "whole", "legacy-clients", "legacy-accounts", "missing-clients", "missing-accounts", "missing-events", "future"} {
		t.Run(kind, func(t *testing.T) {
			_, op := restoreStoreFixture(t)
			c := *op.Restore
			switch kind {
			case "whole":
				c.Format = 2
				c.DisconnectInstanceClients, c.LockInstanceAccounts = true, true
			case "legacy-clients":
				c.DisconnectInstanceClients = true
			case "legacy-accounts":
				c.LockInstanceAccounts = true
			case "missing-clients":
				c.Format = 2
				c.LockInstanceAccounts = true
			case "missing-accounts":
				c.Format = 2
				c.DisconnectInstanceClients = true
			case "missing-events":
				c.Format = 2
				c.DisconnectInstanceClients, c.LockInstanceAccounts = true, true
				c.PauseInstanceEvents = false
			case "future":
				c.Format = 3
			}
			e := ValidateDatabaseRestoreConfirmation(op.Backup, &c)
			if (e == nil) != (kind == "legacy" || kind == "whole") {
				t.Fatal(kind, e)
			}
		})
	}
}

func TestDatabaseRestoreCleanupAtomicPendingAndFinal(t *testing.T) {
	for _, outcome := range []string{"committed", "original_restored", "original_preserved"} {
		t.Run(outcome, func(t *testing.T) {
			s, op := cleanupStoreFixture(t)
			pending := cleanupResultFixture(op, outcome, "pending")
			if e := s.FinishDatabase(op, pending); e != nil {
				t.Fatal(e)
			}
			db, _ := s.Database(op.Database.ID)
			if db.Status != DatabaseRestoreCleanupPending || db.Revision != pending.RestoreCleanup.Revision {
				t.Fatal("pending falsely ready or revision not delivered", db)
			}
			var state string
			s.DB.QueryRow(`SELECT state FROM mysql_jobs WHERE id=?`, op.JobID).Scan(&state)
			if state != DatabaseRestoreCleanupPending {
				t.Fatal(state)
			}
			request := op
			request.PreviousDatabase = nil
			request.Database = db
			request.JobID = ""
			if _, e := s.QueueDatabase(request, "parallel", "admin"); e == nil {
				t.Fatal("pending original instance not reserved")
			}
			if _, e := s.DB.Exec(`CREATE TRIGGER no_duplicate_job BEFORE UPDATE ON mysql_jobs BEGIN SELECT RAISE(ABORT,'duplicate observation');END;CREATE TRIGGER no_duplicate_receipt BEFORE UPDATE ON mysql_restore_cleanup BEGIN SELECT RAISE(ABORT,'duplicate observation');END`); e != nil {
				t.Fatal(e)
			}
			if e := s.FinishDatabase(op, pending); e != nil {
				t.Fatal("same pending observation wrote SQL", e)
			}
			s.DB.Exec(`DROP TRIGGER no_duplicate_job;DROP TRIGGER no_duplicate_receipt`)
			done := cleanupResultFixture(op, outcome, "completed")
			if e := s.FinishDatabase(op, done); e != nil {
				t.Fatal(e)
			}
			db, _ = s.Database(op.Database.ID)
			if db.Status != "ready" || db.Revision != done.RestoreCleanup.Revision {
				t.Fatal("wrong final revision", db)
			}
			var receipt string
			s.DB.QueryRow(`SELECT state FROM mysql_restore_cleanup WHERE job_id=?`, op.JobID).Scan(&receipt)
			s.DB.QueryRow(`SELECT state FROM mysql_jobs WHERE id=?`, op.JobID).Scan(&state)
			if receipt != "completed" || state != done.State {
				t.Fatal(receipt, state)
			}
			s.DB.Exec(`CREATE TRIGGER no_final_job BEFORE UPDATE ON mysql_jobs BEGIN SELECT RAISE(ABORT,'terminal rewrite');END;CREATE TRIGGER no_final_receipt BEFORE UPDATE ON mysql_restore_cleanup BEGIN SELECT RAISE(ABORT,'terminal rewrite');END`)
			if e := s.FinishDatabase(op, pending); e != nil {
				t.Fatal("late pending changed completed original", e)
			}
			if e := s.FinishDatabase(op, done); e != nil {
				t.Fatal("completed replay wrote SQL", e)
			}
		})
	}
}

func TestDatabaseRestoreCleanupRefusesInvalidAndRollsBack(t *testing.T) {
	for _, kind := range []string{"missing-proof", "wrong-id", "wrong-revision", "pending-success", "wrong-binding", "foreign-before", "no-before", "legacy", "insert-failure", "dropped-history"} {
		t.Run(kind, func(t *testing.T) {
			s, op := cleanupStoreFixture(t)
			r := cleanupResultFixture(op, "committed", "pending")
			if kind == "wrong-binding" || kind == "dropped-history" {
				if e := s.FinishDatabase(op, r); e != nil {
					t.Fatal(e)
				}
			}
			switch kind {
			case "missing-proof":
				r.RestoreCleanup = nil
			case "wrong-id":
				r.RestoreCleanup.JobID = ID()
			case "wrong-revision":
				r.RestoreCleanup.Revision++
			case "pending-success":
				r.State = "succeeded"
			case "wrong-binding":
				r.RestoreCleanup.ReceiptBinding = Hash("other closure")
			case "foreign-before":
				r.Backup.ID = ID()
			case "no-before":
				r.Backup = DatabaseBackup{}
			case "legacy":
				op.Restore.Format = 1
				op.Restore.DisconnectInstanceClients, op.Restore.LockInstanceAccounts = false, false
			case "insert-failure":
				s.DB.Exec(`CREATE TRIGGER fail_closure BEFORE INSERT ON mysql_restore_cleanup BEGIN SELECT RAISE(ABORT,'explicit closure insert failure');END`)
			case "dropped-history":
				s.DB.Exec(`DELETE FROM mysql_restore_cleanup`)
			}
			if e := s.FinishDatabase(op, r); e == nil {
				t.Fatal("bad closure accepted", kind)
			}
			d, _ := s.Database(op.Database.ID)
			want := "updating"
			rev := int64(1)
			if kind == "wrong-binding" || kind == "dropped-history" {
				want = DatabaseRestoreCleanupPending
				rev = 2
			}
			if d.Status != want || d.Revision != rev {
				t.Fatal("refusal partially changed database", d)
			}
		})
	}
}

func TestDatabaseRestoreCleanupLateOldResultCannotOpenNewTask(t *testing.T) {
	s, op := cleanupStoreFixture(t)
	done := cleanupResultFixture(op, "original_restored", "completed")
	if e := s.FinishDatabase(op, done); e != nil {
		t.Fatal(e)
	}
	d, _ := s.Database(op.Database.ID)
	next := op
	next.JobID = ""
	next.PreviousDatabase = nil
	next.Database = d
	if _, e := s.QueueDatabase(next, "new-original", "admin"); e != nil {
		t.Fatal(e)
	}
	if e := s.FinishDatabase(op, cleanupResultFixture(op, "original_restored", "pending")); e != nil {
		t.Fatal(e)
	}
	d, _ = s.Database(d.ID)
	if d.Status != "updating" || d.Revision != 1 {
		t.Fatal("late old cleanup reopened newer task", d)
	}
}

func TestDatabaseRestoreCleanupObserveInitialStartAndDroppedReply(t *testing.T) {
	for _, mode := range []string{"not-dispatched", "lost-post", "unconfirmed", "interrupted", "corrupt-get", "changed-binding", "completed"} {
		t.Run(mode, func(t *testing.T) {
			_, op := cleanupStoreFixture(t)
			r := cleanupResultFixture(op, "committed", "pending")
			if mode == "unconfirmed" {
				r.RestoreCleanup.WorkerState = "dispatch_unconfirmed"
			}
			if mode == "interrupted" {
				r.RestoreCleanup.WorkerState = "interrupted"
			}
			if mode == "completed" {
				r = cleanupResultFixture(op, "committed", "completed")
			}
			gets, posts := 0, 0
			var mu sync.Mutex
			h := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				if req.Method == "GET" {
					gets++
					if mode == "corrupt-get" {
						w.WriteHeader(409)
						return
					}
					json.NewEncoder(w).Encode(r)
					return
				}
				posts++
				if req.URL.Path != "/v1/databases/jobs/"+op.JobID+"/restore-cleanup" {
					t.Error("posted restore or arbitrary capability", req.URL.Path)
				}
				r.RestoreCleanup.WorkerState = "dispatch_unconfirmed"
				if mode == "changed-binding" {
					r.RestoreCleanup.ReceiptBinding = Hash("different original")
				}
				if mode == "lost-post" {
					conn, _, e := w.(http.Hijacker).Hijack()
					if e != nil {
						t.Error(e)
						return
					}
					conn.Close()
					return
				}
				w.Write([]byte(`{}`))
			})
			ts := httptest.NewServer(h)
			defer ts.Close()
			ex := &ExecutorClient{Client: &http.Client{Transport: &http.Transport{DialContext: func(c context.Context, network, addr string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(c, "tcp", strings.TrimPrefix(ts.URL, "http://"))
			}}}}
			result, e := observeOrStartDatabaseRestoreCleanup(t.Context(), ex, op)
			mu.Lock()
			defer mu.Unlock()
			if mode == "corrupt-get" || mode == "changed-binding" {
				if e == nil {
					t.Fatal("uncertain closure accepted")
				}
			} else if e != nil {
				t.Fatal(e)
			}
			if mode == "not-dispatched" || mode == "lost-post" || mode == "changed-binding" {
				if posts != 1 || gets != 2 {
					t.Fatal("initial dispatch repeated", posts, gets)
				}
			} else if posts != 0 || gets != 1 {
				t.Fatal("existing/interrupted worker automatically resumed", posts, gets)
			}
			if mode == "lost-post" && result.RestoreCleanup.WorkerState != "dispatch_unconfirmed" {
				t.Fatal("lost reply not observed")
			}
		})
	}
}

func TestDatabaseRestoreCleanupMigrationRefusesChangedTableOrReservation(t *testing.T) {
	for _, kind := range []string{"table", "index", "history-write"} {
		t.Run(kind, func(t *testing.T) {
			s := testStore(t)
			switch kind {
			case "table":
				if _, e := s.DB.Exec(`ALTER TABLE mysql_restore_cleanup ADD COLUMN foreign_decision TEXT`); e != nil {
					t.Fatal(e)
				}
			case "index":
				if _, e := s.DB.Exec(`DROP INDEX one_active_mysql_job;CREATE UNIQUE INDEX one_active_mysql_job ON mysql_jobs(target_id) WHERE state IN ('queued','running')`); e != nil {
					t.Fatal(e)
				}
			case "history-write":
				if _, e := s.DB.Exec(`DELETE FROM schema_migrations WHERE version=64;DROP TABLE mysql_restore_cleanup;DROP INDEX one_active_mysql_job;CREATE UNIQUE INDEX one_active_mysql_job ON mysql_jobs(target_id) WHERE state IN ('queued','running');CREATE TRIGGER reject_cleanup_migration BEFORE INSERT ON schema_migrations WHEN NEW.version=64 BEGIN SELECT RAISE(ABORT,'explicit marker failure');END`); e != nil {
					t.Fatal(e)
				}
			}
			before := monthlySQLRows(t, s.DB, `SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name`)
			history := monthlySQLRows(t, s.DB, `SELECT * FROM schema_migrations ORDER BY version`)
			if MigrateDatabaseRestoreCleanup(s.DB, Now()) == nil {
				t.Fatal("changed migration accepted")
			}
			if before != monthlySQLRows(t, s.DB, `SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name`) || history != monthlySQLRows(t, s.DB, `SELECT * FROM schema_migrations ORDER BY version`) {
				t.Fatal("failed migration changed original schema/history")
			}
		})
	}
}
