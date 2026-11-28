package core

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func recoveryControlFixture(t *testing.T) (*Store, DatabaseOperation, DatabaseRestoreRecoveryRequest, DatabaseRestoreRecoveryWorkStatus) {
	t.Helper()
	s, in := restoreStoreFixture(t)
	in.Restore.Format, in.Restore.DisconnectInstanceClients, in.Restore.LockInstanceAccounts = 2, true, true
	in.RestoreRuntime = &DatabaseRestoreRuntime{Format: 1, Protocol: MySQLWholeRestoreProtocol, Release: "0.1.0-dev.675-m448", CoreSHA256: Hash("fixture Core"), ExecutorSHA256: Hash("fixture Root")}
	id, e := s.QueueDatabase(in, "original SQL restore", "first-admin")
	if e != nil {
		t.Fatal(e)
	}
	op, _, _, e := databaseRestoreRecoveryOperation(s.DB, id)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.FinishDatabase(op, DatabaseResult{State: "failed", DatabaseStatus: "needs_attention", Error: "first original failure"}); e != nil {
		t.Fatal(e)
	}
	req := DatabaseRestoreRecoveryRequest{ID: ID(), OperationSHA: DatabaseRestoreOperationSHA256(op)}
	status := DatabaseRestoreRecoveryWorkStatus{OperationSHA: req.OperationSHA, Quiescent: true, State: "not_dispatched", Recovery: DatabaseRestoreRecoveryDataStatus{JobID: id, State: "not_started"}}
	return s, op, req, status
}

func controlWorkingStatus(op DatabaseOperation, req DatabaseRestoreRecoveryRequest, phase string) DatabaseRestoreRecoveryWorkStatus {
	worker := ID()
	s := DatabaseRestoreRecoveryWorkStatus{OperationSHA: req.OperationSHA, RequestID: req.ID, WorkerID: worker, LatestWorkerID: worker, State: phase, WorkerState: "running", Recovery: DatabaseRestoreRecoveryDataStatus{JobID: op.JobID, State: "prepared", OriginalState: "failed", OriginalError: "Root original failure"}}
	if phase == "interrupted" {
		s.WorkerState, s.WorkerErrorSHA, s.Quiescent = "failed", Hash("worker original failure"), true
	}
	return s
}

func TestDatabaseRestoreRecoveryReserveDurableAndNoReplay(t *testing.T) {
	s, op, req, root := recoveryControlFixture(t)
	before := monthlySQLRows(t, s.DB, "SELECT rowid,* FROM mysql_jobs ORDER BY rowid")
	r, e := s.ReserveDatabaseRestoreRecovery(op.JobID, req, root, "admin")
	if e != nil || r.ID != req.ID || r.State != "pending" || r.OriginalState != "failed" || r.OriginalError != "first original failure" || r.Observation != nil {
		t.Fatal(r, e)
	}
	if before != monthlySQLRows(t, s.DB, "SELECT rowid,* FROM mysql_jobs ORDER BY rowid") {
		t.Fatal("reservation requeued SQL or cleared original failure")
	}
	if _, e = s.DB.Exec(`CREATE TRIGGER no_control_refresh BEFORE UPDATE ON mysql_restore_recovery_requests BEGIN SELECT RAISE(ABORT,'old control rewritten');END;CREATE TRIGGER no_control_audit BEFORE INSERT ON audit_logs BEGIN SELECT RAISE(ABORT,'duplicate audit');END`); e != nil {
		t.Fatal(e)
	}
	again, e := s.ReserveDatabaseRestoreRecovery(op.JobID, req, DatabaseRestoreRecoveryWorkStatus{}, "other-admin")
	if e != nil || !reflect.DeepEqual(again, r) {
		t.Fatal("same intent required Root or refreshed original history", again, e)
	}
	newStart := req
	newStart.ID = ID()
	if again, e = s.ReserveDatabaseRestoreRecovery(op.JobID, newStart, DatabaseRestoreRecoveryWorkStatus{}, "admin"); e != nil || again.ID != req.ID {
		t.Fatal("second start implicitly allocated an attempt", e)
	}
	bad := req
	bad.AfterWorker = ID()
	if _, e = s.ReserveDatabaseRestoreRecovery(op.JobID, bad, root, "admin"); e == nil {
		t.Fatal("request ID accepted changed intent")
	}
	loaded, e := s.DatabaseRestoreRecoveryControl(req.ID)
	if e != nil || !reflect.DeepEqual(loaded, r) {
		t.Fatal("durable record did not reload", e)
	}
}

func TestDatabaseRestoreRecoveryReservationAuditFailureIsAtomic(t *testing.T) {
	s, op, req, root := recoveryControlFixture(t)
	if _, e := s.DB.Exec(`CREATE TRIGGER no_control_request_audit BEFORE INSERT ON audit_logs WHEN NEW.action='mysql.restore_recovery.request' BEGIN SELECT RAISE(ABORT,'explicit audit failure');END`); e != nil {
		t.Fatal(e)
	}
	if _, e := s.ReserveDatabaseRestoreRecovery(op.JobID, req, root, "admin"); e == nil {
		t.Fatal("unaudited control accepted")
	}
	var rows int
	if s.DB.QueryRow("SELECT count(*) FROM mysql_restore_recovery_requests").Scan(&rows) != nil || rows != 0 {
		t.Fatal("reservation survived failed audit")
	}
}

func TestDatabaseRestoreRecoveryPendingSurvivesSQLiteReopen(t *testing.T) {
	s, op, req, root := recoveryControlFixture(t)
	r, e := s.ReserveDatabaseRestoreRecovery(op.JobID, req, root, "admin")
	if e != nil {
		t.Fatal(e)
	}
	before := monthlySQLRows(t, s.DB, "SELECT rowid,* FROM mysql_jobs ORDER BY rowid")
	var number int
	var name, path string
	if e = s.DB.QueryRow("PRAGMA database_list").Scan(&number, &name, &path); e != nil || path == "" {
		t.Fatal("no persistent test SQLite path", e)
	}
	if e = s.DB.Close(); e != nil {
		t.Fatal(e)
	}
	reopened, e := OpenStore(path)
	if e != nil {
		t.Fatal(e)
	}
	s.DB = reopened.DB
	if e = s.Recover(); e != nil {
		t.Fatal(e)
	}
	again, e := s.ReserveDatabaseRestoreRecovery(op.JobID, req, DatabaseRestoreRecoveryWorkStatus{}, "admin")
	if e != nil || !reflect.DeepEqual(again, r) || before != monthlySQLRows(t, s.DB, "SELECT rowid,* FROM mysql_jobs ORDER BY rowid") {
		t.Fatal("restart discarded the request or requeued original restore SQL", e)
	}
}

func TestDatabaseRestoreRecoveryAdmissionFencesArchiveAndCurrentTarget(t *testing.T) {
	for _, kind := range []string{"archive-missing", "archive-deletion-claim", "later-revision", "active-job", "later-job", "stale-operation", "unknown-payload"} {
		t.Run(kind, func(t *testing.T) {
			s, op, req, root := recoveryControlFixture(t)
			var e error
			switch kind {
			case "archive-missing":
				_, e = s.DB.Exec("DELETE FROM mysql_backups WHERE id=?", op.Backup.ID)
			case "archive-deletion-claim":
				_, e = s.DB.Exec("UPDATE mysql_databases SET status='ready' WHERE id=?", op.Database.ID)
				if e != nil {
					t.Fatal(e)
				}
				plan, err := s.CreateSchedule(Schedule{Name: "private archive deletion claim", Kind: "database_backup", TargetID: op.Database.ID, ScheduleType: "daily", Timezone: "UTC", RetentionCount: 1, Enabled: false}, "admin", time.Now())
				if err != nil {
					t.Fatal(err)
				}
				_, e = s.DB.Exec("UPDATE mysql_databases SET status='needs_attention' WHERE id=?", op.Database.ID)
				if e == nil {
					_, e = s.DB.Exec("INSERT INTO schedule_cleanup_jobs(artifact_id,schedule_id,schedule_name,database_id,server_id,version,bytes,sha256,state,created_at) VALUES(?,?,?,?,?,?,?,?,'pending',?)", op.Backup.ID, plan.ID, plan.Name, op.Database.ID, op.Server.ID, op.Backup.Version, op.Backup.Bytes, op.Backup.SHA256, Now())
				}
			case "later-revision":
				_, e = s.DB.Exec("INSERT INTO mysql_database_lifecycle(database_id,revision,last_job_id) VALUES(?,9,?)", op.Database.ID, ID())
			case "active-job", "later-job":
				state := "queued"
				if kind == "later-job" {
					state = "failed"
				}
				raw, _ := json.Marshal(op)
				_, e = s.DB.Exec("INSERT INTO mysql_jobs VALUES(?,?,?, ?,?,'','[]',?,?,?)", ID(), op.Server.ID, "create_database", state, string(raw), ID(), Now(), Now())
			case "stale-operation":
				req.OperationSHA = Hash("another operation")
			case "unknown-payload":
				_, e = s.DB.Exec("UPDATE mysql_jobs SET payload=json_set(payload,'$.unknown_future_action',1) WHERE id=?", op.JobID)
			}
			if e != nil {
				t.Fatal("fixture setup", e)
			}
			if _, e = s.ReserveDatabaseRestoreRecovery(op.JobID, req, root, "admin"); e == nil {
				t.Fatal("unsafe or changed original admitted", kind)
			}
			var count int
			if s.DB.QueryRow("SELECT count(*) FROM mysql_restore_recovery_requests").Scan(&count) != nil || count != 0 {
				t.Fatal("rejected reservation persisted")
			}
		})
	}
}

func TestDatabaseRestoreRecoveryExplicitResumeAndFrozenOldObservation(t *testing.T) {
	s, op, req, root := recoveryControlFixture(t)
	r, e := s.ReserveDatabaseRestoreRecovery(op.JobID, req, root, "admin")
	if e != nil {
		t.Fatal(e)
	}
	stopped := controlWorkingStatus(op, req, "interrupted")
	r, e = s.ObserveDatabaseRestoreRecovery(r, stopped)
	if e != nil || r.State != "interrupted" {
		t.Fatal(r, e)
	}
	before := monthlySQLRows(t, s.DB, "SELECT rowid,* FROM mysql_restore_recovery_requests ORDER BY rowid")
	resume := req
	resume.ID, resume.AfterWorker = ID(), stopped.WorkerID
	for _, kind := range []string{"running", "wrong-previous", "old-worker-view"} {
		t.Run(kind, func(t *testing.T) {
			x := stopped
			switch kind {
			case "running":
				x.State = "running"
			case "wrong-previous":
				x.WorkerID, x.LatestWorkerID = ID(), ID()
			case "old-worker-view":
				x.LatestWorkerID = ID()
			}
			if _, e := s.ReserveDatabaseRestoreRecovery(op.JobID, resume, x, "admin"); e == nil {
				t.Fatal("resume accepted stale or active original handle")
			}
		})
	}
	if before != monthlySQLRows(t, s.DB, "SELECT rowid,* FROM mysql_restore_recovery_requests ORDER BY rowid") {
		t.Fatal("rejected resume changed history")
	}
	next, e := s.ReserveDatabaseRestoreRecovery(op.JobID, resume, stopped, "admin")
	if e != nil || next.ID != resume.ID || next.ID == r.ID || next.Request.AfterWorker != stopped.WorkerID {
		t.Fatal(next, e)
	}
	if _, e = s.DB.Exec(`CREATE TRIGGER freeze_old_control BEFORE UPDATE ON mysql_restore_recovery_requests WHEN OLD.id='` + r.ID + `' BEGIN SELECT RAISE(ABORT,'old attempt rewritten');END`); e != nil {
		t.Fatal(e)
	}
	stopped.LatestWorkerID = ID()
	old, e := s.ObserveDatabaseRestoreRecovery(r, stopped)
	if e != nil || !reflect.DeepEqual(old, r) {
		t.Fatal("late observation relabeled old worker or refreshed old record", old, e)
	}
	if _, e = s.ReserveDatabaseRestoreRecovery(op.JobID, resume, root, "admin"); e != nil {
		t.Fatal("same original resume replay was not read-only", e)
	}
}

func controlCompletionFixture(op DatabaseOperation, req DatabaseRestoreRecoveryRequest, kind string) (DatabaseRestoreRecoveryWorkStatus, DatabaseResult) {
	s := controlWorkingStatus(op, req, "completed")
	s.WorkerState, s.Recovery.State, s.Recovery.Outcome, s.Recovery.CleanupState, s.Quiescent = "succeeded", "recovered", kind, "pending", true
	s.Recovery.Revision = op.PreviousDatabase.Revision
	if kind == "committed" {
		s.Recovery.Revision = op.Database.Revision
	}
	if kind == "no-work" {
		s.Recovery.Outcome, s.Recovery.CleanupState = "original_preserved", ""
		return s, noWorkResultFixture(op)
	}
	if kind == "pending-cleanup" {
		s.Recovery.Outcome, s.Recovery.Revision = "committed", op.Database.Revision
		return s, cleanupResultFixture(op, "committed", "pending")
	}
	return s, cleanupResultFixture(op, kind, "completed")
}

func TestDatabaseRestoreRecoveryAtomicTypedDeliveryAndHistoricalReads(t *testing.T) {
	for _, kind := range []string{"committed", "original_restored", "original_preserved", "no-work", "pending-cleanup"} {
		t.Run(kind, func(t *testing.T) {
			s, op, req, root := recoveryControlFixture(t)
			r, e := s.ReserveDatabaseRestoreRecovery(op.JobID, req, root, "admin")
			if e != nil {
				t.Fatal(e)
			}
			own := controlWorkingStatus(op, req, "running")
			r, e = s.ObserveDatabaseRestoreRecovery(r, own)
			if e != nil {
				t.Fatal(e)
			}
			closed, result := controlCompletionFixture(op, req, kind)
			// A later worker can finish the same original data. Do not re-label
			// this request's earlier observed identity as that other worker.
			closed.RequestID = ID()
			r, e = s.CompleteDatabaseRestoreRecovery(r, closed, result)
			if e != nil || r.State != "completed" || r.OriginalError != "first original failure" || r.Observation.WorkerID != own.WorkerID || r.Completion.Status.RequestID != closed.RequestID {
				t.Fatal(r, e)
			}
			d, _ := s.Database(op.Database.ID)
			var state string
			s.DB.QueryRow("SELECT state FROM mysql_jobs WHERE id=?", op.JobID).Scan(&state)
			if d.Revision != closed.Recovery.Revision || state != result.State || d.Status != result.DatabaseStatus {
				t.Fatal("worker completion replaced actual data/cleanup outcome", d, state)
			}
			if kind != "pending-cleanup" {
				if _, e = s.DB.Exec("UPDATE mysql_databases SET status='needs_attention' WHERE id=?", d.ID); e != nil {
					t.Fatal(e)
				}
			}
			before := monthlySQLRows(t, s.DB, "SELECT rowid,* FROM mysql_databases ORDER BY rowid")
			if _, e = s.DB.Exec(`CREATE TRIGGER no_late_data BEFORE UPDATE ON mysql_databases BEGIN SELECT RAISE(ABORT,'later data modified');END;CREATE TRIGGER no_late_job BEFORE UPDATE ON mysql_jobs BEGIN SELECT RAISE(ABORT,'history rewritten');END;CREATE TRIGGER no_late_control BEFORE UPDATE ON mysql_restore_recovery_requests BEGIN SELECT RAISE(ABORT,'control rewritten');END;CREATE TRIGGER no_late_audit BEFORE INSERT ON audit_logs BEGIN SELECT RAISE(ABORT,'duplicate audit');END`); e != nil {
				t.Fatal(e)
			}
			again, e := s.CompleteDatabaseRestoreRecovery(r, closed, result)
			if e != nil || !reflect.DeepEqual(again, r) || before != monthlySQLRows(t, s.DB, "SELECT rowid,* FROM mysql_databases ORDER BY rowid") {
				t.Fatal("closed control scanned or changed later state", e)
			}
		})
	}
}

func TestDatabaseRestoreRecoveryDeliveryRollbackAndRejectedBareSuccess(t *testing.T) {
	for _, kind := range []string{"ledger-failure", "ledger-no-change", "audit-failure", "bare-success", "active-worker", "foreign-operation", "wrong-data-revision"} {
		t.Run(kind, func(t *testing.T) {
			s, op, req, root := recoveryControlFixture(t)
			r, e := s.ReserveDatabaseRestoreRecovery(op.JobID, req, root, "admin")
			if e != nil {
				t.Fatal(e)
			}
			closed, result := controlCompletionFixture(op, req, "committed")
			switch kind {
			case "ledger-failure":
				_, e = s.DB.Exec(`CREATE TRIGGER fail_control_completion BEFORE UPDATE ON mysql_restore_recovery_requests BEGIN SELECT RAISE(ABORT,'explicit ledger failure');END`)
			case "ledger-no-change":
				_, e = s.DB.Exec(`CREATE TRIGGER ignore_control_completion BEFORE UPDATE ON mysql_restore_recovery_requests BEGIN SELECT RAISE(IGNORE);END`)
			case "audit-failure":
				_, e = s.DB.Exec(`CREATE TRIGGER fail_control_completion_audit BEFORE INSERT ON audit_logs WHEN NEW.action='mysql.restore_recovery.deliver' BEGIN SELECT RAISE(ABORT,'explicit delivery audit failure');END`)
			case "bare-success":
				result = DatabaseResult{State: "succeeded", DatabaseStatus: "ready"}
			case "active-worker":
				closed.State = "running"
			case "foreign-operation":
				closed.OperationSHA = Hash("other operation")
			case "wrong-data-revision":
				result.RestoreCleanup.Revision++
			}
			if e != nil {
				t.Fatal(e)
			}
			queries := []string{"SELECT rowid,* FROM mysql_databases ORDER BY rowid", "SELECT rowid,* FROM mysql_jobs ORDER BY rowid", "SELECT rowid,* FROM mysql_restore_recovery_requests ORDER BY rowid", "SELECT rowid,* FROM mysql_restore_cleanup ORDER BY rowid", "SELECT rowid,* FROM audit_logs ORDER BY rowid"}
			before := make([]string, len(queries))
			for i, q := range queries {
				before[i] = monthlySQLRows(t, s.DB, q)
			}
			if _, e = s.CompleteDatabaseRestoreRecovery(r, closed, result); e == nil {
				t.Fatal("incomplete/failed delivery committed")
			}
			for i, q := range queries {
				if before[i] != monthlySQLRows(t, s.DB, q) {
					t.Fatal("atomic failure changed original state", q)
				}
			}
		})
	}
}

func TestDatabaseRestoreRecoveryRetentionAndAdmission(t *testing.T) {
	s, op, req, root := recoveryControlFixture(t)
	r, e := s.ReserveDatabaseRestoreRecovery(op.JobID, req, root, "admin")
	if e != nil {
		t.Fatal(e)
	}
	for _, id := range []string{op.Backup.ID, op.JobID} {
		if pinned, e := s.BackupArtifactPinned("database", id); e != nil || !pinned {
			t.Fatal("control intent did not pin selected/safety archive", id, e)
		}
	}
	if pinned, e := s.BackupArtifactPinned("site", op.Backup.ID); e != nil || pinned {
		t.Fatal("unrelated archive pinned", e)
	}
	before := monthlySQLRows(t, s.DB, "SELECT rowid,* FROM mysql_jobs ORDER BY rowid")
	if e := s.RetryDatabase(op.JobID, "admin"); e == nil || !strings.Contains(e.Error(), "恢复控制") {
		t.Fatal("original whole restore was requeued", e)
	}
	other := DatabaseOperation{Action: "backup_database", Server: op.Server, Database: *op.PreviousDatabase}
	if _, e := s.QueueDatabase(other, "parallel SQL", "admin"); e == nil || !strings.Contains(e.Error(), "恢复控制") {
		t.Fatal("pending control allowed competing SQL", e)
	}
	if before != monthlySQLRows(t, s.DB, "SELECT rowid,* FROM mysql_jobs ORDER BY rowid") {
		t.Fatal("rejected SQL action changed history")
	}
	closed, result := controlCompletionFixture(op, req, "no-work")
	if _, e = s.CompleteDatabaseRestoreRecovery(r, closed, result); e != nil {
		t.Fatal(e)
	}
	if pinned, e := s.BackupArtifactPinned("database", op.Backup.ID); e != nil || pinned {
		t.Fatal("delivered no-work kept an artificial Core pin", e)
	}
}

func TestDatabaseRestoreRecoveryProtocolRefusesMixedAndUnknown(t *testing.T) {
	_, op, req, root := recoveryControlFixture(t)
	cap := DatabaseRestoreRecoveryCapability{Format: 1, Protocol: MySQLWholeRestoreRecoveryProtocol, Runtime: *op.RestoreRuntime}
	if !ValidDatabaseRestoreRecoveryCapability(cap) || ValidateDatabaseRestoreRecoveryStatus(op, root, "") != nil {
		t.Fatal("valid common wire protocol rejected")
	}
	for _, kind := range []string{"old-protocol", "missing-runtime", "changed-operation", "foreign-request", "success-without-data", "unknown-state", "bare-stopped"} {
		t.Run(kind, func(t *testing.T) {
			s := controlWorkingStatus(op, req, "running")
			changed := cap
			switch kind {
			case "old-protocol":
				changed.Protocol = MySQLWholeRestoreProtocol
			case "missing-runtime":
				changed.Runtime.ExecutorSHA256 = ""
			case "changed-operation":
				s.OperationSHA = Hash("other op")
			case "foreign-request":
				s.RequestID = ID()
			case "success-without-data":
				s.State, s.WorkerState = "completed", "succeeded"
			case "unknown-state":
				s.State = "stopped"
			case "bare-stopped":
				s.WorkerID = ""
			}
			if strings.Contains(kind, "protocol") || kind == "missing-runtime" {
				if ValidDatabaseRestoreRecoveryCapability(changed) {
					t.Fatal("mixed capability accepted")
				}
			} else if ValidateDatabaseRestoreRecoveryStatus(op, s, req.ID) == nil {
				t.Fatal("foreign or incomplete status accepted")
			}
		})
	}
	// Moving request/status types into Core must not alter persisted operation
	// or request serialization. There is no new field inside RestoreRuntime.
	raw, _ := json.Marshal(req)
	if string(raw) != `{"request_id":"`+req.ID+`","operation_SHA256":"`+req.OperationSHA+`"}` {
		t.Fatal("original request wire changed", string(raw))
	}
}

func TestDatabaseRestoreRecoveryMigrationStrictAndAtomic(t *testing.T) {
	for _, kind := range []string{"repeat", "extra-column", "missing-index", "marker-failure"} {
		t.Run(kind, func(t *testing.T) {
			s := testStore(t)
			before := monthlySQLRows(t, s.DB, "SELECT rowid,* FROM schema_migrations ORDER BY rowid")
			switch kind {
			case "extra-column":
				_, _ = s.DB.Exec("ALTER TABLE mysql_restore_recovery_requests ADD COLUMN foreign_worker TEXT")
			case "missing-index":
				_, _ = s.DB.Exec("DROP INDEX one_pending_mysql_restore_recovery")
			case "marker-failure":
				_, _ = s.DB.Exec(`DELETE FROM schema_migrations WHERE version=66;DROP TABLE mysql_restore_recovery_requests;CREATE TRIGGER reject_marker66 BEFORE INSERT ON schema_migrations WHEN NEW.version=66 BEGIN SELECT RAISE(ABORT,'explicit migration marker failure');END`)
			}
			e := MigrateDatabaseRestoreRecovery(s.DB, Now())
			if (e == nil) != (kind == "repeat") {
				t.Fatal(kind, e)
			}
			if kind == "repeat" && before != monthlySQLRows(t, s.DB, "SELECT rowid,* FROM schema_migrations ORDER BY rowid") {
				t.Fatal("repeat refreshed migration markers")
			}
			if kind == "marker-failure" {
				var objects, markers int
				s.DB.QueryRow("SELECT count(*) FROM sqlite_master WHERE name IN ('mysql_restore_recovery_requests','one_pending_mysql_restore_recovery')").Scan(&objects)
				s.DB.QueryRow("SELECT count(*) FROM schema_migrations WHERE version=66").Scan(&markers)
				if objects != 0 || markers != 0 {
					t.Fatal("failed migration left partial table/index/marker")
				}
			}
		})
	}
}

func TestDatabaseRestoreRecoveryNormalResultProjectionAndTypedDelivery(t *testing.T) {
	for _, kind := range []string{"committed", "original_restored", "original_preserved", "no-work", "pending-cleanup"} {
		t.Run(kind, func(t *testing.T) {
			s, op, req, root := recoveryControlFixture(t)
			r, e := s.ReserveDatabaseRestoreRecovery(op.JobID, req, root, "admin")
			if e != nil {
				t.Fatal(e)
			}
			_, result := controlCompletionFixture(op, req, kind)
			projection, e := ProjectDatabaseRestoreOriginalResult(op, result)
			if e != nil || projection.Recovery.DataBasis != "original_job_result" || projection.Recovery.OriginalState != "" || projection.WorkerID != "" || projection.Recovery.ResultState != result.State {
				t.Fatal(projection, e)
			}
			bad := projection
			bad.Recovery.ResultError += "changed"
			if _, e = s.CompleteDatabaseRestoreRecovery(r, bad, result); e == nil {
				t.Fatal("projection not tied to same typed result")
			}
			closed, e := s.CompleteDatabaseRestoreRecovery(r, projection, result)
			if e != nil || closed.State != "completed" || closed.OriginalError != "first original failure" || closed.Observation != nil {
				t.Fatal("normal data decision fabricated independent worker or original failure", closed, e)
			}
		})
	}
	_, op, _, _ := recoveryControlFixture(t)
	if _, e := ProjectDatabaseRestoreOriginalResult(op, DatabaseResult{State: "succeeded", DatabaseStatus: "ready"}); e == nil {
		t.Fatal("bare success projected as normal durable closure")
	}
}
