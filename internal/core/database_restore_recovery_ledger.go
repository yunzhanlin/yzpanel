package core

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

const databaseRestoreRecoveryDDL = "CREATE TABLE mysql_restore_recovery_requests(id TEXT PRIMARY KEY,job_id TEXT NOT NULL REFERENCES mysql_jobs(id),server_id TEXT NOT NULL REFERENCES mysql_servers(id),backup_id TEXT NOT NULL,request TEXT NOT NULL,original_state TEXT NOT NULL,original_error TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('pending','interrupted','completed')),observation TEXT NOT NULL DEFAULT '',completion TEXT NOT NULL DEFAULT '',last_error TEXT NOT NULL DEFAULT '',actor TEXT NOT NULL,created_at TEXT NOT NULL,updated_at TEXT NOT NULL)"
const databaseRestoreRecoveryIndex = "CREATE UNIQUE INDEX one_pending_mysql_restore_recovery ON mysql_restore_recovery_requests(server_id) WHERE state='pending'"

func MigrateDatabaseRestoreRecovery(db *sql.DB, at string) error {
	if _, e := time.Parse(time.RFC3339, at); e != nil {
		return e
	}
	tx, e := db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var before, applied int
	if e = tx.QueryRow("SELECT count(*) FROM schema_migrations WHERE version=65").Scan(&before); e != nil || before != 1 {
		return errors.New("恢复控制迁移缺少原65版本结构")
	}
	if e = tx.QueryRow("SELECT count(*) FROM schema_migrations WHERE version=66").Scan(&applied); e != nil {
		return e
	}
	if applied == 0 {
		if _, e = tx.Exec(databaseRestoreRecoveryDDL + ";" + databaseRestoreRecoveryIndex); e != nil {
			return e
		}
		if _, e = tx.Exec("INSERT INTO schema_migrations VALUES(66,?)", at); e != nil {
			return e
		}
	}
	for name, want := range map[string]string{"mysql_restore_recovery_requests": databaseRestoreRecoveryDDL, "one_pending_mysql_restore_recovery": databaseRestoreRecoveryIndex} {
		var got string
		if e = tx.QueryRow("SELECT sql FROM sqlite_master WHERE name=?", name).Scan(&got); e != nil || got != want || applied > 1 {
			return errors.New("原恢复控制记录结构变化，未放行")
		}
	}
	return tx.Commit()
}

type DatabaseRestoreRecoveryCompletion struct {
	Basis  string                            `json:"basis"`
	Status DatabaseRestoreRecoveryWorkStatus `json:"status"`
	Result DatabaseResult                    `json:"result"`
}

type DatabaseRestoreRecoveryControl struct {
	ID            string                             `json:"id"`
	JobID         string                             `json:"job_id"`
	ServerID      string                             `json:"server_id"`
	BackupID      string                             `json:"backup_id"`
	Request       DatabaseRestoreRecoveryRequest     `json:"request"`
	OriginalState string                             `json:"original_state"`
	OriginalError string                             `json:"original_error,omitempty"`
	State         string                             `json:"state"`
	Observation   *DatabaseRestoreRecoveryWorkStatus `json:"observation,omitempty"`
	Completion    *DatabaseRestoreRecoveryCompletion `json:"completion,omitempty"`
	LastError     string                             `json:"last_error,omitempty"`
	Actor         string                             `json:"actor"`
	CreatedAt     string                             `json:"created_at"`
	UpdatedAt     string                             `json:"updated_at"`
}

const databaseRestoreRecoverySelect = "SELECT id,job_id,server_id,backup_id,request,original_state,original_error,state,observation,completion,last_error,actor,created_at,updated_at FROM mysql_restore_recovery_requests"

func scanDatabaseRestoreRecovery(row interface{ Scan(...any) error }) (DatabaseRestoreRecoveryControl, error) {
	var r DatabaseRestoreRecoveryControl
	var request, observation, completion string
	e := row.Scan(&r.ID, &r.JobID, &r.ServerID, &r.BackupID, &request, &r.OriginalState, &r.OriginalError, &r.State, &observation, &completion, &r.LastError, &r.Actor, &r.CreatedAt, &r.UpdatedAt)
	if e != nil {
		return r, e
	}
	if len(request) > 4096 || len(observation) > 64<<10 || len(completion) > 256<<10 || len(r.OriginalError) > 32768 || len(r.LastError) > 4096 || json.Unmarshal([]byte(request), &r.Request) != nil || r.ID != r.Request.ID || !ValidID(r.ID) || !ValidID(r.JobID) || !ValidID(r.ServerID) || !ValidID(r.BackupID) || r.OriginalState != "failed" && r.OriginalState != "needs_attention" || r.Actor == "" {
		return r, errors.New("原恢复控制记录无效")
	}
	if observation != "" {
		r.Observation = new(DatabaseRestoreRecoveryWorkStatus)
		if json.Unmarshal([]byte(observation), r.Observation) != nil {
			return r, errors.New("原恢复控制观察损坏")
		}
	}
	if completion != "" {
		r.Completion = new(DatabaseRestoreRecoveryCompletion)
		if json.Unmarshal([]byte(completion), r.Completion) != nil {
			return r, errors.New("原恢复控制结案损坏")
		}
	}
	if r.State != "pending" && r.State != "interrupted" && r.State != "completed" || (r.State == "completed") != (r.Completion != nil) || r.State == "interrupted" && r.Observation == nil {
		return r, errors.New("原恢复控制阶段与证据不符")
	}
	for _, at := range []string{r.CreatedAt, r.UpdatedAt} {
		if _, e := time.Parse(time.RFC3339, at); e != nil {
			return r, e
		}
	}
	return r, nil
}

func databaseRestoreRecoveryOperation(tx interface{ QueryRow(string, ...any) *sql.Row }, id string) (DatabaseOperation, string, string, error) {
	var op DatabaseOperation
	var raw, state, message string
	e := tx.QueryRow("SELECT payload,state,error FROM mysql_jobs WHERE id=? AND kind='restore_database'", id).Scan(&raw, &state, &message)
	if e != nil {
		return op, state, message, e
	}
	if json.Unmarshal([]byte(raw), &op) != nil || !validDatabaseRestoreRecoveryOperation(op) || op.JobID != id {
		return op, state, message, errors.New("原整实例恢复操作缺少完整程序与请求绑定")
	}
	canonical, _ := json.Marshal(op)
	if string(canonical) != raw {
		return op, state, message, errors.New("原恢复操作包含未知或变化的载荷")
	}
	return op, state, message, nil
}

func validateDatabaseRestoreRecoveryControl(op DatabaseOperation, r DatabaseRestoreRecoveryControl) error {
	if r.JobID != op.JobID || r.ServerID != op.Server.ID || r.BackupID != op.Backup.ID || !ValidDatabaseRestoreRecoveryRequest(r.Request, op) {
		return errors.New("原控制请求不属于同一恢复操作")
	}
	if r.Observation != nil {
		if e := ValidateDatabaseRestoreRecoveryStatus(op, *r.Observation, r.ID); e != nil {
			return e
		}
		if r.State == "interrupted" && (r.Observation.State != "interrupted" && r.Observation.State != "dispatch_unconfirmed" || !r.Observation.Quiescent) {
			return errors.New("原控制中断缺少明确停止的原工作回执")
		}
	}
	if r.Completion != nil {
		return validateDatabaseRestoreRecoveryCompletion(op, *r.Completion)
	}
	return nil
}

func (s *Store) DatabaseRestoreRecoveryControl(id string) (DatabaseRestoreRecoveryControl, error) {
	r, e := scanDatabaseRestoreRecovery(s.DB.QueryRow(databaseRestoreRecoverySelect+" WHERE id=?", id))
	if e != nil {
		return r, e
	}
	op, _, _, e := databaseRestoreRecoveryOperation(s.DB, r.JobID)
	if e == nil {
		e = validateDatabaseRestoreRecoveryControl(op, r)
	}
	return r, e
}

// The same mutex covers scheduled deletion's claim, Root DELETE and delivery.
// A persisted pre-existing deletion claim also fences admission after restart.
// This method never modifies/requeues the original SQL task or its first error.
func (s *Store) ReserveDatabaseRestoreRecovery(job string, request DatabaseRestoreRecoveryRequest, root DatabaseRestoreRecoveryWorkStatus, actor string) (DatabaseRestoreRecoveryControl, error) {
	var none DatabaseRestoreRecoveryControl
	s.recoveryExportMu.Lock()
	defer s.recoveryExportMu.Unlock()
	tx, e := s.DB.Begin()
	if e != nil {
		return none, e
	}
	defer tx.Rollback()
	op, state, message, e := databaseRestoreRecoveryOperation(tx, job)
	if e != nil || !ValidDatabaseRestoreRecoveryRequest(request, op) || actor == "" || len(actor) > 256 {
		return none, errors.New("原恢复控制请求或操作绑定不完整")
	}
	prior, e := scanDatabaseRestoreRecovery(tx.QueryRow(databaseRestoreRecoverySelect+" WHERE id=?", request.ID))
	if e == nil {
		if e = validateDatabaseRestoreRecoveryControl(op, prior); e != nil || prior.Request != request {
			return none, errors.New("原请求ID不能改作另一恢复或接续")
		}
		return prior, nil // Repeats are read-only, even after later DB writes.
	} else if !errors.Is(e, sql.ErrNoRows) {
		return none, e
	}
	last, e := scanDatabaseRestoreRecovery(tx.QueryRow(databaseRestoreRecoverySelect+" WHERE job_id=? ORDER BY rowid DESC LIMIT 1", job))
	if e == nil {
		if e = validateDatabaseRestoreRecoveryControl(op, last); e != nil {
			return none, e
		}
		if request.AfterWorker == "" {
			return last, nil // A second start is not a new attempt.
		}
		if last.State != "interrupted" {
			return none, errors.New("原控制请求尚未明确中断，未创建新接续")
		}
	} else if !errors.Is(e, sql.ErrNoRows) {
		return none, e
	}
	if e = ValidateDatabaseRestoreRecoveryStatus(op, root, ""); e != nil {
		return none, e
	}
	if request.AfterWorker != "" {
		if root.State != "interrupted" && root.State != "dispatch_unconfirmed" || !root.Quiescent || root.Recovery.State != "prepared" || root.WorkerID != root.LatestWorkerID || root.LatestWorkerID != request.AfterWorker {
			return none, errors.New("明确接续未指向已停止的最新原工作进程")
		}
	} else if root.Recovery.State != "recovered" && (root.State != "not_dispatched" || root.WorkerID != "") {
		return none, errors.New("原任务已有工作请求，请观察或明确接续")
	}
	if state != "failed" && state != "needs_attention" || len(message) > 32768 {
		return none, errors.New("原恢复任务已有其他交付状态")
	}
	var latest string
	if e = tx.QueryRow("SELECT id FROM mysql_jobs WHERE json_extract(payload,'$.database.id')=? AND kind!='backup_database' ORDER BY rowid DESC LIMIT 1", op.Database.ID).Scan(&latest); e != nil || latest != job {
		return none, errors.New("目标已有后续任务，未恢复旧操作")
	}
	d, e := scanLifecycleDatabase(tx.QueryRow(databaseLifecycleSelect+" WHERE d.id=?", op.Database.ID))
	if e != nil || d.Status != "needs_attention" || d.Revision != op.PreviousDatabase.Revision || d.ServerID != op.Server.ID {
		return none, errors.New("原数据库保护或修订已变化")
	}
	var active, attempts int
	if e = tx.QueryRow("SELECT count(*) FROM mysql_restore_recovery_requests WHERE server_id=? AND job_id!=? AND state!='completed'", op.Server.ID, job).Scan(&active); e != nil || active != 0 {
		return none, errors.New("原实例仍有其他未交付的恢复控制请求")
	}
	if e = tx.QueryRow("SELECT count(*) FROM mysql_jobs WHERE state IN ('queued','running','cleanup_pending') AND (target_id=? OR json_extract(payload,'$.target_server.id')=?)", op.Server.ID, op.Server.ID).Scan(&active); e != nil || active != 0 {
		return none, errors.New("原实例仍有进行中的任务")
	}
	if e = tx.QueryRow("SELECT count(*) FROM mysql_restore_recovery_requests WHERE job_id=?", job).Scan(&attempts); e != nil || attempts >= 16 {
		return none, errors.New("原恢复控制历史已到16次上限")
	}
	if root.Recovery.State != "recovered" {
		b, e := ScanDatabaseBackup(tx.QueryRow("SELECT "+DatabaseBackupColumns+" FROM mysql_backups WHERE id=?", op.Backup.ID))
		if e != nil || !SameDatabaseBackup(b, op.Backup) {
			return none, errors.New("原选择归档已变化或缺失")
		}
		if e = tx.QueryRow("SELECT count(*) FROM schedule_cleanup_jobs WHERE state='pending' AND artifact_id IN (?,?)", op.Backup.ID, job).Scan(&active); e != nil || active != 0 {
			return none, errors.New("原归档已有持久删除意图，未启动恢复控制")
		}
	}
	raw, _ := json.Marshal(request)
	now := Now()
	if _, e = tx.Exec("INSERT INTO mysql_restore_recovery_requests(id,job_id,server_id,backup_id,request,original_state,original_error,state,actor,created_at,updated_at) VALUES(?,?,?,?,?,?,?,'pending',?,?,?)", request.ID, job, op.Server.ID, op.Backup.ID, string(raw), state, message, actor, now, now); e != nil {
		return none, errors.New("原实例已有控制请求或无法保存原意图")
	}
	if _, e = tx.Exec("INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES(?,'mysql.restore_recovery.request',?,'reserved',?)", actor, job+":"+request.ID, now); e != nil {
		return none, e
	}
	r, e := scanDatabaseRestoreRecovery(tx.QueryRow(databaseRestoreRecoverySelect+" WHERE id=?", request.ID))
	if e != nil {
		return none, e
	}
	return r, tx.Commit()
}

// Observation cannot finish data or rewrite another worker's identity. An
// interrupted/completed record is historical; a new explicit request is needed.
func (s *Store) ObserveDatabaseRestoreRecovery(expected DatabaseRestoreRecoveryControl, status DatabaseRestoreRecoveryWorkStatus) (DatabaseRestoreRecoveryControl, error) {
	tx, e := s.DB.Begin()
	if e != nil {
		return expected, e
	}
	defer tx.Rollback()
	r, e := scanDatabaseRestoreRecovery(tx.QueryRow(databaseRestoreRecoverySelect+" WHERE id=?", expected.ID))
	if e != nil || r.Request != expected.Request || r.JobID != expected.JobID {
		return r, errors.New("原控制请求身份变化")
	}
	op, _, _, e := databaseRestoreRecoveryOperation(tx, r.JobID)
	if e != nil {
		return r, e
	}
	if e = validateDatabaseRestoreRecoveryControl(op, r); e != nil {
		return r, e
	}
	if e = ValidateDatabaseRestoreRecoveryStatus(op, status, r.ID); e != nil {
		return r, e
	}
	if r.Observation != nil && r.Observation.WorkerID != status.WorkerID {
		return r, errors.New("原控制请求不能改绑另一工作进程")
	}
	if r.State != "pending" {
		return r, nil
	}
	raw, _ := json.Marshal(status)
	before, _ := json.Marshal(r.Observation)
	if string(raw) == string(before) && r.LastError == "" {
		return r, nil
	}
	state := "pending"
	if (status.State == "interrupted" || status.State == "dispatch_unconfirmed" && status.Quiescent) && status.Recovery.State != "recovered" {
		state = "interrupted"
	}
	if len(raw) > 64<<10 {
		return r, errors.New("原恢复观察超过64KiB")
	}
	changed, e := tx.Exec("UPDATE mysql_restore_recovery_requests SET state=?,observation=?,last_error='',updated_at=? WHERE id=? AND state='pending'", state, string(raw), Now(), r.ID)
	if e != nil {
		return r, e
	}
	if n, e := changed.RowsAffected(); e != nil || n != 1 {
		return r, errors.New("原控制观察未取得相同待交付记录")
	}
	r, e = scanDatabaseRestoreRecovery(tx.QueryRow(databaseRestoreRecoverySelect+" WHERE id=?", r.ID))
	if e != nil {
		return r, e
	}
	return r, tx.Commit()
}

func validateDatabaseRestoreRecoveryCompletion(op DatabaseOperation, c DatabaseRestoreRecoveryCompletion) error {
	if c.Basis != "original_data_closed" || ValidateDatabaseRestoreRecoveryStatus(op, c.Status, "") != nil || c.Status.Recovery.State != "recovered" || !c.Status.Quiescent || c.Status.State == "running" {
		return errors.New("原恢复控制没有已停止工作和完整数据决定")
	}
	if c.Status.Recovery.DataBasis != "" {
		projection, e := ProjectDatabaseRestoreOriginalResult(op, c.Result)
		if e != nil || projection != c.Status {
			return errors.New("正常结案投影与最新typed原结果不符")
		}
	}
	if c.Result.RestoreNoWork != nil {
		if ValidateDatabaseRestoreNoWork(op, c.Result) != nil || c.Status.Recovery.Outcome != "original_preserved" || c.Status.Recovery.CleanupState != "" || c.Status.Recovery.Revision != c.Result.RestoreNoWork.Revision {
			return errors.New("原未开始结案与恢复记录不符")
		}
	} else if ValidateDatabaseRestoreCleanup(op, c.Result) != nil || c.Result.RestoreCleanup.Outcome != c.Status.Recovery.Outcome || c.Result.RestoreCleanup.Revision != c.Status.Recovery.Revision || c.Status.Recovery.CleanupState == "" {
		return errors.New("最新原任务的数据或清理凭据不完整")
	}
	return nil
}

// Delivery of the existing typed Root decision and control completion share ONE
// transaction. A worker success alone never changes a revision or releases data.
// Completion may come from a later explicit worker of the SAME original op;
// keep the earlier request's own observation separate and unchanged.
func (s *Store) CompleteDatabaseRestoreRecovery(expected DatabaseRestoreRecoveryControl, status DatabaseRestoreRecoveryWorkStatus, result DatabaseResult) (DatabaseRestoreRecoveryControl, error) {
	tx, e := s.DB.Begin()
	if e != nil {
		return expected, e
	}
	defer tx.Rollback()
	r, e := scanDatabaseRestoreRecovery(tx.QueryRow(databaseRestoreRecoverySelect+" WHERE id=?", expected.ID))
	if e != nil || r.Request != expected.Request || r.JobID != expected.JobID {
		return r, errors.New("原控制请求身份变化")
	}
	op, _, _, e := databaseRestoreRecoveryOperation(tx, r.JobID)
	if e != nil {
		return r, e
	}
	if e = validateDatabaseRestoreRecoveryControl(op, r); e != nil {
		return r, e
	}
	c := DatabaseRestoreRecoveryCompletion{Basis: "original_data_closed", Status: status, Result: result}
	if e = validateDatabaseRestoreRecoveryCompletion(op, c); e != nil {
		return r, e
	}
	if r.State == "completed" {
		old := r.Completion.Result
		if !SameDatabaseBackup(old.Backup, result.Backup) || old.RestoreNoWork != nil && (result.RestoreNoWork == nil || *old.RestoreNoWork != *result.RestoreNoWork) || old.RestoreCleanup != nil && (result.RestoreCleanup == nil || !SameDatabaseRestoreCleanup(*old.RestoreCleanup, *result.RestoreCleanup)) {
			return r, errors.New("原控制结案的数据决定被替换")
		}
		return r, nil
	}
	var latest string
	if e = tx.QueryRow("SELECT id FROM mysql_jobs WHERE json_extract(payload,'$.database.id')=? AND kind!='backup_database' ORDER BY rowid DESC LIMIT 1", op.Database.ID).Scan(&latest); e != nil || latest != op.JobID {
		return r, errors.New("目标已有后续任务，未交付旧控制请求")
	}
	if result.RestoreNoWork != nil {
		e = finishDatabaseRestoreNoWork(tx, op, result)
	} else {
		e = finishDatabaseRestoreCleanup(tx, op, result)
	}
	if e != nil {
		return r, e
	}
	raw, _ := json.Marshal(c)
	if len(raw) > 256<<10 {
		return r, errors.New("原控制结案超过256KiB")
	}
	changed, e := tx.Exec("UPDATE mysql_restore_recovery_requests SET state='completed',completion=?,last_error='',updated_at=? WHERE id=? AND state IN ('pending','interrupted')", string(raw), Now(), r.ID)
	if e != nil {
		return r, e
	}
	if n, e := changed.RowsAffected(); e != nil || n != 1 {
		return r, errors.New("原控制交付未取得相同待交付记录")
	}
	if _, e = tx.Exec("INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES('executor','mysql.restore_recovery.deliver',?,? ,?)", r.JobID+":"+r.ID, result.State, Now()); e != nil {
		return r, e
	}
	r, e = scanDatabaseRestoreRecovery(tx.QueryRow(databaseRestoreRecoverySelect+" WHERE id=?", r.ID))
	if e != nil {
		return r, e
	}
	return r, tx.Commit()
}
