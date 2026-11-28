package core

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
)

const DatabaseRestoreCleanupPending = "cleanup_pending"

// Initial dispatch is authorized by the original whole-instance confirmation.
// An existing/unknown/interrupted worker is observation only; this is never an
// automatic Resume and never a POST of the original restore operation.
func observeOrStartDatabaseRestoreCleanup(ctx context.Context, ex *ExecutorClient, op DatabaseOperation) (DatabaseResult, error) {
	var result DatabaseResult
	path := "/v1/databases/jobs/" + op.JobID
	if e := ex.Call(ctx, "GET", path, nil, &result); e != nil {
		return result, e
	}
	if e := ValidateDatabaseRestoreCleanup(op, result); e != nil {
		return result, e
	}
	if result.RestoreCleanup.State != "pending" || result.RestoreCleanup.WorkerState != "not_dispatched" {
		return result, nil
	}
	original := *result.RestoreCleanup
	var ignored map[string]any
	postErr := ex.Call(ctx, "POST", path+"/restore-cleanup", nil, &ignored)
	result = DatabaseResult{}
	if e := ex.Call(ctx, "GET", path, nil, &result); e != nil {
		return result, errors.Join(postErr, e)
	}
	if e := ValidateDatabaseRestoreCleanup(op, result); e != nil {
		return result, e
	}
	if !SameDatabaseRestoreCleanup(original, *result.RestoreCleanup) {
		return result, errors.New("原独立清理启动后数据决定发生变化")
	}
	return result, nil
}

func reconcileDatabaseRestoreCleanupOnce(ctx context.Context, s *Store, ex *ExecutorClient) {
	rows, e := s.DB.Query(`SELECT j.payload FROM mysql_jobs j JOIN mysql_databases d ON d.id=json_extract(j.payload,'$.database.id') WHERE j.kind='restore_database' AND json_extract(j.payload,'$.restore_confirmation.format')=2 AND j.state='cleanup_pending' AND d.status='cleanup_pending' AND j.rowid=(SELECT MAX(k.rowid) FROM mysql_jobs k WHERE json_extract(k.payload,'$.database.id')=d.id AND k.kind!='backup_database') ORDER BY j.updated_at LIMIT 20`)
	if e != nil {
		return
	}
	operations := []DatabaseOperation{}
	for rows.Next() {
		var raw string
		var op DatabaseOperation
		if rows.Scan(&raw) == nil && json.Unmarshal([]byte(raw), &op) == nil && WholeInstanceDatabaseRestore(op.Restore) {
			operations = append(operations, op)
		}
	}
	rows.Close()
	for _, op := range operations {
		if ctx.Err() != nil {
			return
		}
		r, e := observeOrStartDatabaseRestoreCleanup(ctx, ex, op)
		if e == nil {
			_ = s.FinishDatabase(op, r)
		}
	}
}

// Immutable Root data/access/ownership decision plus an observed cleanup phase.
// Core never treats pending as success or retries the original restore SQL.
type DatabaseRestoreCleanup struct {
	Format               int    `json:"format"`
	JobID                string `json:"job_id"`
	ReceiptBinding       string `json:"receipt_binding"`
	DataBinding          string `json:"data_binding"`
	AdministratorBinding string `json:"administrator_binding"`
	MaintenanceBinding   string `json:"maintenance_binding"`
	MaintenanceState     string `json:"maintenance_state,omitempty"`
	PreparationBinding   string `json:"preparation_binding,omitempty"`
	Outcome              string `json:"outcome"`
	Revision             int64  `json:"revision"`
	State                string `json:"state"`
	WorkerState          string `json:"worker_state,omitempty"`
}

func validDatabaseRestoreCleanupShape(c DatabaseRestoreCleanup) bool {
	for _, s := range []string{c.ReceiptBinding, c.DataBinding, c.AdministratorBinding} {
		if !mysqlBackupSHA.MatchString(s) {
			return false
		}
	}
	if c.Format == 1 {
		if !mysqlBackupSHA.MatchString(c.MaintenanceBinding) || c.MaintenanceState != "" || c.PreparationBinding != "" {
			return false
		}
	} else if c.Format != 2 || c.MaintenanceBinding != "" || c.MaintenanceState != "not_started" || !mysqlBackupSHA.MatchString(c.PreparationBinding) || c.Outcome != "original_preserved" {
		return false
	}
	if !ValidID(c.JobID) || c.Revision < 1 || c.Outcome != "committed" && c.Outcome != "original_restored" && c.Outcome != "original_preserved" || c.State != "pending" && c.State != "completed" {
		return false
	}
	switch c.WorkerState {
	case "", "not_dispatched", "dispatch_unconfirmed", "running", "interrupted", "completed":
		return c.State != "completed" || c.WorkerState == "completed"
	}
	return false
}

func ValidateDatabaseRestoreCleanup(op DatabaseOperation, r DatabaseResult) error {
	c := r.RestoreCleanup
	if r.RestoreNoWork != nil || !WholeInstanceDatabaseRestore(op.Restore) || op.Action != "restore_database" || op.PreviousDatabase == nil || c == nil || !validDatabaseRestoreCleanupShape(*c) || c.JobID != op.JobID || ValidateDatabaseRestoreConfirmation(op.Backup, op.Restore) != nil {
		return errors.New("没有本次整实例恢复完整结案回执")
	}
	revision := op.PreviousDatabase.Revision
	if c.Outcome == "committed" {
		revision = op.Database.Revision
	}
	if c.Revision != revision {
		return errors.New("原恢复数据决定修订不匹配")
	}
	if c.Format == 2 && !SameDatabaseBackup(r.Backup, DatabaseBackup{}) {
		return errors.New("维护尚未开始的清理回执不能声称已有操作前归档")
	}
	if c.Outcome != "original_preserved" && r.Backup.ID == "" {
		return errors.New("原提交或回滚结案缺少操作前归档")
	}
	if c.State == "pending" {
		if r.State != DatabaseRestoreCleanupPending || r.DatabaseStatus != DatabaseRestoreCleanupPending {
			return errors.New("清理未完成，不能宣称恢复任务完成")
		}
	} else {
		state := "failed"
		if c.Outcome == "committed" {
			state = "succeeded"
		}
		if r.State != state || r.DatabaseStatus != "ready" || state == "succeeded" && r.Error != "" || state == "failed" && r.Error == "" {
			return errors.New("原数据决定与最终任务/访问状态不一致")
		}
	}
	return nil
}

func SameDatabaseRestoreCleanup(a, b DatabaseRestoreCleanup) bool {
	a.State, a.WorkerState, b.State, b.WorkerState = "", "", "", ""
	return a == b
}

func MigrateDatabaseRestoreCleanup(db *sql.DB, at string) error {
	tx, e := db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var exists int
	if e = tx.QueryRow(`SELECT count(*) FROM schema_migrations WHERE version=64`).Scan(&exists); e != nil {
		return e
	}
	if exists == 0 {
		if _, e = tx.Exec(`CREATE TABLE IF NOT EXISTS mysql_restore_cleanup(job_id TEXT PRIMARY KEY REFERENCES mysql_jobs(id),receipt TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('pending','completed')),created_at TEXT NOT NULL,updated_at TEXT NOT NULL);DROP INDEX IF EXISTS one_active_mysql_job;CREATE UNIQUE INDEX one_active_mysql_job ON mysql_jobs(target_id) WHERE state IN ('queued','running','cleanup_pending');INSERT INTO schema_migrations(version,applied_at) VALUES(64,?)`, at); e != nil {
			return e
		}
	}
	var table, index string
	if e = tx.QueryRow(`SELECT sql FROM sqlite_master WHERE type='table' AND name='mysql_restore_cleanup'`).Scan(&table); e != nil {
		return e
	}
	if e = tx.QueryRow(`SELECT sql FROM sqlite_master WHERE type='index' AND name='one_active_mysql_job'`).Scan(&index); e != nil {
		return e
	}
	if table != "CREATE TABLE mysql_restore_cleanup(job_id TEXT PRIMARY KEY REFERENCES mysql_jobs(id),receipt TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('pending','completed')),created_at TEXT NOT NULL,updated_at TEXT NOT NULL)" || index != "CREATE UNIQUE INDEX one_active_mysql_job ON mysql_jobs(target_id) WHERE state IN ('queued','running','cleanup_pending')" {
		return errors.New("恢复清理迁移结构或任务保留索引变化，未放行")
	}
	return tx.Commit()
}

func finishDatabaseRestoreCleanup(tx *sql.Tx, op DatabaseOperation, r DatabaseResult) error {
	if e := ValidateDatabaseRestoreCleanup(op, r); e != nil {
		return e
	}
	var noWork int
	if e := tx.QueryRow("SELECT count(*) FROM mysql_restore_no_work WHERE job_id=?", op.JobID).Scan(&noWork); e != nil {
		return e
	}
	if noWork != 0 {
		return errors.New("原任务已按未开始恢复结案，不能改为管理员清理决定")
	}
	var raw, state, latest, oldError, oldSteps string
	if e := tx.QueryRow(`SELECT payload,state,error,steps FROM mysql_jobs WHERE id=?`, op.JobID).Scan(&raw, &state, &oldError, &oldSteps); e != nil {
		return e
	}
	var stored DatabaseOperation
	if json.Unmarshal([]byte(raw), &stored) != nil || !reflect.DeepEqual(stored, op) {
		return errors.New("原恢复操作载荷发生变化")
	}
	if e := tx.QueryRow(`SELECT id FROM mysql_jobs WHERE json_extract(payload,'$.database.id')=? AND kind!='backup_database' ORDER BY rowid DESC LIMIT 1`, op.Database.ID).Scan(&latest); e != nil {
		return e
	}
	if latest != op.JobID {
		return nil
	}
	c := *r.RestoreCleanup
	var priorRaw, priorState string
	e := tx.QueryRow(`SELECT receipt,state FROM mysql_restore_cleanup WHERE job_id=?`, op.JobID).Scan(&priorRaw, &priorState)
	first := errors.Is(e, sql.ErrNoRows)
	if e != nil && !first {
		return e
	}
	if !first {
		var prior DatabaseRestoreCleanup
		if json.Unmarshal([]byte(priorRaw), &prior) != nil || !validDatabaseRestoreCleanupShape(prior) || prior.State != priorState || !SameDatabaseRestoreCleanup(prior, c) {
			return errors.New("原清理回执或数据决定被替换")
		}
		if priorState == "completed" {
			return nil
		}
		steps, _ := json.Marshal(r.Steps)
		if prior == c && state == r.State && oldError == r.Error && oldSteps == string(steps) {
			return nil
		}
	}
	if first && (state == "succeeded" || state == DatabaseRestoreCleanupPending) {
		return errors.New("原结案历史缺失或不能更换")
	}
	d, e := scanLifecycleDatabase(tx.QueryRow(databaseLifecycleSelect+` WHERE d.id=?`, op.Database.ID))
	if e != nil {
		return e
	}
	revision := op.PreviousDatabase.Revision
	if !first {
		revision = c.Revision
	}
	if d.Revision != revision || first && d.Status != "updating" && d.Status != "needs_attention" || !first && (d.Status != DatabaseRestoreCleanupPending || state != DatabaseRestoreCleanupPending) {
		return errors.New("原数据库修订或清理保留状态已改变")
	}
	status := DatabaseRestoreCleanupPending
	if c.State == "completed" {
		status = "ready"
	}
	bytes, _ := json.Marshal(c)
	steps, _ := json.Marshal(r.Steps)
	now := Now()
	if first {
		if _, e = tx.Exec(`INSERT INTO mysql_restore_cleanup VALUES(?,?,?,?,?)`, op.JobID, string(bytes), c.State, now, now); e != nil {
			return e
		}
	} else {
		if _, e = tx.Exec(`UPDATE mysql_restore_cleanup SET receipt=?,state=?,updated_at=? WHERE job_id=? AND state='pending'`, string(bytes), c.State, now, op.JobID); e != nil {
			return e
		}
	}
	if _, e = tx.Exec(`UPDATE mysql_jobs SET state=?,error=?,steps=?,updated_at=? WHERE id=?`, r.State, r.Error, string(steps), now, op.JobID); e != nil {
		return e
	}
	if _, e = tx.Exec(`UPDATE mysql_databases SET status=? WHERE id=?`, status, op.Database.ID); e != nil {
		return e
	}
	if c.Outcome == "committed" {
		if _, e = tx.Exec(`INSERT INTO mysql_database_lifecycle(database_id,revision,last_job_id) VALUES(?,?,?) ON CONFLICT(database_id) DO UPDATE SET revision=excluded.revision,last_job_id=excluded.last_job_id`, op.Database.ID, c.Revision, op.JobID); e != nil {
			return e
		}
	}
	if r.Backup.ID != "" {
		b := r.Backup
		if b.ID != op.JobID || b.ServerID != op.Server.ID || b.DatabaseID != op.Database.ID || b.Version != op.Backup.Version || b.Bytes < 1 || !mysqlBackupSHA.MatchString(b.SHA256) {
			return errors.New("原操作前备份与清理回执不匹配")
		}
		provenance, e := DatabaseBackupProvenanceJSON(b)
		if e != nil {
			return e
		}
		if _, e = tx.Exec(`INSERT INTO mysql_backups(`+DatabaseBackupColumns+`) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`, b.ID, b.DatabaseID, b.ServerID, b.Version, b.Bytes, b.SHA256, b.CreatedAt, provenance); e != nil {
			return e
		}
		actual, e := ScanDatabaseBackup(tx.QueryRow(`SELECT `+DatabaseBackupColumns+` FROM mysql_backups WHERE id=?`, b.ID))
		if e != nil || !SameDatabaseBackup(actual, b) {
			return errors.New("原操作前归档登记已变化")
		}
	}
	_, e = tx.Exec(`INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES('executor','mysql.restore_database',?,?,?)`, op.Server.Name, r.State, now)
	return e
}
