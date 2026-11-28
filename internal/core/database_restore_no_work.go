package core

import (
	"database/sql"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"time"
)

const DatabaseRestoreNoWorkBasis = "fenced_no_administrator_no_restore_state"

type DatabaseRestoreNoWork struct {
	Format          int    `json:"format"`
	JobID           string `json:"job_id"`
	Basis           string `json:"basis"`
	OperationSHA256 string `json:"operation_sha256"`
	DatabaseSHA256  string `json:"database_sha256"`
	ReceiptBinding  string `json:"receipt_binding"`
	Revision        int64  `json:"revision"`
}

func DatabaseRestoreOperationSHA256(op DatabaseOperation) string {
	raw, _ := json.Marshal(op)
	return Hash(string(raw))
}
func DatabaseRestoreOriginalSHA256(op DatabaseOperation) string {
	raw, _ := json.Marshal(op.PreviousDatabase)
	return Hash(string(raw))
}

func ValidateDatabaseRestoreNoWork(op DatabaseOperation, r DatabaseResult) error {
	c := r.RestoreNoWork
	if op.Action != "restore_database" || !WholeInstanceDatabaseRestore(op.Restore) || op.PreviousDatabase == nil || !ValidID(op.JobID) || ValidateDatabaseRestoreConfirmation(op.Backup, op.Restore) != nil || c == nil || c.Format != 1 || c.JobID != op.JobID || c.Basis != DatabaseRestoreNoWorkBasis || !mysqlBackupSHA.MatchString(c.ReceiptBinding) || c.OperationSHA256 != DatabaseRestoreOperationSHA256(op) || c.DatabaseSHA256 != DatabaseRestoreOriginalSHA256(op) || c.Revision != op.PreviousDatabase.Revision || c.Revision < 1 || r.RestoreCleanup != nil || r.Backup != (DatabaseBackup{}) || r.State != "failed" || r.DatabaseStatus != "ready" || r.Error == "" {
		return errors.New("没有本次未开始恢复的完整独立结案证明")
	}
	return nil
}

const databaseRestoreNoWorkDDL = "CREATE TABLE mysql_restore_no_work(job_id TEXT PRIMARY KEY REFERENCES mysql_jobs(id),receipt TEXT NOT NULL,created_at TEXT NOT NULL)"

func MigrateDatabaseRestoreNoWork(db *sql.DB, at string) error {
	if _, e := time.Parse(time.RFC3339, at); e != nil {
		return e
	}
	tx, e := db.Begin()
	if e != nil {
		return e
	}
	defer tx.Rollback()
	var applied int
	if e = tx.QueryRow("SELECT count(*) FROM schema_migrations WHERE version=65").Scan(&applied); e != nil {
		return e
	}
	if applied == 0 {
		if _, e = tx.Exec(databaseRestoreNoWorkDDL); e != nil {
			return e
		}
		if _, e = tx.Exec("INSERT INTO schema_migrations(version,applied_at) VALUES(65,?)", at); e != nil {
			return e
		}
	}
	var ddl string
	if e = tx.QueryRow("SELECT sql FROM sqlite_master WHERE type='table' AND name='mysql_restore_no_work'").Scan(&ddl); e != nil {
		return e
	}
	if applied > 1 || ddl != databaseRestoreNoWorkDDL {
		return errors.New("未开始恢复结案迁移结构变化，未放行")
	}
	return tx.Commit()
}

func finishDatabaseRestoreNoWork(tx *sql.Tx, op DatabaseOperation, r DatabaseResult) error {
	if e := ValidateDatabaseRestoreNoWork(op, r); e != nil {
		return e
	}
	var raw, state, priorError string
	if e := tx.QueryRow("SELECT payload,state,error FROM mysql_jobs WHERE id=?", op.JobID).Scan(&raw, &state, &priorError); e != nil {
		return e
	}
	var saved DatabaseOperation
	if json.Unmarshal([]byte(raw), &saved) != nil || !reflect.DeepEqual(saved, op) {
		return errors.New("原未开始恢复任务载荷变化")
	}
	var priorRaw string
	e := tx.QueryRow("SELECT receipt FROM mysql_restore_no_work WHERE job_id=?", op.JobID).Scan(&priorRaw)
	if e == nil {
		var prior DatabaseRestoreNoWork
		if json.Unmarshal([]byte(priorRaw), &prior) != nil || prior != *r.RestoreNoWork || state != "failed" {
			return errors.New("原未开始恢复证明或终态发生变化")
		}
		return nil // No refresh, audit or later database revision write.
	}
	if !errors.Is(e, sql.ErrNoRows) {
		return e
	}
	if state != "queued" && state != "running" && state != "failed" && state != "needs_attention" {
		return errors.New("原恢复任务已有其他结案结果")
	}
	var latest string
	if e = tx.QueryRow(`SELECT id FROM mysql_jobs WHERE json_extract(payload,'$.database.id')=? AND kind!='backup_database' ORDER BY rowid DESC LIMIT 1`, op.Database.ID).Scan(&latest); e != nil {
		return e
	}
	if latest != op.JobID {
		return nil
	}
	var cleanup int
	if e = tx.QueryRow("SELECT count(*) FROM mysql_restore_cleanup WHERE job_id=?", op.JobID).Scan(&cleanup); e != nil || cleanup != 0 {
		return errors.New("原任务已有管理员清理决定，不能改为未开始")
	}
	d, e := scanLifecycleDatabase(tx.QueryRow(databaseLifecycleSelect+" WHERE d.id=?", op.Database.ID))
	if e != nil {
		return e
	}
	old := *op.PreviousDatabase
	if d.ID != old.ID || d.ServerID != old.ServerID || d.Name != old.Name || d.Username != old.Username || d.Revision != old.Revision || d.Status != "updating" && d.Status != "needs_attention" {
		return errors.New("原未开始任务的目标修订或保留状态变化")
	}
	proof, _ := json.Marshal(r.RestoreNoWork)
	if priorError != "" && !strings.Contains(r.Error, priorError) {
		r.Error = priorError + "；" + r.Error
	}
	steps, _ := json.Marshal(r.Steps)
	now := Now()
	if _, e = tx.Exec("INSERT INTO mysql_restore_no_work VALUES(?,?,?)", op.JobID, string(proof), now); e != nil {
		return e
	}
	if _, e = tx.Exec("UPDATE mysql_jobs SET state='failed',error=?,steps=?,updated_at=? WHERE id=?", r.Error, string(steps), now, op.JobID); e != nil {
		return e
	}
	if _, e = tx.Exec("UPDATE mysql_databases SET status='ready' WHERE id=?", op.Database.ID); e != nil {
		return e
	}
	_, e = tx.Exec("INSERT INTO audit_logs(actor,action,target,result,created_at) VALUES('executor','mysql.restore_not_started',?,'failed_no_data_change',?)", op.Server.Name, now)
	return e
}
