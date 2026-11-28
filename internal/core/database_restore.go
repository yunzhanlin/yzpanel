package core

import (
	"context"
	"database/sql"
	"errors"
	"local/panel/internal/runtimecatalog"
)

func observeOrSubmitDatabaseRestore(ctx context.Context, ex *ExecutorClient, op DatabaseOperation, result *DatabaseResult) error {
	path := "/v1/databases/jobs/" + op.JobID
	err := ex.Call(ctx, "GET", path, nil, result)
	if err == nil {
		return validObservedDatabaseRestoreFor(op, *result)
	}
	var status *ExecutorHTTPError
	if !errors.As(err, &status) || status.Status != 404 {
		return err
	}
	postErr := ex.Call(ctx, "POST", "/v1/databases/jobs", op, result)
	// A lost POST reply is observed using the original durable ID, never retried
	// as another submission in this worker pass.
	*result = DatabaseResult{}
	if err = ex.Call(ctx, "GET", path, nil, result); err == nil {
		return validObservedDatabaseRestoreFor(op, *result)
	}
	return errors.Join(postErr, err)
}
func validObservedDatabaseRestore(r DatabaseResult) error {
	switch r.State {
	case "queued", "running", "succeeded", "failed":
		return nil
	case DatabaseRestoreCleanupPending:
		if r.RestoreCleanup != nil && validDatabaseRestoreCleanupShape(*r.RestoreCleanup) && r.RestoreCleanup.State == "pending" && r.DatabaseStatus == DatabaseRestoreCleanupPending {
			return nil
		}
	}
	return errors.New("原恢复任务没有可核对的持久状态，未把裸成功回复当作完成")
}

func validObservedDatabaseRestoreFor(op DatabaseOperation, r DatabaseResult) error {
	if r.RestoreNoWork != nil {
		return ValidateDatabaseRestoreNoWork(op, r)
	}
	if e := validObservedDatabaseRestore(r); e != nil {
		return e
	}
	if r.RestoreCleanup != nil || r.State == DatabaseRestoreCleanupPending {
		return ValidateDatabaseRestoreCleanup(op, r)
	}
	return nil
}

type DatabaseRestoreConfirmation struct {
	Format                    int  `json:"format"`
	CurrentTargetConditions   bool `json:"current_target_conditions"`
	PauseInstanceEvents       bool `json:"pause_instance_events"`
	DisconnectInstanceClients bool `json:"disconnect_instance_clients,omitempty"`
	LockInstanceAccounts      bool `json:"lock_instance_accounts,omitempty"`
}

func WholeInstanceDatabaseRestore(c *DatabaseRestoreConfirmation) bool {
	return c != nil && c.Format == 2 && c.PauseInstanceEvents && c.DisconnectInstanceClients && c.LockInstanceAccounts
}

func ValidateDatabaseRestoreConfirmation(b DatabaseBackup, c *DatabaseRestoreConfirmation) error {
	if c == nil || c.Format != 1 && c.Format != 2 || !c.PauseInstanceEvents {
		return errors.New("请明确确认恢复期间暂停本实例所有数据库的事件调度")
	}
	if c.Format == 1 && (c.DisconnectInstanceClients || c.LockInstanceAccounts) || c.Format == 2 && !WholeInstanceDatabaseRestore(c) {
		return errors.New("整实例恢复须单独确认断开全部客户端、临时锁定账号并暂停事件，旧确认不会扩大授权")
	}
	if err := ValidateDatabaseBackupProvenance(b); err != nil {
		return err
	}
	unknown := b.Provenance == nil || b.Provenance.StoredObjectsJSON == ""
	if c.CurrentTargetConditions != unknown {
		return errors.New("旧归档未知条件须单独确认使用当前目标条件；已有来源不能替换为当前条件")
	}
	return nil
}

// Historical restore records without a confirmation retain their historical
// interpretation. Every NEW restore queue request requires the guarded protocol.
func GuardedDatabaseReplacement(op DatabaseOperation) bool {
	return op.Action == "overwrite_database" || op.Action == "restore_database" && op.Restore != nil
}

func sameDatabaseRestoreRequest(old, in DatabaseOperation) bool {
	if old.Action != "restore_database" || in.Action != old.Action || old.Restore == nil || in.Restore == nil || *old.Restore != *in.Restore || old.PreviousDatabase == nil || old.PreviousDatabase.Revision != in.Database.Revision || old.Server.ID != in.Server.ID || old.Database.ID != in.Database.ID || old.Backup.ID != in.Backup.ID || in.TargetServer != (DatabaseServer{}) || in.TargetDatabase != (Database{}) || in.Import != nil || in.Account != nil || in.PreviousAccount != nil || in.SourceMariaDB != nil || in.BackupConsistency != "" {
		return false
	}
	// HTTP carries only the selected identity; canonical content is resolved once
	// inside the transaction. Typed callers carrying content must match it too.
	if in.Backup.Bytes != 0 || in.Backup.SHA256 != "" || in.Backup.Version != "" || in.Backup.Provenance != nil {
		return SameDatabaseBackup(old.Backup, in.Backup)
	}
	return in.Backup.ServerID == old.Server.ID && in.Backup.DatabaseID == old.Database.ID
}

func queueDatabaseRestore(tx *sql.Tx, op *DatabaseOperation) error {
	if !ValidID(op.Backup.ID) || op.Backup.DatabaseID != op.Database.ID || op.Backup.ServerID != op.Server.ID || op.Import != nil || op.PreviousDatabase != nil || op.Account != nil || op.PreviousAccount != nil || op.SourceMariaDB != nil || op.TargetServer != (DatabaseServer{}) || op.TargetDatabase != (Database{}) {
		return errors.New("恢复源或目标绑定无效")
	}
	b, err := ScanDatabaseBackup(tx.QueryRow(`SELECT `+DatabaseBackupColumns+` FROM mysql_backups WHERE id=?`, op.Backup.ID))
	if err != nil || b.ServerID != op.Server.ID || b.DatabaseID != op.Database.ID || b.Bytes < 1 || b.Bytes > 4<<30 || !mysqlBackupSHA.MatchString(b.SHA256) {
		return errors.New("原归档尚未就绪或不属于该数据库")
	}
	r, _ := runtimecatalog.Find(op.Server.ReleaseID)
	if b.Version != r.Version {
		return errors.New("备份精确版本与目标实例不一致，请使用迁移流程")
	}
	if (op.Backup.Bytes != 0 || op.Backup.SHA256 != "" || op.Backup.Version != "" || op.Backup.Provenance != nil) && !SameDatabaseBackup(b, op.Backup) {
		return errors.New("原备份内容或来源已变化")
	}
	if err = ValidateDatabaseRestoreConfirmation(b, op.Restore); err != nil {
		return err
	}
	d, err := scanLifecycleDatabase(tx.QueryRow(databaseLifecycleSelect+` WHERE d.id=?`, op.Database.ID))
	if err != nil {
		return err
	}
	if d.Status != "ready" || d.ServerID != op.Server.ID || d.Name != op.Database.Name || d.Revision != op.Database.Revision {
		return errors.New("确认后的目标数据库已变化，请刷新并重新确认")
	}
	refs, err := databaseAccountReferences(tx, d.ID)
	if err != nil {
		return err
	}
	for _, ref := range refs {
		if !WholeInstanceDatabaseRestore(op.Restore) && ref.Status != "quarantined" {
			return errors.New("请先回收引用此库的独立账号或解除其授权")
		}
	}
	op.Backup = b
	op.PreviousDatabase = &d
	op.Database = d
	op.Database.Revision++
	op.Database.Status = "ready"
	_, err = tx.Exec(`UPDATE mysql_databases SET status='updating' WHERE id=?`, d.ID)
	return err
}
