//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"local/panel/internal/runtimecatalog"
	"os"
	"path/filepath"
)

type mysqlRestoreCutover struct {
	Plan               mysqlRestoreRehearsalPlan `json:"plan"`
	OriginalEventState string                    `json:"original_event_state"`
	Validation         *mysqlRehearsalValidation `json:"validation,omitempty"`
	Data               *mysqlWholeRestoreData    `json:"whole_data,omitempty"`
}

func validDatabaseRestoreOperation(op core.DatabaseOperation) bool {
	if op.RestoreRuntime != nil && (!core.WholeInstanceDatabaseRestore(op.Restore) || !core.ValidDatabaseRestoreRuntime(op.RestoreRuntime)) {
		return false
	}
	if op.Action != "restore_database" || !core.ValidID(op.JobID) || !core.ValidDatabaseServer(op.Server) || op.PreviousDatabase == nil || op.Import != nil || op.Account != nil || op.PreviousAccount != nil || op.SourceMariaDB != nil || op.TargetServer != (core.DatabaseServer{}) || op.TargetDatabase != (core.Database{}) || op.BackupConsistency != "" || core.ValidateDatabaseRestoreConfirmation(op.Backup, op.Restore) != nil {
		return false
	}
	old := *op.PreviousDatabase
	if !core.ValidID(old.ID) || old.ServerID != op.Server.ID || !core.ValidDatabaseName(old.Name) || old.Username != "db_"+old.ID[:20] || old.Status != "ready" || old.Revision < 1 {
		return false
	}
	expected := old
	expected.Revision++
	expected.LastJobID = op.JobID
	r, _ := runtimecatalog.Find(op.Server.ReleaseID)
	b := op.Backup
	return sameLifecycleDatabase(expected, op.Database) && validBackupIdentity(b) && b.ServerID == op.Server.ID && b.DatabaseID == old.ID && b.Version == r.Version && b.Bytes <= 4<<30
}
func validMySQLRestoreCutover(j mysqlOverwriteJournal) bool {
	r := j.Restore
	if r == nil || !validRestoreRehearsalPlan(r.Plan) || !sameOverwriteOperation(r.Plan.Operation, j.Operation) || !validMySQLRestoreEventState(r.OriginalEventState) {
		return false
	}
	if j.Operation.Restore == nil || r.Plan.ConfirmedCurrentTarget != j.Operation.Restore.CurrentTargetConditions {
		return false
	}
	if r.Validation == nil {
		return j.Phase != "importing" && j.Phase != "imported" && j.Phase != "completed" && j.Phase != "rolling_back"
	}
	v := r.Validation
	objects, _, err := mySQLRehearsalDefinerInventory(r.Plan.Request)
	if err != nil {
		return false
	}
	if objects != nil && (objects.Views != v.Views || objects.Routines != v.Routines || objects.Triggers != v.Triggers || objects.Events != v.Events) {
		return false
	}
	version, charset, collation, _, base, nonTxn := mySQLRehearsalSchemaConditions(r.Plan.Request)
	return v.Version == version && v.Database == j.Operation.Database.Name && v.CharacterSet == charset && v.Collation == collation && v.Rows >= 0 && v.BaseTables >= 0 && v.NonTransactionalTables >= 0 && v.NonTransactionalTables <= v.BaseTables && (base < 0 || v.BaseTables == base) && (nonTxn < 0 || v.NonTransactionalTables == nonTxn) && len(v.RowSum) == 64 && core.ValidID(v.RowSum[:32]) && core.ValidID(v.RowSum[32:]) && len(v.DefinitionSHA256) == 64 && core.ValidID(v.DefinitionSHA256[:32]) && core.ValidID(v.DefinitionSHA256[32:]) && v.Views >= 0 && v.Routines >= 0 && v.Triggers >= 0 && v.Events >= 0
}
func pauseRestoreEvents(ctx context.Context, j mysqlOverwriteJournal) error {
	if j.Restore == nil {
		return nil
	}
	if !validOverwriteJournal(j) {
		return errors.New("原恢复守卫无效，未暂停事件")
	}
	return pauseAndDrainMySQLRestoreEvents(ctx, func(c context.Context, sql string) (string, error) { return mysqlQuery(c, j.Operation.Server, sql) }, j.Restore.OriginalEventState)
}
func finishRestoreEvents(ctx context.Context, j mysqlOverwriteJournal) error {
	if j.Restore == nil {
		return nil
	}
	if !validOverwriteJournal(j) {
		return errors.New("原恢复守卫无效，未重开事件")
	}
	return restoreMySQLRestoreEventState(ctx, func(c context.Context, sql string) (string, error) { return mysqlQuery(c, j.Operation.Server, sql) }, j.Restore.OriginalEventState)
}

// Data/access recovery never waits for deletion of the private rehearsal tree.
// The pinned helper owns it; pending work retains its existing runtime references.
func finishDatabaseRestoreRehearsal(ctx context.Context, j mysqlOverwriteJournal, add func(string)) error {
	if j.Restore == nil {
		return nil
	}
	if !validOverwriteJournal(j) {
		return errors.New("原恢复守卫无效，未清理演练")
	}
	in := j.Restore.Plan.Request
	dir := filepath.Join(mysqlRehearsals, in.AttemptID)
	_, e := readMySQLRehearsal(dir, in)
	if errors.Is(e, os.ErrNotExist) {
		// A full guard may precede any private-instance start. Only an entirely
		// absent attempt is harmless; an existing/partial directory is not adopted.
		if _, statErr := os.Lstat(dir); errors.Is(statErr, os.ErrNotExist) {
			return nil
		}
	}
	if e != nil {
		return e
	}
	if e = stopMySQLRehearsalAt(ctx, mysqlRehearsals, in); e != nil {
		return e
	}
	status, e := StartMySQLRehearsalCleanup(ctx, in.AttemptID, false)
	if e != nil {
		return e
	}
	if status.Committed {
		add("原隔离演练数据与临时凭据已按清单清理")
	} else {
		add("原隔离演练已停止，独立清理任务继续核对；没有重放导入")
	}
	return nil
}
