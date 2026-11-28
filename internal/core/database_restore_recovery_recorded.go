package core

import "time"

// A persisted delivery is historical data evidence, never a substitute for
// Root's current process observation or authority to dispatch another worker.
type databaseRestoreRecoveryRecordedResult struct {
	Basis        string `json:"basis"`
	JobID        string `json:"job_id"`
	OperationSHA string `json:"operation_SHA256"`
	RequestID    string `json:"request_id"`
	RecordedAt   string `json:"recorded_at"`
	ResultState  string `json:"result_state"`
	Outcome      string `json:"outcome"`
	Revision     int64  `json:"revision"`
	CleanupState string `json:"cleanup_state"`
}

func recordedDatabaseRestoreRecoveryResult(op DatabaseOperation, all []DatabaseRestoreRecoveryControl) *databaseRestoreRecoveryRecordedResult {
	if !validDatabaseRestoreRecoveryOperation(op) || len(all) == 0 || len(all) > 16 {
		return nil
	}
	last := all[len(all)-1]
	if _, e := time.Parse(time.RFC3339, last.UpdatedAt); e != nil {
		return nil
	}
	seen := map[string]bool{}
	for _, r := range all {
		if seen[r.ID] || r.ID != r.Request.ID || !ValidID(r.ID) || r.State != "completed" || r.Completion == nil || r.Completion.Result.DatabaseStatus != "ready" || validateDatabaseRestoreRecoveryControl(op, r) != nil {
			return nil
		}
		seen[r.ID] = true
	}
	result := last.Completion.Result
	recorded := &databaseRestoreRecoveryRecordedResult{Basis: "completed_control", JobID: op.JobID, OperationSHA: DatabaseRestoreOperationSHA256(op), RequestID: last.ID, RecordedAt: last.UpdatedAt, ResultState: result.State}
	if result.RestoreNoWork != nil {
		if ValidateDatabaseRestoreNoWork(op, result) != nil {
			return nil
		}
		recorded.Outcome, recorded.Revision, recorded.CleanupState = "original_preserved", result.RestoreNoWork.Revision, "not_required"
	} else {
		if ValidateDatabaseRestoreCleanup(op, result) != nil || result.RestoreCleanup.State != "completed" {
			return nil
		}
		recorded.Outcome, recorded.Revision, recorded.CleanupState = result.RestoreCleanup.Outcome, result.RestoreCleanup.Revision, "completed"
	}
	// Every old control must have received the same data decision. Do not hide
	// an outstanding or conflicting delivery behind an earlier completed row.
	for _, r := range all {
		prior := r.Completion.Result
		if prior.State != result.State || !SameDatabaseBackup(prior.Backup, result.Backup) {
			return nil
		}
		if result.RestoreNoWork != nil {
			if prior.RestoreNoWork == nil || *prior.RestoreNoWork != *result.RestoreNoWork {
				return nil
			}
		} else if prior.RestoreCleanup == nil || prior.RestoreCleanup.State != "completed" || !SameDatabaseRestoreCleanup(*prior.RestoreCleanup, *result.RestoreCleanup) {
			return nil
		}
	}
	return recorded
}
