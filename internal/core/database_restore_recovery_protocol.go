package core

import "errors"

const MySQLWholeRestoreRecoveryProtocol = "mysql.whole_restore_recovery.v1"

// This capability is separate from the original operation/runtime shape. Adding
// recovery control must not change the hash of an already admitted restore.
type DatabaseRestoreRecoveryCapability struct {
	Format   int                    `json:"format"`
	Protocol string                 `json:"protocol"`
	Runtime  DatabaseRestoreRuntime `json:"runtime"`
}

func ValidDatabaseRestoreRecoveryCapability(c DatabaseRestoreRecoveryCapability) bool {
	return c.Format == 1 && c.Protocol == MySQLWholeRestoreRecoveryProtocol && ValidDatabaseRestoreRuntime(&c.Runtime)
}

type DatabaseRestoreRecoveryRequest struct {
	ID           string `json:"request_id"`
	AfterWorker  string `json:"after_worker,omitempty"`
	OperationSHA string `json:"operation_SHA256"`
}

type DatabaseRestoreRecoveryDataStatus struct {
	DataBasis     string `json:"data_basis,omitempty"`
	ResultState   string `json:"result_state,omitempty"`
	ResultError   string `json:"result_error,omitempty"`
	JobID         string `json:"job_id"`
	State         string `json:"state"`
	OriginalState string `json:"original_state"`
	OriginalError string `json:"original_error,omitempty"`
	Outcome       string `json:"outcome,omitempty"`
	Revision      int64  `json:"revision,omitempty"`
	CleanupState  string `json:"cleanup_state,omitempty"`
}

type DatabaseRestoreRecoveryWorkStatus struct {
	Recovery       DatabaseRestoreRecoveryDataStatus `json:"recovery"`
	State          string                            `json:"state"`
	RequestID      string                            `json:"request_id,omitempty"`
	WorkerID       string                            `json:"worker_id,omitempty"`
	LatestWorkerID string                            `json:"latest_worker_id,omitempty"`
	WorkerState    string                            `json:"worker_state,omitempty"`
	WorkerErrorSHA string                            `json:"worker_error_SHA256,omitempty"`
	OperationSHA   string                            `json:"operation_SHA256"`
	Quiescent      bool                              `json:"worker_quiescent"`
}

func ValidDatabaseRestoreRecoveryRequest(r DatabaseRestoreRecoveryRequest, op DatabaseOperation) bool {
	return ValidID(r.ID) && (r.AfterWorker == "" || ValidID(r.AfterWorker)) && r.OperationSHA == DatabaseRestoreOperationSHA256(op) && validDatabaseRestoreRecoveryOperation(op)
}

func validDatabaseRestoreRecoveryOperation(op DatabaseOperation) bool {
	return ValidID(op.JobID) && op.Action == "restore_database" && WholeInstanceDatabaseRestore(op.Restore) && ValidDatabaseRestoreRuntime(op.RestoreRuntime) && op.PreviousDatabase != nil && op.PreviousDatabase.Revision > 0 && op.Database.Revision == op.PreviousDatabase.Revision+1 && op.Database.LastJobID == op.JobID && op.Database.ID == op.PreviousDatabase.ID && op.Database.ServerID == op.Server.ID && ValidateDatabaseRestoreConfirmation(op.Backup, op.Restore) == nil
}

// requestID is empty for the read-only latest view. A request-scoped response
// MUST name that same original request, never just a newer worker on the job.
func ValidateDatabaseRestoreRecoveryStatus(op DatabaseOperation, s DatabaseRestoreRecoveryWorkStatus, requestID string) error {
	if !validDatabaseRestoreRecoveryOperation(op) || s.OperationSHA != DatabaseRestoreOperationSHA256(op) || s.Recovery.JobID != op.JobID || len(s.Recovery.OriginalError) > 32768 {
		return errors.New("原恢复状态没有绑定相同完整操作")
	}
	r := s.Recovery
	if r.DataBasis != "" {
		if r.DataBasis != "original_job_result" || r.State != "recovered" || r.OriginalState != "" || r.OriginalError != "" || len(r.ResultError) > 32768 || s.WorkerID != "" {
			return errors.New("正常结案投影不能伪造独立恢复或原工作历史")
		}
		switch r.ResultState {
		case "succeeded":
			if r.Outcome != "committed" || r.CleanupState != "completed" || r.ResultError != "" {
				return errors.New("正常成功结案与数据决定不符")
			}
		case "failed":
			if r.Outcome != "original_restored" && r.Outcome != "original_preserved" || r.ResultError == "" || r.CleanupState != "" && r.CleanupState != "completed" {
				return errors.New("正常失败结案与数据决定不符")
			}
		case DatabaseRestoreCleanupPending:
			if r.CleanupState != "pending" {
				return errors.New("正常清理尚未完成，不能投影为结束")
			}
		default:
			return errors.New("正常结案投影缺少明确任务状态")
		}
	} else if r.ResultState != "" || r.ResultError != "" {
		return errors.New("独立恢复不能混入正常任务投影")
	}
	switch r.State {
	case "not_started":
		if r.OriginalState != "" || r.OriginalError != "" || r.Outcome != "" || r.Revision != 0 || r.CleanupState != "" {
			return errors.New("尚未开始的恢复不能含完成或原工作凭据")
		}
	case "prepared", "recovered":
		if r.DataBasis == "" && r.OriginalState != "queued" && r.OriginalState != "running" && r.OriginalState != "failed" {
			return errors.New("原恢复历史状态无效")
		}
		if r.State == "prepared" {
			if r.Outcome != "" || r.Revision != 0 || r.CleanupState != "" {
				return errors.New("恢复未结案，不能带完成决定")
			}
		} else {
			revision := op.PreviousDatabase.Revision
			if r.Outcome == "committed" {
				revision = op.Database.Revision
			} else if r.Outcome != "original_restored" && r.Outcome != "original_preserved" {
				return errors.New("原恢复数据决定未知")
			}
			if r.Revision != revision || r.CleanupState != "pending" && r.CleanupState != "completed" && (r.CleanupState != "" || r.Outcome != "original_preserved") {
				return errors.New("原恢复修订或清理决定矛盾")
			}
		}
	default:
		return errors.New("原恢复阶段未知")
	}
	if requestID != "" && (!ValidID(requestID) || s.RequestID != requestID) {
		return errors.New("状态不是原恢复控制请求")
	}
	if s.WorkerErrorSHA != "" && !mysqlBackupSHA.MatchString(s.WorkerErrorSHA) {
		return errors.New("原工作错误摘要无效")
	}
	if s.WorkerID == "" {
		if requestID != "" || s.RequestID != "" || s.LatestWorkerID != "" || s.WorkerState != "" || s.WorkerErrorSHA != "" || !s.Quiescent || s.State != "not_dispatched" && s.State != "completed" || (s.State == "completed") != (r.State == "recovered") {
			return errors.New("没有工作身份的状态不能声称运行或接续")
		}
		return nil
	}
	if !ValidID(s.RequestID) || !ValidID(s.WorkerID) || !ValidID(s.LatestWorkerID) || r.State == "not_started" {
		return errors.New("原恢复工作身份不完整")
	}
	switch s.WorkerState {
	case "", "dispatching", "running", "succeeded", "failed":
	default:
		return errors.New("原工作回执状态未知")
	}
	if (s.WorkerState == "failed") != (s.WorkerErrorSHA != "") || s.WorkerState == "succeeded" && r.State != "recovered" {
		return errors.New("原工作回执缺少相同错误或数据决定")
	}
	switch s.State {
	case "running":
		if !s.Quiescent {
			return nil
		}
	case "dispatch_unconfirmed":
		if s.WorkerState == "" || s.WorkerState == "dispatching" {
			return nil
		}
	case "interrupted":
		if s.WorkerState != "succeeded" && s.Quiescent {
			return nil
		}
	case "completed":
		if s.WorkerState == "succeeded" && r.State == "recovered" && s.Quiescent {
			return nil
		}
	}
	return errors.New("原工作进程与持久回执状态矛盾")
}

// Projection only: the Root caller must first observe its ORIGINAL durable
// no-work/cleanup authority. A terminal outer state alone is never enough.
// No recovery controller, worker or invented original failure is created.
func ProjectDatabaseRestoreOriginalResult(op DatabaseOperation, result DatabaseResult) (DatabaseRestoreRecoveryWorkStatus, error) {
	var out DatabaseRestoreRecoveryWorkStatus
	if !validDatabaseRestoreRecoveryOperation(op) {
		return out, errors.New("正常结案投影缺少原完整操作")
	}
	r := DatabaseRestoreRecoveryDataStatus{JobID: op.JobID, State: "recovered", DataBasis: "original_job_result", ResultState: result.State, ResultError: result.Error}
	if result.RestoreNoWork != nil {
		if e := ValidateDatabaseRestoreNoWork(op, result); e != nil {
			return out, e
		}
		r.Outcome, r.Revision = "original_preserved", result.RestoreNoWork.Revision
	} else {
		if e := ValidateDatabaseRestoreCleanup(op, result); e != nil {
			return out, e
		}
		r.Outcome, r.Revision, r.CleanupState = result.RestoreCleanup.Outcome, result.RestoreCleanup.Revision, result.RestoreCleanup.State
	}
	out = DatabaseRestoreRecoveryWorkStatus{OperationSHA: DatabaseRestoreOperationSHA256(op), Quiescent: true, State: "completed", Recovery: r}
	return out, ValidateDatabaseRestoreRecoveryStatus(op, out, "")
}
