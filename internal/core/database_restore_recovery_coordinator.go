package core

import (
	"context"
	"errors"
	"net/http"
)

type databaseRestoreRecoveryRuntimeCheck func(context.Context, *ExecutorClient) (DatabaseRestoreRuntime, error)

func (s *Store) databaseRestoreRecoveryControls(job string) ([]DatabaseRestoreRecoveryControl, error) {
	if !ValidID(job) {
		return nil, errors.New("原恢复任务编号无效")
	}
	rows, e := s.DB.Query(databaseRestoreRecoverySelect+" WHERE job_id=? ORDER BY rowid LIMIT 17", job)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	all := []DatabaseRestoreRecoveryControl{}
	for rows.Next() {
		r, e := scanDatabaseRestoreRecovery(rows)
		if e != nil {
			return nil, e
		}
		all = append(all, r)
	}
	if e = rows.Err(); e != nil || len(all) > 16 {
		return nil, errors.New("原恢复控制历史无法完整核对")
	}
	return all, nil
}

func (s *Store) noteDatabaseRestoreRecoveryError(r DatabaseRestoreRecoveryControl, message string) error {
	// Only bounded local messages are passed here. Do not retain transport
	// bodies, credentials or a fresh interpretation of an old interrupted row.
	if len(message) > 4096 || message == "" {
		return errors.New("恢复控制观察提示无效")
	}
	current, e := s.DatabaseRestoreRecoveryControl(r.ID)
	if e != nil || current.Request != r.Request || current.JobID != r.JobID {
		return errors.New("原控制请求身份无法核对")
	}
	if current.State != "pending" || current.LastError == message {
		return nil
	}
	_, e = s.DB.Exec("UPDATE mysql_restore_recovery_requests SET last_error=?,updated_at=? WHERE id=? AND state='pending'", message, Now(), r.ID)
	return e
}

func executorExactNotFound(e error) bool {
	var status *ExecutorHTTPError
	return errors.As(e, &status) && status.Status == http.StatusNotFound
}

// A missing Root admission is distinct from a damaged controller. Only an
// exact 404 on the original job provides this non-SQL, not-started view. It
// cannot release data; the existing abort protocol must first close that job.
func readDatabaseRestoreRecoveryLatest(ctx context.Context, ex *ExecutorClient, op DatabaseOperation) (DatabaseRestoreRecoveryWorkStatus, error) {
	var root DatabaseRestoreRecoveryWorkStatus
	if ex == nil || !validDatabaseRestoreRecoveryOperation(op) {
		return root, errors.New("原恢复服务或操作无效")
	}
	e := ex.Call(ctx, "GET", "/v1/databases/jobs/"+op.JobID+"/restore-recovery", nil, &root)
	if e == nil {
		return root, ValidateDatabaseRestoreRecoveryStatus(op, root, "")
	}
	var original DatabaseResult
	if missing := ex.Call(ctx, "GET", "/v1/databases/jobs/"+op.JobID, nil, &original); executorExactNotFound(missing) {
		return DatabaseRestoreRecoveryWorkStatus{OperationSHA: DatabaseRestoreOperationSHA256(op), Quiescent: true, State: "not_dispatched", Recovery: DatabaseRestoreRecoveryDataStatus{JobID: op.JobID, State: "not_started"}}, nil
	}
	return DatabaseRestoreRecoveryWorkStatus{}, errors.New("原恢复状态暂不可完整核对，未重新派发")
}

func requireDatabaseRestoreRecoveryRuntime(ctx context.Context, ex *ExecutorClient, op DatabaseOperation, verify databaseRestoreRecoveryRuntimeCheck) error {
	if verify == nil || !validDatabaseRestoreRecoveryOperation(op) {
		return errors.New("原恢复程序绑定缺失")
	}
	runtime, e := verify(ctx, ex)
	if e != nil || runtime != *op.RestoreRuntime {
		return errors.New("恢复控制必须使用原任务绑定的同一安装包和两程序")
	}
	return nil
}

func reconcileDatabaseRestoreRecoveryOnce(ctx context.Context, s *Store, ex *ExecutorClient) {
	reconcileDatabaseRestoreRecoveryUsing(ctx, s, ex, installedDatabaseRestoreRecoveryRuntime)
}

// Only this background loop dispatches control. HTTP reserves intentions and
// GET handlers observe; neither starts a second coordinator. Keep all old
// uncompleted controls fenced until EACH receives the same typed data decision.
func reconcileDatabaseRestoreRecoveryUsing(ctx context.Context, s *Store, ex *ExecutorClient, verify databaseRestoreRecoveryRuntimeCheck) {
	if !s.databaseRestoreRecoveryMu.TryLock() {
		return
	}
	defer s.databaseRestoreRecoveryMu.Unlock()
	rows, e := s.DB.Query("SELECT DISTINCT job_id FROM mysql_restore_recovery_requests WHERE state!='completed' ORDER BY created_at LIMIT 20")
	if e != nil {
		return
	}
	jobs := []string{}
	for rows.Next() {
		var job string
		if rows.Scan(&job) == nil {
			jobs = append(jobs, job)
		}
	}
	readErr := rows.Err()
	rows.Close()
	if readErr != nil {
		return
	}
	for _, job := range jobs {
		all, e := s.databaseRestoreRecoveryControls(job)
		if e != nil {
			continue
		}
		for _, r := range all {
			if ctx.Err() != nil {
				return
			}
			if r.State != "completed" {
				if e = reconcileDatabaseRestoreRecoveryControl(ctx, s, ex, r, verify); e != nil {
					_ = s.noteDatabaseRestoreRecoveryError(r, e.Error())
				}
			}
		}
	}
}

func reconcileDatabaseRestoreRecoveryControl(ctx context.Context, s *Store, ex *ExecutorClient, r DatabaseRestoreRecoveryControl, verify databaseRestoreRecoveryRuntimeCheck) error {
	op, _, _, e := databaseRestoreRecoveryOperation(s.DB, r.JobID)
	if e != nil || validateDatabaseRestoreRecoveryControl(op, r) != nil || ex == nil {
		return errors.New("原恢复控制记录与原任务无法核对")
	}
	path := "/v1/databases/jobs/" + r.JobID + "/restore-recovery"
	requestPath := path + "/requests/" + r.ID
	var own DatabaseRestoreRecoveryWorkStatus
	ownErr := ex.Call(ctx, "GET", requestPath, nil, &own)
	if ownErr == nil {
		if e = ValidateDatabaseRestoreRecoveryStatus(op, own, r.ID); e != nil {
			return errors.New("原请求观察不属于同一恢复工作，未派发")
		}
		r, e = s.ObserveDatabaseRestoreRecovery(r, own)
		if e != nil {
			return errors.New("原恢复观察尚未持久保存，未继续派发")
		}
	}
	root, e := readDatabaseRestoreRecoveryLatest(ctx, ex, op)
	if e != nil {
		return e
	}
	// Independent safety recovery may already have retired the administrator.
	// Finalize only that same proven data decision, without dispatching a worker.
	delivered, deliveredErr := s.Database(op.Database.ID)
	if deliveredErr == nil && delivered.Status == "ready" && root.Recovery.State == "prepared" && root.Quiescent && root.State != "running" && root.RequestID == r.ID && ownErr == nil {
		var closed DatabaseResult
		if e = ex.Call(ctx, "GET", "/v1/databases/jobs/"+op.JobID, nil, &closed); e != nil {
			return errors.New("原安全恢复的最新结案尚不可核对")
		}
		ready := closed.DatabaseStatus == "ready" && (ValidateDatabaseRestoreNoWork(op, closed) == nil || ValidateDatabaseRestoreCleanup(op, closed) == nil && closed.RestoreCleanup.State == "completed")
		if ready {
			if e = requireDatabaseRestoreRecoveryRuntime(ctx, ex, op, verify); e != nil {
				return e
			}
			var discarded any
			_ = ex.Call(ctx, "POST", path+"/complete", r.Request, &discarded)
			root, e = readDatabaseRestoreRecoveryLatest(ctx, ex, op)
			if e != nil || root.Recovery.State != "recovered" || !root.Quiescent {
				return errors.New("原数据已安全恢复，控制结案仍待核对；未新建工作")
			}
		}
	}
	acceptedNotStarted := false
	if root.Recovery.State == "not_started" {
		if r.Observation != nil || ownErr == nil || !executorExactNotFound(ownErr) {
			return errors.New("原已观察工作与未开始状态冲突，未重建历史")
		}
		var result DatabaseResult
		jobErr := ex.Call(ctx, "GET", "/v1/databases/jobs/"+op.JobID, nil, &result)
		if executorExactNotFound(jobErr) {
			if e = requireDatabaseRestoreRecoveryRuntime(ctx, ex, op, verify); e != nil {
				return e
			}
			if e = observeOrAbortUnacceptedDatabaseRestore(ctx, ex, op, &result); e != nil {
				return errors.New("原未接收操作结案待核对，未重新提交恢复SQL")
			}
			root, e = readDatabaseRestoreRecoveryLatest(ctx, ex, op)
			if e != nil {
				return e
			}
		} else if jobErr != nil || validObservedDatabaseRestoreFor(op, result) != nil || result.State != "failed" || result.RestoreNoWork != nil || result.RestoreCleanup != nil {
			return errors.New("原SQL任务尚未明确停止或已有结案，未启动独立恢复")
		} else {
			// not_started means the RECOVERY marker is absent. The original
			// failed SQL job can already be admitted. Root's first POST fences
			// that producer and publishes its own marker before the worker.
			acceptedNotStarted = true
		}
	}
	if root.Recovery.State == "recovered" && root.Quiescent && root.State != "running" {
		var result DatabaseResult
		if e = ex.Call(ctx, "GET", "/v1/databases/jobs/"+op.JobID, nil, &result); e != nil {
			return errors.New("原数据结案的最新任务回执待核对")
		}
		// Close every historical control, without relabelling its own worker.
		// Ordinary SQL remains fenced if a previous row cannot be delivered.
		if _, e = s.CompleteDatabaseRestoreRecovery(r, root, result); e != nil {
			return errors.New("原恢复数据与控制结案尚未共同交付")
		}
		return nil
	}
	if ownErr == nil {
		return nil // Running, stopped and unknown submission are observation only.
	}
	if !executorExactNotFound(ownErr) || r.Observation != nil {
		return errors.New("原请求暂不可核对或曾观察记录缺失，未重新派发")
	}
	if r.State != "pending" {
		return nil // An interrupted intention never implicitly creates a worker.
	}
	if r.Request.AfterWorker == "" {
		if root.State != "not_dispatched" || root.WorkerID != "" || root.Recovery.State != "prepared" && !acceptedNotStarted {
			return errors.New("原任务已有其他工作意图，请核对原请求")
		}
	} else if root.Recovery.State != "prepared" || !root.Quiescent || root.WorkerID != root.LatestWorkerID || root.LatestWorkerID != r.Request.AfterWorker || root.State != "interrupted" && root.State != "dispatch_unconfirmed" {
		return errors.New("明确接续的最新工作尚未核实停止，未派发")
	}
	if e = requireDatabaseRestoreRecoveryRuntime(ctx, ex, op, verify); e != nil {
		return e
	}
	var discarded any
	_ = ex.Call(ctx, "POST", path, r.Request, &discarded)
	// One POST per pass, always the durable original ID. Its body/status or
	// dropped TCP reply cannot stand in for the following request-scoped GET.
	own = DatabaseRestoreRecoveryWorkStatus{}
	if e = ex.Call(ctx, "GET", requestPath, nil, &own); e != nil || ValidateDatabaseRestoreRecoveryStatus(op, own, r.ID) != nil {
		return errors.New("提交结果待核对，请保留原请求；未新建尝试")
	}
	if _, e = s.ObserveDatabaseRestoreRecovery(r, own); e != nil {
		return errors.New("原请求回执尚未保存，请继续观察原请求")
	}
	return nil
}
