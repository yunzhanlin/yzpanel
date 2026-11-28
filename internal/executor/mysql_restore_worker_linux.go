//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"os"
	"reflect"
	"time"
)

type MySQLWholeRecoveryWorkStatus = core.DatabaseRestoreRecoveryWorkStatus

type mysqlWholeRecoveryWorkerIdentity struct {
	PID        int
	StartTicks uint64
	Invocation string
}

// The runtime adapter supplies verified kernel identity and a fixed original
// recovery callback. Holding this controller lock fences stale worker IDs;
// the original recovery function separately owns its admission/instance locks.
func runMySQLWholeRecoveryWorkerAt(ctx context.Context, base string, observed mysqlJob, worker string, identity mysqlWholeRecoveryWorkerIdentity, load func() (mysqlJob, error), lease func(context.Context) error, recoverOriginal func(context.Context) (MySQLWholeRestoreRecoveryStatus, error)) error {
	if !core.ValidID(worker) || identity.PID < 1 || identity.StartTicks == 0 || !core.ValidID(identity.Invocation) || load == nil || lease == nil || recoverOriginal == nil {
		return errors.New("原恢复工作缺少固定身份、租约或恢复入口")
	}
	var lock *os.File
	var e error
	deadline := time.Now().Add(5 * time.Second)
	for {
		lock, e = mysqlWholeRecoveryControllerLockAt(base, observed.Operation.JobID)
		if e == nil {
			break
		}
		if time.Now().After(deadline) {
			return e
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	defer lock.Close()
	j, e := load()
	if e != nil || !sameOverwriteOperation(j.Operation, observed.Operation) || j.Recovery == nil || observed.Recovery == nil || j.Recovery.Binding != observed.Recovery.Binding {
		return errors.New("原恢复任务或持久历史变化，未执行工作进程")
	}
	c, e := readMySQLWholeRecoveryControllerAt(base, j)
	if e != nil {
		return e
	}
	a := c.Attempts[len(c.Attempts)-1]
	if a.ID != worker {
		return errors.New("迟到恢复工作已被明确接续")
	}
	w, e := readMySQLWholeRecoveryWorkReceiptAt(base, c, a)
	if e != nil {
		return e
	}
	if w.State != "dispatching" {
		return errors.New("原恢复工作身份不能再次执行")
	}
	if j.Recovery.Recovered != nil {
		return errors.New("原数据已结案，未运行迟到的恢复工作")
	}
	if e := lease(ctx); e != nil {
		return e
	}
	w.State, w.PID, w.StartTicks, w.Invocation, w.StartedAt = "running", identity.PID, identity.StartTicks, identity.Invocation, core.Now()
	if e := saveMySQLWholeRecoveryWorkReceiptAt(base, c, a, w); e != nil {
		return e
	}
	result, runErr := recoverOriginal(ctx)
	if e := lease(ctx); e != nil {
		return e
	}
	current, e := load()
	if e != nil || !sameOverwriteOperation(current.Operation, j.Operation) || current.Recovery == nil || current.Recovery.Binding != c.RecoveryBinding || !validMySQLWholeRecovery(current.Operation, *current.Recovery) {
		return errors.New("原恢复工作结束后任务归属变化，未保存终态")
	}
	w.FinishedAt = core.Now()
	if runErr == nil {
		actual, e := wholeRecoveryStatus(current)
		if e != nil || actual.State != "recovered" || result != actual {
			runErr = errors.New("工作回调缺少同一完整原恢复凭据")
		}
	}
	if runErr != nil {
		w.State, w.Error = "failed", runErr.Error()
		if len(w.Error) > 4096 {
			w.Error = "原错误超过界限，SHA256=" + core.Hash(w.Error)
		}
	} else {
		w.State, w.RecoverySHA = "succeeded", mysqlWholeRecoverySnapshotSHA(current)
	}
	if e := saveMySQLWholeRecoveryWorkReceiptAt(base, c, a, w); e != nil {
		return e
	}
	return runErr
}

// A production observer must verify the exact unit, program, invocation,
// sandbox and cgroup. Unknown or contradictory observations are never stopped.
type mysqlWholeRecoveryWorkerView struct {
	Active, Missing, Stopped bool
}

type mysqlWholeRecoveryWorkerObserver func(context.Context, mysqlWholeRecoveryController, mysqlWholeRecoveryAttempt) (mysqlWholeRecoveryWorkerView, error)

func validMySQLWholeRecoveryWorkerView(v mysqlWholeRecoveryWorkerView) bool {
	return v.Active != v.Stopped && (!v.Missing || v.Stopped)
}

func inspectMySQLWholeRecoveryAttemptAt(ctx context.Context, base string, j mysqlJob, c mysqlWholeRecoveryController, a mysqlWholeRecoveryAttempt, observe mysqlWholeRecoveryWorkerObserver) (MySQLWholeRecoveryWorkStatus, error) {
	var s MySQLWholeRecoveryWorkStatus
	if !validMySQLWholeRecoveryController(c, j) || observe == nil {
		return s, errors.New("原恢复工作绑定或观察器缺失")
	}
	known := false
	for _, v := range c.Attempts {
		known = known || reflect.DeepEqual(v, a)
	}
	if !known {
		return s, errors.New("原工作尝试不属于此恢复历史")
	}
	r, e := wholeRecoveryStatus(j)
	if e != nil {
		return s, e
	}
	v, e := observe(ctx, c, a)
	if e != nil || !validMySQLWholeRecoveryWorkerView(v) {
		return s, errors.New("原恢复工作句柄或控制组无法完整核对")
	}
	w, e := readMySQLWholeRecoveryWorkReceiptAt(base, c, a)
	missing := errors.Is(e, os.ErrNotExist)
	if e != nil && !missing {
		return s, e
	}
	if w.State == "succeeded" && (j.Recovery.Recovered == nil || w.RecoverySHA != mysqlWholeRecoverySnapshotSHA(j)) {
		return s, errors.New("原工作成功回执没有同一完整恢复凭据")
	}
	s = MySQLWholeRecoveryWorkStatus{OperationSHA: core.DatabaseRestoreOperationSHA256(j.Operation), Quiescent: v.Stopped, Recovery: r, RequestID: a.Request.ID, WorkerID: a.ID, LatestWorkerID: c.Attempts[len(c.Attempts)-1].ID, WorkerState: w.State, State: "interrupted"}
	if w.Error != "" {
		s.WorkerErrorSHA = core.Hash(w.Error)
	}
	if v.Active {
		s.State = "running"
	} else if w.State == "succeeded" {
		s.State = "completed"
	} else if v.Missing && (missing || w.State == "dispatching") {
		s.State = "dispatch_unconfirmed"
	}
	return s, nil
}

func inspectMySQLWholeRecoveryWorkerAt(ctx context.Context, base string, j mysqlJob, observe mysqlWholeRecoveryWorkerObserver) (MySQLWholeRecoveryWorkStatus, error) {
	r, e := wholeRecoveryStatus(j)
	if e != nil {
		return MySQLWholeRecoveryWorkStatus{}, e
	}
	c, e := readMySQLWholeRecoveryControllerAt(base, j)
	if errors.Is(e, os.ErrNotExist) {
		s := MySQLWholeRecoveryWorkStatus{OperationSHA: core.DatabaseRestoreOperationSHA256(j.Operation), Quiescent: true, Recovery: r, State: "not_dispatched"}
		if r.State == "recovered" {
			s.State = "completed"
		}
		return s, nil
	}
	if e != nil {
		return MySQLWholeRecoveryWorkStatus{}, e
	}
	return inspectMySQLWholeRecoveryAttemptAt(ctx, base, j, c, c.Attempts[len(c.Attempts)-1], observe)
}

// Caller holds the original installed-program/admission/instance/archive
// leases and has already persisted the original recovery marker. No SQL is
// executed here. Both intents must be durable before the single submit call.
func startMySQLWholeRecoveryWorkerAt(ctx context.Context, base string, j mysqlJob, req MySQLWholeRecoveryRequest, fenceOriginal func(context.Context) error, observe mysqlWholeRecoveryWorkerObserver, submit func(context.Context, mysqlWholeRecoveryController, mysqlWholeRecoveryAttempt) error) (MySQLWholeRecoveryWorkStatus, error) {
	var empty MySQLWholeRecoveryWorkStatus
	if j.Recovery == nil || !validMySQLWholeRecovery(j.Operation, *j.Recovery) || !validMySQLWholeRecoveryRequest(req, j) || fenceOriginal == nil || observe == nil || submit == nil {
		return empty, errors.New("原恢复请求缺少完整原操作、持久意图或固定协调器")
	}
	lock, e := mysqlWholeRecoveryControllerLockAt(base, j.Operation.JobID)
	if e != nil {
		return empty, e
	}
	defer lock.Close()
	c, e := readMySQLWholeRecoveryControllerAt(base, j)
	if e == nil {
		for _, a := range c.Attempts {
			if a.Request.ID == req.ID {
				if a.Request != req {
					return empty, errors.New("原请求ID不能改作另一恢复或接续")
				}
				return inspectMySQLWholeRecoveryAttemptAt(ctx, base, j, c, a, observe)
			}
		}
		last := c.Attempts[len(c.Attempts)-1]
		if req.AfterWorker == "" {
			return inspectMySQLWholeRecoveryAttemptAt(ctx, base, j, c, last, observe)
		}
		if req.AfterWorker != last.ID {
			return empty, errors.New("接续未指向最新原工作尝试，请重新读取原任务")
		}
		for _, a := range c.Attempts {
			v, e := observe(ctx, c, a)
			if e != nil || !validMySQLWholeRecoveryWorkerView(v) || !v.Stopped {
				return empty, errors.New("原恢复工作进程或控制组未确认空，未接续")
			}
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return empty, e
	} else if req.AfterWorker != "" {
		return empty, errors.New("原恢复工作意图不存在，未补造接续")
	}
	r, e := wholeRecoveryStatus(j)
	if e != nil {
		return empty, e
	}
	if r.State == "recovered" {
		// Preserve ambiguous old worker history: a closed data decision is not
		// permission to rewrite that worker's receipt or run recovery again.
		return MySQLWholeRecoveryWorkStatus{OperationSHA: core.DatabaseRestoreOperationSHA256(j.Operation), Quiescent: true, Recovery: r, State: "completed"}, nil
	}
	if len(c.Attempts) >= 16 {
		return empty, errors.New("恢复工作尝试已达16次上限，保留原历史")
	}
	if e := fenceOriginal(ctx); e != nil {
		return empty, e
	}
	if c.Format == 0 {
		c = mysqlWholeRecoveryController{Format: 1, JobID: j.Operation.JobID, OperationSHA: req.OperationSHA, RecoveryBinding: j.Recovery.Binding, Program: "/opt/panel/releases/" + j.Operation.RestoreRuntime.Release + "/bin/panel-executor", ProgramSHA: j.Operation.RestoreRuntime.ExecutorSHA256}
	}
	a := mysqlWholeRecoveryAttempt{ID: core.ID(), Request: req, CreatedAt: core.Now()}
	c.Attempts = append(c.Attempts, a)
	if e := saveMySQLWholeRecoveryControllerAt(base, j, c); e != nil {
		return empty, e
	}
	w := mysqlWholeRecoveryWorkReceipt{Format: 1, JobID: c.JobID, WorkerID: a.ID, InputSHA: mysqlWholeRecoveryWorkInput(c, a), State: "dispatching"}
	if e := saveMySQLWholeRecoveryWorkReceiptAt(base, c, a, w); e != nil {
		return empty, e
	}
	_ = submit(ctx, c, a)
	return MySQLWholeRecoveryWorkStatus{OperationSHA: core.DatabaseRestoreOperationSHA256(j.Operation), Recovery: r, State: "dispatch_unconfirmed", RequestID: req.ID, WorkerID: a.ID, LatestWorkerID: a.ID, WorkerState: "dispatching"}, nil
}
