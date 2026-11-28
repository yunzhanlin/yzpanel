//go:build linux

package executor

import (
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"time"
)

const mysqlWholeRecoveryWorkers = "/var/lib/panel-executor/mysql-restore-workers"

// IDs are durable request identities, not instructions to resubmit SQL. A
// resume names the exact previous worker; a repeated request keeps its worker.
type MySQLWholeRecoveryRequest = core.DatabaseRestoreRecoveryRequest

type mysqlWholeRecoveryAttempt struct {
	ID        string                    `json:"id"`
	Request   MySQLWholeRecoveryRequest `json:"request"`
	CreatedAt string                    `json:"created_at"`
}

type mysqlWholeRecoveryController struct {
	Format          int                         `json:"format"`
	JobID           string                      `json:"job_id"`
	OperationSHA    string                      `json:"operation_SHA256"`
	RecoveryBinding string                      `json:"recovery_binding"`
	Program         string                      `json:"program"`
	ProgramSHA      string                      `json:"program_SHA256"`
	Attempts        []mysqlWholeRecoveryAttempt `json:"attempts"`
}

type mysqlWholeRecoveryWorkReceipt struct {
	Format      int    `json:"format"`
	JobID       string `json:"job_id"`
	WorkerID    string `json:"worker_id"`
	InputSHA    string `json:"input_SHA256"`
	State       string `json:"state"`
	PID         int    `json:"PID,omitempty"`
	StartTicks  uint64 `json:"start_ticks,omitempty"`
	Invocation  string `json:"invocation_id,omitempty"`
	StartedAt   string `json:"started_at,omitempty"`
	FinishedAt  string `json:"finished_at,omitempty"`
	RecoverySHA string `json:"recovery_SHA256,omitempty"`
	Error       string `json:"error,omitempty"`
}

func validMySQLWholeRecoveryRequest(r MySQLWholeRecoveryRequest, j mysqlJob) bool {
	return core.ValidID(r.ID) && (r.AfterWorker == "" || core.ValidID(r.AfterWorker)) && validMySQLPrivilegeSHA(r.OperationSHA) && r.OperationSHA == core.DatabaseRestoreOperationSHA256(j.Operation)
}

func validMySQLWholeRecoveryController(c mysqlWholeRecoveryController, j mysqlJob) bool {
	if j.Recovery == nil || !validMySQLWholeRecovery(j.Operation, *j.Recovery) || c.Format != 1 || c.JobID != j.Operation.JobID || c.OperationSHA != core.DatabaseRestoreOperationSHA256(j.Operation) || c.RecoveryBinding != j.Recovery.Binding || c.Program != "/opt/panel/releases/"+j.Operation.RestoreRuntime.Release+"/bin/panel-executor" || c.ProgramSHA != j.Operation.RestoreRuntime.ExecutorSHA256 || len(c.Attempts) < 1 || len(c.Attempts) > 16 {
		return false
	}
	workers, requests := map[string]bool{}, map[string]bool{}
	for i, a := range c.Attempts {
		if !core.ValidID(a.ID) || workers[a.ID] || requests[a.Request.ID] || !validMySQLWholeRecoveryRequest(a.Request, j) || i == 0 && a.Request.AfterWorker != "" || i > 0 && a.Request.AfterWorker != c.Attempts[i-1].ID {
			return false
		}
		if _, e := time.Parse(time.RFC3339, a.CreatedAt); e != nil {
			return false
		}
		workers[a.ID], requests[a.Request.ID] = true, true
	}
	return true
}

func mysqlWholeRecoveryWorkInput(c mysqlWholeRecoveryController, a mysqlWholeRecoveryAttempt) string {
	c.Attempts = []mysqlWholeRecoveryAttempt{a}
	raw, _ := json.Marshal(c)
	return core.Hash(string(raw))
}

func mysqlWholeRecoverySnapshotSHA(j mysqlJob) string {
	raw, _ := json.Marshal(j.Recovery)
	return core.Hash(string(raw))
}

func readMySQLWholeRecoveryControllerAt(base string, j mysqlJob) (mysqlWholeRecoveryController, error) {
	var c mysqlWholeRecoveryController
	raw, e := rehearsalPrivateBytes(base, j.Operation.JobID+".controller.json", 128<<10)
	if e != nil {
		return c, e
	}
	if decodeNginxGuardObject(raw, &c) != nil || !validMySQLWholeRecoveryController(c, j) {
		return c, errors.New("原恢复工作意图不完整或绑定变化")
	}
	return c, nil
}

func saveMySQLWholeRecoveryControllerAt(base string, j mysqlJob, c mysqlWholeRecoveryController) error {
	if !validMySQLWholeRecoveryController(c, j) {
		return errors.New("拒绝保存无效的原恢复工作意图")
	}
	old, e := readMySQLWholeRecoveryControllerAt(base, j)
	if e == nil {
		if len(c.Attempts) != len(old.Attempts)+1 {
			return errors.New("原恢复工作历史只允许明确追加一次")
		}
		prefix := c
		prefix.Attempts = c.Attempts[:len(old.Attempts)]
		if !reflect.DeepEqual(prefix, old) {
			return errors.New("原程序、恢复绑定或历史请求不能改写")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	} else if len(c.Attempts) != 1 {
		return errors.New("原恢复工作历史缺失，未补造后续尝试")
	}
	raw, _ := json.Marshal(c)
	if len(raw) > 128<<10 {
		return errors.New("恢复工作历史超过128KiB")
	}
	return atomicWrite(filepath.Join(base, c.JobID+".controller.json"), raw, 0600)
}

func mysqlWholeRecoveryReceiptName(job, worker string) string {
	return job + ".worker-" + worker + ".json"
}

func validMySQLWholeRecoveryWorkReceipt(c mysqlWholeRecoveryController, a mysqlWholeRecoveryAttempt, w mysqlWholeRecoveryWorkReceipt) bool {
	if w.Format != 1 || w.JobID != c.JobID || w.WorkerID != a.ID || w.InputSHA != mysqlWholeRecoveryWorkInput(c, a) || len(w.Error) > 4096 {
		return false
	}
	if w.State == "dispatching" {
		return w.PID == 0 && w.StartTicks == 0 && w.Invocation == "" && w.StartedAt == "" && w.FinishedAt == "" && w.RecoverySHA == "" && w.Error == ""
	}
	if w.PID < 1 || w.StartTicks == 0 || !core.ValidID(w.Invocation) {
		return false
	}
	if _, e := time.Parse(time.RFC3339, w.StartedAt); e != nil {
		return false
	}
	if w.State == "running" {
		return w.FinishedAt == "" && w.RecoverySHA == "" && w.Error == ""
	}
	if _, e := time.Parse(time.RFC3339, w.FinishedAt); e != nil {
		return false
	}
	return w.State == "failed" && w.Error != "" && w.RecoverySHA == "" || w.State == "succeeded" && w.Error == "" && validMySQLPrivilegeSHA(w.RecoverySHA)
}

func readMySQLWholeRecoveryWorkReceiptAt(base string, c mysqlWholeRecoveryController, a mysqlWholeRecoveryAttempt) (mysqlWholeRecoveryWorkReceipt, error) {
	var w mysqlWholeRecoveryWorkReceipt
	raw, e := rehearsalPrivateBytes(base, mysqlWholeRecoveryReceiptName(c.JobID, a.ID), 16<<10)
	if e != nil {
		return w, e
	}
	if decodeNginxGuardObject(raw, &w) != nil || !validMySQLWholeRecoveryWorkReceipt(c, a, w) {
		return w, errors.New("原恢复工作回执损坏或句柄变化")
	}
	return w, nil
}

func saveMySQLWholeRecoveryWorkReceiptAt(base string, c mysqlWholeRecoveryController, a mysqlWholeRecoveryAttempt, w mysqlWholeRecoveryWorkReceipt) error {
	if !validMySQLWholeRecoveryWorkReceipt(c, a, w) {
		return errors.New("原恢复工作回执无效")
	}
	old, e := readMySQLWholeRecoveryWorkReceiptAt(base, c, a)
	if e == nil {
		if old.State == "dispatching" && w.State == "running" {
		} else if old.State == "running" && (w.State == "succeeded" || w.State == "failed") && old.PID == w.PID && old.StartTicks == w.StartTicks && old.Invocation == w.Invocation && old.StartedAt == w.StartedAt {
		} else {
			return errors.New("原恢复工作回执不能重放或覆盖终态")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	} else if w.State != "dispatching" {
		return errors.New("原恢复派发意图缺失，未补造运行或完成")
	}
	raw, _ := json.Marshal(w)
	return atomicWrite(filepath.Join(base, mysqlWholeRecoveryReceiptName(c.JobID, a.ID)), raw, 0600)
}

func mysqlWholeRecoveryControllerLockAt(base, job string) (*os.File, error) {
	if !core.ValidID(job) {
		return nil, errors.New("原恢复任务ID无效")
	}
	root, e := importRoot(base)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	f, e := openRootPathNoLinks(root, job+".controller.lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}
	s, e := f.Stat()
	if e == nil {
		e = privateBackupEntry(s, false)
	}
	if e == nil {
		e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	}
	if e != nil {
		f.Close()
		return nil, errors.New("原恢复工作协调仍在使用，未创建新尝试")
	}
	return f, nil
}
