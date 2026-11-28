//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Stored in the ORIGINAL Root job in one atomic write. This is a cancellation
// intent, never an executable admission. It closes the missing-record window
// without a second restore submission, a new job ID, or a fabricated success.
type mysqlRestoreDispatchAbort struct {
	Format          int    `json:"format"`
	OperationSHA256 string `json:"operation_SHA256"`
	DatabaseSHA256  string `json:"original_database_SHA256"`
	BootID          string `json:"boot_id"`
	CreatedAt       string `json:"created_at"`
	Binding         string `json:"binding"`
}

const mysqlRestoreDispatchAbortError = "原恢复任务尚无执行服务接收记录；已持久禁止后续派发，等待未执行结案核对"

func mysqlRestoreDispatchAbortBinding(a mysqlRestoreDispatchAbort) string {
	a.Binding = ""
	raw, _ := json.Marshal(a)
	return core.Hash(string(raw))
}

func validMySQLRestoreDispatchAbort(op core.DatabaseOperation, a mysqlRestoreDispatchAbort) bool {
	_, e := time.Parse(time.RFC3339, a.CreatedAt)
	return validDatabaseRestoreOperation(op) && core.WholeInstanceDatabaseRestore(op.Restore) && a.Format == 1 && a.OperationSHA256 == core.DatabaseRestoreOperationSHA256(op) && a.DatabaseSHA256 == core.DatabaseRestoreOriginalSHA256(op) && len(a.BootID) == 36 && core.ValidID(strings.ReplaceAll(a.BootID, "-", "")) && e == nil && a.Binding == mysqlRestoreDispatchAbortBinding(a)
}

func lockMySQLJobAdmissionAt(base, id string) (*os.File, error) {
	if !core.ValidID(id) {
		return nil, errors.New("原任务派发锁ID无效")
	}
	root, e := mysqlWholeNoWorkDirectory(base)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	name := id + ".admission.lock"
	fd, e := unix.Openat(int(root.Fd()), name, unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), name)
	st, e := f.Stat()
	if e == nil {
		e = privateBackupEntry(st, false)
	}
	if e == nil {
		e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	}
	if e != nil {
		f.Close()
		return nil, errors.New("原任务接收/取消仍在协调或锁不安全，请观察同一任务")
	}
	return f, nil
}

func observeMySQLDispatchAbortAt(fs mysqlMaintenanceAuthorityFS, j mysqlJob) (core.DatabaseResult, error) {
	if j.DispatchAbort == nil || !validMySQLRestoreDispatchAbort(j.Operation, *j.DispatchAbort) {
		return core.DatabaseResult{}, errors.New("原未接收派发取消记录不完整")
	}
	if view, e := observeMySQLWholeNoWorkAt(fs, j.Operation); e == nil {
		return view, nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return core.DatabaseResult{}, e
	}
	if j.Result.State != "failed" || j.Result.DatabaseStatus != "needs_attention" || j.Result.Error != mysqlRestoreDispatchAbortError || j.Result.RestoreCleanup != nil || j.Result.RestoreNoWork != nil || !core.SameDatabaseBackup(j.Result.Backup, core.DatabaseBackup{}) {
		return core.DatabaseResult{}, errors.New("原取消意图不能改成可执行或其他结案任务")
	}
	return j.Result, nil
}

// Runtime and retention references remain until the same immutable no-work
// proof is visible. A damaged intent/proof is never interpreted as released.
func mysqlDispatchAbortPendingAt(fs mysqlMaintenanceAuthorityFS, j mysqlJob) (bool, error) {
	if j.DispatchAbort == nil {
		return false, nil
	}
	r, e := observeMySQLDispatchAbortAt(fs, j)
	if e != nil {
		return true, e
	}
	return r.RestoreNoWork == nil, nil
}

// This entire entry is cancellation-only. Existing accepted jobs are observed;
// no existing job is relabelled or cancelled, and no systemd Start/SQL function
// is called. Both ordinary POST and this entry hold the same admission lock.
func abortUnacceptedMySQLRestoreAt(ctx context.Context, fs mysqlWholeRestoreLifecycleFS, op core.DatabaseOperation, fence func(context.Context) error) (core.DatabaseResult, error) {
	var empty core.DatabaseResult
	if !validDatabaseRestoreOperation(op) || !core.WholeInstanceDatabaseRestore(op.Restore) || fence == nil {
		return empty, errors.New("取消未接收派发缺少原完整操作和固定围栏")
	}
	a := fs.Data.Authority
	if e := ensureMySQLMaintenanceManagedDirectoryAt(a.Jobs); e != nil {
		return empty, e
	}
	lock, e := lockMySQLJobAdmissionAt(a.Jobs, op.JobID)
	if e != nil {
		return empty, e
	}
	defer lock.Close()
	var j mysqlJob
	e = mysqlMaintenancePrivateJSON(a.Jobs, op.JobID+".json", 2<<20, &j)
	if e == nil {
		if !sameOverwriteOperation(j.Operation, op) {
			return empty, errors.New("原任务ID已绑定其他载荷，未取消或覆盖")
		}
		if j.DispatchAbort == nil {
			if view, err := observeMySQLWholeNoWorkAt(a, op); err == nil {
				return view, nil
			} else if !errors.Is(err, os.ErrNotExist) {
				return empty, err
			}
			return j.Result, nil // Already accepted: observe only, never dispatch/replay.
		}
		view, err := observeMySQLDispatchAbortAt(a, j)
		if err != nil {
			return empty, err
		}
		if view.RestoreNoWork != nil {
			if err = publishMySQLWholeNoWorkAt(a, op); err != nil {
				return empty, err
			}
			return view, nil
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return empty, e
	}
	unlock, e := lockMySQLWholePreparationAt(a, op.Server.ID)
	if e != nil {
		return empty, e
	}
	defer unlock()
	if j.DispatchAbort == nil {
		if e = checkMySQLWholeRestoreInstanceUseAt(ctx, a, op.Server.ID, op.JobID); e != nil {
			return empty, e
		}
		if e = fence(ctx); e != nil {
			return empty, e
		}
		if _, e = mysqlWholeNoWorkInventory(ctx, fs, op); e != nil {
			return empty, e
		}
		if _, _, e = readMySQLWholeNoWorkOriginalAt(a, op); e != nil {
			return empty, e
		}
		boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
		if e != nil {
			return empty, e
		}
		abort := mysqlRestoreDispatchAbort{Format: 1, OperationSHA256: core.DatabaseRestoreOperationSHA256(op), DatabaseSHA256: core.DatabaseRestoreOriginalSHA256(op), BootID: strings.TrimSpace(string(boot)), CreatedAt: core.Now()}
		abort.Binding = mysqlRestoreDispatchAbortBinding(abort)
		if !validMySQLRestoreDispatchAbort(op, abort) {
			return empty, errors.New("原取消意图身份不完整")
		}
		j = mysqlJob{Operation: op, DispatchAbort: &abort, Result: core.DatabaseResult{State: "failed", DatabaseStatus: "needs_attention", Error: mysqlRestoreDispatchAbortError, Steps: []core.Step{{Time: core.Now(), Message: "原任务未接收；仅持久禁止派发，未启动恢复"}}}}
		if e = writeJSON(filepath.Join(a.Jobs, op.JobID+".json"), j); e != nil {
			return empty, e
		}
	}
	if e = closeMySQLWholeNoWorkAt(ctx, fs, op, fence); e != nil {
		return empty, e
	}
	return observeMySQLWholeNoWorkAt(a, op)
}

func mysqlRestoreAbortHandler(closeOriginal func(context.Context, core.DatabaseOperation) (core.DatabaseResult, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var op core.DatabaseOperation
		if !readJSON(w, r, &op) {
			return
		}
		if op.JobID != r.PathValue("id") || !validDatabaseRestoreOperation(op) || !core.WholeInstanceDatabaseRestore(op.Restore) {
			respond(w, 400, map[string]string{"error": "未接收派发取消必须绑定同一原整实例恢复"})
			return
		}
		result, e := closeOriginal(r.Context(), op)
		if e != nil {
			respond(w, 409, map[string]string{"error": e.Error()})
			return
		}
		respond(w, 200, result)
	}
}

func mysqlRestoreAbortRoutes(m *http.ServeMux) {
	m.HandleFunc("POST /v1/databases/restore-aborts/{id}", mysqlRestoreAbortHandler(func(ctx context.Context, op core.DatabaseOperation) (core.DatabaseResult, error) {
		return abortUnacceptedMySQLRestoreAt(ctx, managedMySQLWholeRestoreLifecycleFS(), op, func(c context.Context) error { return fenceMySQLMaintenanceDispatch(c, op.JobID) })
	}))
}
