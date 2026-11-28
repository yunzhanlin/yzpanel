//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

type mysqlWholeRestoreNoWork struct {
	Format              int                    `json:"format"`
	Operation           core.DatabaseOperation `json:"operation"`
	Database            core.Database          `json:"database"`
	Instance            mysqlManifest          `json:"instance"`
	PrivateInventorySHA string                 `json:"private_inventory_sha256"`
	BootID              string                 `json:"boot_id"`
	CreatedAt           string                 `json:"created_at"`
	OriginalError       string                 `json:"original_error"`
	Binding             string                 `json:"binding"`
}

func mysqlWholeNoWorkBinding(p mysqlWholeRestoreNoWork) string {
	p.Binding = ""
	b, _ := json.Marshal(p)
	return core.Hash(string(b))
}
func validMySQLWholeNoWork(p mysqlWholeRestoreNoWork) bool {
	if p.Format != 1 || !validDatabaseRestoreOperation(p.Operation) || !core.WholeInstanceDatabaseRestore(p.Operation.Restore) || !sameLifecycleDatabase(p.Database, *p.Operation.PreviousDatabase) || !sameMySQLMaintenanceManagedServer(p.Instance, p.Operation.Server) || !validMySQLPrivilegeSHA(p.PrivateInventorySHA) || len(p.BootID) != 36 || !core.ValidID(strings.ReplaceAll(p.BootID, "-", "")) || len(p.OriginalError) > 32768 || p.Binding != mysqlWholeNoWorkBinding(p) {
		return false
	}
	_, e := time.Parse(time.RFC3339, p.CreatedAt)
	return e == nil
}
func readMySQLWholeNoWorkAt(fs mysqlMaintenanceAuthorityFS, op core.DatabaseOperation) (mysqlWholeRestoreNoWork, error) {
	var p mysqlWholeRestoreNoWork
	raw, e := rehearsalPrivateBytes(fs.Guards, op.JobID+".no-work.json", 128<<10)
	if e != nil {
		return p, e
	}
	if decodeNginxGuardObject(raw, &p) != nil || !validMySQLWholeNoWork(p) || !sameOverwriteOperation(p.Operation, op) {
		return p, errors.New("原未开始恢复证明缺失完整归属或摘要")
	}
	return p, nil
}
func mysqlWholeNoWorkResult(p mysqlWholeRestoreNoWork, steps []core.Step) core.DatabaseResult {
	message := "本次恢复在创建管理员和替换数据前终止；已核对原进程和私有状态，原数据库修订未改变。"
	if p.OriginalError != "" {
		message = p.OriginalError + "；" + message
	}
	return core.DatabaseResult{State: "failed", DatabaseStatus: "ready", Error: message, Steps: steps, RestoreNoWork: &core.DatabaseRestoreNoWork{Format: 1, JobID: p.Operation.JobID, Basis: core.DatabaseRestoreNoWorkBasis, OperationSHA256: core.DatabaseRestoreOperationSHA256(p.Operation), DatabaseSHA256: core.DatabaseRestoreOriginalSHA256(p.Operation), ReceiptBinding: p.Binding, Revision: p.Database.Revision}}
}

// Read held, no-link ancestors before interpreting ENOENT. Existing files,
// dangling links, unsafe parents and malformed records never mean no work.
func mysqlWholeNoWorkDirectory(base string) (*os.File, error) {
	dir, e := openMariaDBCredentialRoot(base)
	if e != nil {
		return nil, e
	}
	st, e := dir.Stat()
	if e == nil {
		e = privateBackupEntry(st, true)
	}
	if e != nil {
		dir.Close()
		return nil, e
	}
	return dir, nil
}
func mysqlWholeNoWorkPrefixAbsent(base, id string) error {
	return mysqlWholePreparationPrefixExcept(base, id, nil)
}

func mysqlWholePreparationPrefixExcept(base, id string, allowed map[string]bool) error {
	dir, e := mysqlWholeNoWorkDirectory(base)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e != nil {
		return e
	}
	defer dir.Close()
	entries, e := dir.ReadDir(10001)
	if e != nil && !errors.Is(e, io.EOF) {
		return e
	}
	if len(entries) > 10000 {
		return errors.New("原恢复状态清单超限，未猜测未开始")
	}
	for _, entry := range entries {
		n := entry.Name()
		if n == id || n == id+".json" || strings.HasPrefix(n, id+".") {
			if allowed[n] {
				f, err := openMySQLMaintenancePrivateFileAt(base, n)
				if err != nil {
					return err
				}
				f.Close()
				continue
			}
			return errors.New("原任务仍存在恢复、管理员或准备状态，未当作未开始")
		}
	}
	return nil
}
func mysqlWholeNoWorkInventory(ctx context.Context, fs mysqlWholeRestoreLifecycleFS, op core.DatabaseOperation) (string, error) {
	return mysqlWholePreparationInventory(ctx, fs, op, nil)
}

func mysqlWholePreparationInventory(ctx context.Context, fs mysqlWholeRestoreLifecycleFS, op core.DatabaseOperation, allowedGuards map[string]bool) (string, error) {
	a := fs.Data.Authority
	if e := mysqlWholePreparationPrefixExcept(a.Guards, op.JobID, allowedGuards); e != nil {
		return "", e
	}
	for _, base := range []string{a.Overwrites, fs.Data.Plans, filepath.Join(a.Backups, op.Server.ID)} {
		if e := mysqlWholeNoWorkPrefixAbsent(base, op.JobID); e != nil {
			return "", e
		}
	}
	dir, e := mysqlWholeNoWorkDirectory(fs.Registry)
	if errors.Is(e, os.ErrNotExist) {
		return core.Hash("original_private_registry_absent"), nil
	}
	if e != nil {
		return "", e
	}
	defer dir.Close()
	entries, e := dir.ReadDir(10001)
	if e != nil && !errors.Is(e, io.EOF) {
		return "", e
	}
	if len(entries) > 10000 {
		return "", errors.New("私有尝试清单超限，未跳过核对")
	}
	inventory := []string{}
	for _, entry := range entries {
		if e = ctx.Err(); e != nil {
			return "", e
		}
		if !entry.IsDir() {
			if entry.Name() == "admission.lock" {
				lock, readErr := openMySQLMaintenancePrivateFileAt(fs.Registry, "admission.lock")
				if readErr != nil {
					return "", readErr
				}
				lock.Close()
				continue
			}
			return "", errors.New("私有恢复目录含未知入口，未猜测归属")
		}
		if !core.ValidID(entry.Name()) {
			return "", errors.New("私有恢复目录含未知尝试")
		}
		r, e := readMySQLRehearsalRecord(filepath.Join(fs.Registry, entry.Name()))
		if e != nil {
			return "", e
		}
		if r.Request.JobID == op.JobID {
			return "", errors.New("原任务存在私有演练记录，未按未开始结案")
		}
		inventory = append(inventory, entry.Name()+":"+r.Binding)
	}
	sort.Strings(inventory)
	raw, _ := json.Marshal(inventory)
	return core.Hash(string(raw)), nil
}
func readMySQLWholeNoWorkOriginalAt(fs mysqlMaintenanceAuthorityFS, op core.DatabaseOperation) (mysqlManifest, core.Database, error) {
	var m mysqlManifest
	var d core.Database
	if e := mysqlMaintenancePrivateJSON(filepath.Join(fs.Config, op.Server.ID), "instance.json", 64<<10, &m); e != nil {
		return m, d, e
	}
	if !sameMySQLMaintenanceManagedServer(m, op.Server) {
		return m, d, errors.New("原未开始恢复实例清单变化")
	}
	if e := mysqlMaintenancePrivateJSON(filepath.Join(fs.Config, op.Server.ID, "databases"), op.Database.ID+".json", 64<<10, &d); e != nil {
		return m, d, e
	}
	d = normalizeLifecycleDatabase(d)
	if !sameLifecycleDatabase(d, *op.PreviousDatabase) {
		return m, d, errors.New("原数据库修订或身份变化，未发布未开始结案")
	}
	return m, d, nil
}

// Requires the original instance/runtime/archive locks. The supplied fence is
// package-private; the managed entry always uses the fixed canonical service
// and complete cgroup observer. No SQL client or initializer is called here.
func closeMySQLWholeNoWorkAt(ctx context.Context, fs mysqlWholeRestoreLifecycleFS, op core.DatabaseOperation, fence func(context.Context) error) error {
	if !validDatabaseRestoreOperation(op) || !core.WholeInstanceDatabaseRestore(op.Restore) || fence == nil {
		return errors.New("未开始恢复结案缺少原任务或派发围栏")
	}
	if _, e := readMySQLWholeNoWorkAt(fs.Data.Authority, op); e == nil {
		return publishMySQLWholeNoWorkAt(fs.Data.Authority, op)
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	if e := fence(ctx); e != nil {
		return e
	}
	a := fs.Data.Authority
	var job mysqlJob
	if e := mysqlMaintenancePrivateJSON(a.Jobs, op.JobID+".json", 2<<20, &job); e != nil {
		return e
	}
	if !sameOverwriteOperation(job.Operation, op) || job.Result.RestoreCleanup != nil || job.Result.RestoreNoWork != nil || job.Result.State != "queued" && job.Result.State != "running" && job.Result.State != "failed" {
		return errors.New("原恢复任务不能改为未开始")
	}
	if job.DispatchAbort != nil {
		if _, e := observeMySQLDispatchAbortAt(a, job); e != nil {
			return e
		}
	}
	inventory, e := mysqlWholeNoWorkInventory(ctx, fs, op)
	if e != nil {
		return e
	}
	m, d, e := readMySQLWholeNoWorkOriginalAt(a, op)
	if e != nil {
		return e
	}
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil {
		return e
	}
	p := mysqlWholeRestoreNoWork{Format: 1, Operation: op, Database: d, Instance: m, PrivateInventorySHA: inventory, BootID: strings.TrimSpace(string(boot)), CreatedAt: core.Now(), OriginalError: job.Result.Error}
	p.Binding = mysqlWholeNoWorkBinding(p)
	if !validMySQLWholeNoWork(p) {
		return errors.New("未开始恢复证明格式不完整")
	}
	if e = fence(ctx); e != nil {
		return e
	}
	again, e := mysqlWholeNoWorkInventory(ctx, fs, op)
	if e != nil || again != inventory {
		return errors.New("结案窗口内原私有状态变化")
	}
	afterM, afterD, e := readMySQLWholeNoWorkOriginalAt(a, op)
	if e != nil || !reflect.DeepEqual(afterM, m) || !sameLifecycleDatabase(afterD, d) {
		return errors.New("结案窗口内原实例或修订变化")
	}
	// Only the private leaf may be created; no unsafe/foreign ancestor is adopted.
	if e = ensureMySQLMaintenanceManagedDirectoryAt(a.Guards); e != nil {
		return e
	}
	if e = writeJSON(filepath.Join(a.Guards, op.JobID+".no-work.json"), p); e != nil {
		return e
	}
	return publishMySQLWholeNoWorkAt(a, op)
}

// The receipt precedes the outer result. A late old worker or read-only GET can
// consume this original proof after a death without rescanning later state.
func observeMySQLWholeNoWorkAt(fs mysqlMaintenanceAuthorityFS, op core.DatabaseOperation) (core.DatabaseResult, error) {
	p, e := readMySQLWholeNoWorkAt(fs, op)
	if e != nil {
		return core.DatabaseResult{}, e
	}
	var job mysqlJob
	if e = mysqlMaintenancePrivateJSON(fs.Jobs, op.JobID+".json", 2<<20, &job); e != nil {
		return core.DatabaseResult{}, e
	}
	if !sameOverwriteOperation(job.Operation, op) || job.Result.RestoreCleanup != nil {
		return core.DatabaseResult{}, errors.New("原未开始证明与外层任务不符")
	}
	if job.Result.RestoreNoWork == nil && job.Result.State != "queued" && job.Result.State != "running" && job.Result.State != "failed" {
		return core.DatabaseResult{}, errors.New("原未开始证明与其他外层终态冲突")
	}
	result := mysqlWholeNoWorkResult(p, job.Result.Steps)
	if e = core.ValidateDatabaseRestoreNoWork(op, result); e != nil {
		return core.DatabaseResult{}, e
	}
	if job.Result.RestoreNoWork != nil && !reflect.DeepEqual(job.Result, result) {
		return core.DatabaseResult{}, errors.New("原未开始结案结果被替换")
	}
	return result, nil
}
func publishMySQLWholeNoWorkAt(fs mysqlMaintenanceAuthorityFS, op core.DatabaseOperation) error {
	result, e := observeMySQLWholeNoWorkAt(fs, op)
	if e != nil {
		return e
	}
	var job mysqlJob
	if e = mysqlMaintenancePrivateJSON(fs.Jobs, op.JobID+".json", 2<<20, &job); e != nil {
		return e
	}
	if job.Result.RestoreNoWork != nil {
		return nil
	}
	if job.Result.State != "queued" && job.Result.State != "running" && job.Result.State != "failed" {
		return errors.New("原未开始恢复结果已有其他决定")
	}
	job.Result = result
	return writeJSON(filepath.Join(fs.Jobs, op.JobID+".json"), job)
}
func recoverManagedMySQLWholeNoWork(ctx context.Context, op core.DatabaseOperation) error {
	fs := managedMySQLWholeRestoreLifecycleFS()
	fence := func(c context.Context) error { return fenceMySQLMaintenanceDispatch(c, op.JobID) }
	return recoverIdleMySQLWholePreparationAt(ctx, fs, op, fence, func(c context.Context) (core.DatabaseResult, error) {
		return finishManagedMySQLWholePreparation(c, op, fence)
	})
}

func recoverIdleMySQLWholePreparationAt(ctx context.Context, fs mysqlWholeRestoreLifecycleFS, op core.DatabaseOperation, fence func(context.Context) error, closeOriginal func(context.Context) (core.DatabaseResult, error)) error {
	unlock, err := lockMySQLWholePreparationAt(fs.Data.Authority, op.Server.ID)
	if errors.Is(err, errMySQLWholePreparationBusy) {
		// The current lock owner still controls the instance. Let the next
		// timer tick revisit this task and continue scanning the other jobs.
		return nil
	}
	if err != nil {
		return err
	}
	defer unlock()
	return recoverMySQLWholePreparationAt(ctx, fs, op, fence, closeOriginal)
}

var errMySQLWholePreparationBusy = errors.New("原恢复实例仍有数据库任务占用")

func finishManagedMySQLWholePreparation(ctx context.Context, op core.DatabaseOperation, fence func(context.Context) error) (core.DatabaseResult, error) {
	fs := managedMySQLWholeRestoreLifecycleFS()
	if _, e := readMySQLRestoreMaintenanceAt(fs.Data.Authority.Guards, op.JobID); errors.Is(e, os.ErrNotExist) {
		r, err := readMySQLMaintenanceAdminAt(fs.Data.Authority.Guards, op.JobID)
		if err != nil {
			return core.DatabaseResult{}, err
		}
		return closeMySQLWholePreMaintenanceAt(ctx, fs, op, fence, mysqlMaintenanceManagedBootstrapQuery(r), func(c context.Context, sql string) (string, error) {
			return mysqlMaintenanceAdminQueryAt(c, fs.Data.Authority.Guards, op.JobID, sql)
		})
	}
	return finishManagedMySQLWholeRestore(ctx, op)
}

// A dispatch that never started may not have created its instance lock yet.
// Create only that fixed private leaf; never truncate, chmod or adopt a link.
func lockMySQLWholePreparationAt(fs mysqlMaintenanceAuthorityFS, server string) (func(), error) {
	if !core.ValidID(server) {
		return nil, errors.New("原未开始恢复实例身份无效")
	}
	runtime, e := mysqlMaintenanceStateLockAt(fs.State, "runtime-lifecycle.lock", syscall.LOCK_SH)
	if e != nil {
		return nil, e
	}
	archive, e := lockMySQLBackupUseAt(fs.State, false)
	if e != nil {
		runtime.Close()
		return nil, e
	}
	root, e := openMariaDBCredentialRoot(fs.Jobs)
	if e != nil {
		archive.Close()
		runtime.Close()
		return nil, e
	}
	fd, e := unix.Openat(int(root.Fd()), server+".lock", unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0600)
	root.Close()
	if e != nil {
		archive.Close()
		runtime.Close()
		return nil, e
	}
	instance := os.NewFile(uintptr(fd), server+".lock")
	info, e := instance.Stat()
	if e == nil {
		e = privateBackupEntry(info, false)
	}
	if e == nil {
		e = syscall.Flock(int(instance.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if errors.Is(e, syscall.EWOULDBLOCK) {
			e = errMySQLWholePreparationBusy
		}
	}
	if e != nil {
		instance.Close()
		archive.Close()
		runtime.Close()
		return nil, e
	}
	return func() { instance.Close(); archive.Close(); runtime.Close() }, nil
}

func recoverMySQLWholePreparationAt(ctx context.Context, fs mysqlWholeRestoreLifecycleFS, op core.DatabaseOperation, fence func(context.Context) error, closeOriginal func(context.Context) (core.DatabaseResult, error)) error {
	if !validDatabaseRestoreOperation(op) || !core.WholeInstanceDatabaseRestore(op.Restore) || fence == nil {
		return errors.New("原恢复准备缺少完整任务和派发围栏")
	}
	a := fs.Data.Authority
	if _, e := readMySQLWholeNoWorkAt(a, op); e == nil {
		return publishMySQLWholeNoWorkAt(a, op)
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	var job mysqlJob
	if e := mysqlMaintenancePrivateJSON(a.Jobs, op.JobID+".json", 2<<20, &job); e != nil {
		return e
	}
	if !sameOverwriteOperation(job.Operation, op) {
		return errors.New("原准备任务载荷变化")
	}
	if job.Result.State == core.DatabaseRestoreCleanupPending && verifyMySQLWholeRestoreReservationReleasedAt(a, job) == nil {
		return nil
	}
	g, e := readMySQLRestoreMaintenanceAt(a.Guards, op.JobID)
	if e == nil {
		if !sameOverwriteOperation(g.Operation, op) || closeOriginal == nil {
			return errors.New("原维护准备与任务不符")
		}
		if e = fence(ctx); e != nil {
			return e
		}
		// Even without a data journal, an existing maintenance guard owns real
		// access changes. Release/retirement uses that guard, never no-work.
		return finishMySQLWholeRestoreJobAt(ctx, a, op, nil, closeOriginal)
	}
	if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	r, e := readMySQLMaintenanceAdminAt(a.Guards, op.JobID)
	if e == nil {
		if r.Format != 2 || !sameOverwriteOperation(r.Operation, op) || closeOriginal == nil {
			return errors.New("原准备管理员与任务不符")
		}
		if e = fence(ctx); e != nil {
			return e
		}
		return finishMySQLWholeRestoreJobAt(ctx, a, op, nil, closeOriginal)
	}
	if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	return closeMySQLWholeNoWorkAt(ctx, fs, op, fence)
}
