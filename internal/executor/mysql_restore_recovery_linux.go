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
	"strings"
	"time"
)

// Preserved in the original job before independent reconciliation. A recovery
// cannot turn into another restore submission or discard its first failure.
type mysqlWholeRestoreRecovery struct {
	Format            int                  `json:"format"`
	OperationSHA256   string               `json:"operation_SHA256"`
	Original          core.DatabaseResult  `json:"original_result"`
	OriginalJobSHA256 string               `json:"original_job_SHA256"`
	CreatedAt         string               `json:"created_at"`
	Binding           string               `json:"binding"`
	Recovered         *core.DatabaseResult `json:"recovered_result,omitempty"`
	RecoveredAt       string               `json:"recovered_at,omitempty"`
	RecoveredBinding  string               `json:"recovered_binding,omitempty"`
}

type MySQLWholeRestoreRecoveryStatus = core.DatabaseRestoreRecoveryDataStatus

func mysqlWholeRecoveryBinding(r mysqlWholeRestoreRecovery) string {
	r.Binding, r.Recovered, r.RecoveredAt, r.RecoveredBinding = "", nil, "", ""
	raw, _ := json.Marshal(r)
	return core.Hash(string(raw))
}

func mysqlWholeRecoveryCompletionBinding(r mysqlWholeRestoreRecovery) string {
	raw, _ := json.Marshal(struct {
		Binding string              `json:"binding"`
		Result  core.DatabaseResult `json:"result"`
		At      string              `json:"at"`
	}{r.Binding, *r.Recovered, r.RecoveredAt})
	return core.Hash(string(raw))
}

func validMySQLWholeRecovery(op core.DatabaseOperation, r mysqlWholeRestoreRecovery) bool {
	if !validDatabaseRestoreOperation(op) || !core.WholeInstanceDatabaseRestore(op.Restore) || !core.ValidDatabaseRestoreRuntime(op.RestoreRuntime) || r.Format != 1 || r.OperationSHA256 != core.DatabaseRestoreOperationSHA256(op) || r.Binding != mysqlWholeRecoveryBinding(r) || !validMySQLPrivilegeSHA(r.OriginalJobSHA256) || len(r.Original.Error) > 32768 || r.Original.RestoreCleanup != nil || r.Original.RestoreNoWork != nil {
		return false
	}
	if r.Original.State != "queued" && r.Original.State != "running" && r.Original.State != "failed" {
		return false
	}
	if _, e := time.Parse(time.RFC3339, r.CreatedAt); e != nil {
		return false
	}
	original, _ := json.Marshal(mysqlJob{Operation: op, Result: r.Original})
	if core.Hash(string(original)) != r.OriginalJobSHA256 {
		return false
	}
	if r.Recovered == nil {
		return r.RecoveredAt == "" && r.RecoveredBinding == ""
	}
	if len(r.Recovered.Steps) != 0 || r.RecoveredBinding != mysqlWholeRecoveryCompletionBinding(r) {
		return false
	}
	if _, e := time.Parse(time.RFC3339, r.RecoveredAt); e != nil {
		return false
	}
	return core.ValidateDatabaseRestoreCleanup(op, *r.Recovered) == nil || core.ValidateDatabaseRestoreNoWork(op, *r.Recovered) == nil
}

func wholeRecoveryStatus(j mysqlJob) (MySQLWholeRestoreRecoveryStatus, error) {
	s := MySQLWholeRestoreRecoveryStatus{JobID: j.Operation.JobID, State: "not_started"}
	if j.Recovery == nil {
		return s, nil
	}
	r := *j.Recovery
	if !validMySQLWholeRecovery(j.Operation, r) {
		return s, errors.New("原独立恢复意图或完成凭据损坏，未接管")
	}
	s.State, s.OriginalState, s.OriginalError = "prepared", r.Original.State, r.Original.Error
	if r.Recovered != nil {
		s.State = "recovered"
		if c := r.Recovered.RestoreCleanup; c != nil {
			s.Outcome, s.Revision, s.CleanupState = c.Outcome, c.Revision, c.State
		} else {
			s.Outcome, s.Revision = "original_preserved", r.Recovered.RestoreNoWork.Revision
		}
	}
	return s, nil
}

func mysqlWholeRecoveryProducerFence(j mysqlJob) error {
	if j.Recovery == nil {
		return nil
	}
	if !validMySQLWholeRecovery(j.Operation, *j.Recovery) {
		return errors.New("原独立恢复意图损坏")
	}
	return errors.New("原任务已转入独立恢复，禁止生产者重新执行")
}

func mysqlWholeRecoveryPending(j mysqlJob) (bool, error) {
	if j.Recovery == nil {
		return false, nil
	}
	if !validMySQLWholeRecovery(j.Operation, *j.Recovery) {
		return false, errors.New("原独立恢复意图损坏，保留归档、程序和实例占用")
	}
	return j.Recovery.Recovered == nil, nil
}

func mysqlWholeRecoveryReferencesAt(ctx context.Context, base, release string) ([]core.RuntimeReference, error) {
	root, e := importRoot(base)
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	defer root.Close()
	d, e := root.Open(".")
	if e != nil {
		return nil, e
	}
	defer d.Close()
	entries, e := d.ReadDir(10001)
	if e != nil && !errors.Is(e, io.EOF) {
		return nil, e
	}
	if len(entries) > 10000 {
		return nil, errors.New("原独立恢复清单超限，未放行更新")
	}
	refs := []core.RuntimeReference{}
	for _, entry := range entries {
		if e = ctx.Err(); e != nil {
			return nil, e
		}
		if !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		if !core.ValidID(id) {
			return nil, errors.New("原独立恢复目录含未知任务")
		}
		var j mysqlJob
		if e = mysqlMaintenancePrivateJSON(base, entry.Name(), 2<<20, &j); e != nil || j.Operation.JobID != id {
			return nil, errors.New("原独立恢复任务无法完整核对")
		}
		pending, e := mysqlWholeRecoveryPending(j)
		if e != nil {
			return nil, e
		}
		if pending && (release == "" || j.Operation.Server.ReleaseID == release) {
			refs = append(refs, core.RuntimeReference{Kind: "mysql_restore_recovery", ID: id, Name: j.Operation.Database.Name, State: "prepared"})
		}
	}
	return refs, nil
}

// Caller holds the original admission/instance/runtime/archive locks and the
// installed program lease. The callback is fixed by the production CLI; no
// request supplies SQL, paths, credentials or a replacement operation.
func prepareMySQLWholeRecoveryJobAt(ctx context.Context, fs mysqlMaintenanceAuthorityFS, observed mysqlJob, fence func(context.Context) error) (mysqlJob, error) {
	empty := mysqlJob{}
	op := observed.Operation
	if !validDatabaseRestoreOperation(op) || !core.WholeInstanceDatabaseRestore(op.Restore) || !core.ValidDatabaseRestoreRuntime(op.RestoreRuntime) || observed.DispatchAbort != nil || fence == nil {
		return empty, errors.New("独立恢复缺少同安装包原任务和固定围栏")
	}
	if _, e := wholeRecoveryStatus(observed); e != nil {
		return empty, e
	}
	if e := fence(ctx); e != nil {
		return empty, e
	}
	path := filepath.Join(fs.Jobs, op.JobID+".json")
	var j mysqlJob
	if e := mysqlMaintenancePrivateJSON(fs.Jobs, op.JobID+".json", 2<<20, &j); e != nil || !reflect.DeepEqual(j, observed) {
		return empty, errors.New("围栏期间原任务记录变化，未发布恢复意图")
	}
	if j.Recovery == nil {
		raw, _ := json.Marshal(j)
		r := mysqlWholeRestoreRecovery{Format: 1, OperationSHA256: core.DatabaseRestoreOperationSHA256(op), Original: j.Result, OriginalJobSHA256: core.Hash(string(raw)), CreatedAt: core.Now()}
		r.Binding = mysqlWholeRecoveryBinding(r)
		if !validMySQLWholeRecovery(op, r) {
			return empty, errors.New("原任务不能创建独立恢复意图")
		}
		j.Recovery = &r
		encoded, _ := json.Marshal(j)
		if len(encoded) > 2<<20 {
			return empty, errors.New("原恢复历史超过任务保存限制")
		}
		if e := writeJSON(path, j); e != nil {
			return empty, e // A visible intent remains fencing; never assume no write.
		}
	}
	return j, nil
}

func recoverMySQLWholeJobAt(ctx context.Context, fs mysqlMaintenanceAuthorityFS, observed mysqlJob, fence func(context.Context) error, closeOriginal func(context.Context) error) (MySQLWholeRestoreRecoveryStatus, error) {
	empty := MySQLWholeRestoreRecoveryStatus{}
	if !validDatabaseRestoreOperation(observed.Operation) || !core.WholeInstanceDatabaseRestore(observed.Operation.Restore) || !core.ValidDatabaseRestoreRuntime(observed.Operation.RestoreRuntime) || observed.DispatchAbort != nil || fence == nil || closeOriginal == nil {
		return empty, errors.New("独立恢复缺少固定结案入口")
	}
	if s, e := wholeRecoveryStatus(observed); e != nil || s.State == "recovered" {
		return s, e // No SQL, current data scan or history refresh after closure.
	}
	j, e := prepareMySQLWholeRecoveryJobAt(ctx, fs, observed, fence)
	if e != nil {
		return empty, e
	}
	op, path := j.Operation, filepath.Join(fs.Jobs, j.Operation.JobID+".json")
	if e := fence(ctx); e != nil {
		return empty, e
	}
	closeErr := closeOriginal(ctx)
	var latest mysqlJob
	if e := mysqlMaintenancePrivateJSON(fs.Jobs, op.JobID+".json", 2<<20, &latest); e != nil || !sameOverwriteOperation(latest.Operation, op) || latest.Recovery == nil || !reflect.DeepEqual(latest.Recovery, j.Recovery) {
		return empty, errors.Join(closeErr, errors.New("恢复后原任务或历史意图变化"))
	}
	result := latest.Result
	result.Steps = nil
	if core.ValidateDatabaseRestoreCleanup(op, result) != nil && core.ValidateDatabaseRestoreNoWork(op, result) != nil {
		return empty, errors.Join(closeErr, errors.New("原任务尚无完整数据/访问结案凭据，保留原意图等待明确接续"))
	}
	if result.RestoreCleanup != nil {
		if _, e := readMySQLMaintenancePendingAuthorityAt(fs, op, latest); e != nil {
			return empty, errors.Join(closeErr, e)
		}
	} else if proof, e := observeMySQLWholeNoWorkAt(fs, op); e != nil || !reflect.DeepEqual(proof, latest.Result) {
		return empty, errors.Join(closeErr, errors.New("原未执行结果缺少相同的持久证明"))
	}
	// The result is already durable in the original job. Keep an immutable copy
	// so inspecting this old recovery never fingerprints later accepted writes.
	r := *latest.Recovery
	r.Recovered, r.RecoveredAt = &result, core.Now()
	r.RecoveredBinding = mysqlWholeRecoveryCompletionBinding(r)
	if !validMySQLWholeRecovery(op, r) {
		return empty, errors.New("原独立恢复完成凭据无法核对")
	}
	latest.Recovery = &r
	if e := writeJSON(path, latest); e != nil {
		return empty, e
	}
	return wholeRecoveryStatus(latest)
}

func InspectMySQLWholeRestoreRecovery(ctx context.Context, id string) (MySQLWholeRestoreRecoveryStatus, error) {
	if os.Geteuid() != 0 || !core.ValidID(id) {
		return MySQLWholeRestoreRecoveryStatus{}, errors.New("独立恢复检查只接受本机root和原任务ID")
	}
	if e := ctx.Err(); e != nil {
		return MySQLWholeRestoreRecoveryStatus{}, e
	}
	j, e := readMySQLJob(id)
	if e != nil {
		return MySQLWholeRestoreRecoveryStatus{}, e
	}
	if !core.WholeInstanceDatabaseRestore(j.Operation.Restore) {
		return MySQLWholeRestoreRecoveryStatus{}, errors.New("原任务不是整实例数据库恢复")
	}
	return wholeRecoveryStatus(j)
}

func RecoverMySQLWholeRestore(ctx context.Context, id string) (MySQLWholeRestoreRecoveryStatus, error) {
	if os.Geteuid() != 0 || !core.ValidID(id) {
		return MySQLWholeRestoreRecoveryStatus{}, errors.New("独立恢复只接受本机root和原任务ID")
	}
	j, e := readMySQLJob(id)
	if e != nil {
		return MySQLWholeRestoreRecoveryStatus{}, e
	}
	if s, e := wholeRecoveryStatus(j); e != nil || s.State == "recovered" {
		return s, e
	}
	lease, e := mysqlRestoreProtocolLease(j.Operation)
	if e != nil {
		return MySQLWholeRestoreRecoveryStatus{}, e
	}
	defer lease.Close()
	admission, e := lockMySQLJobAdmissionAt(mysqlJobs, id)
	if e != nil {
		return MySQLWholeRestoreRecoveryStatus{}, e
	}
	defer admission.Close()
	fs := managedMySQLWholeRestoreLifecycleFS()
	unlock, e := lockMySQLWholePreparationAt(fs.Data.Authority, j.Operation.Server.ID)
	if e != nil {
		return MySQLWholeRestoreRecoveryStatus{}, e
	}
	defer unlock()
	fence := func(c context.Context) error { return fenceMySQLMaintenanceDispatch(c, id) }
	return recoverMySQLWholeJobAt(ctx, fs.Data.Authority, j, fence, func(c context.Context) error {
		if _, e := readOverwriteJournal(fs.Data.Authority.Overwrites, id); e == nil {
			return finishMySQLWholeRestoreJobAt(c, fs.Data.Authority, j.Operation, nil, func(c context.Context) (core.DatabaseResult, error) {
				return finishManagedMySQLWholeRestore(c, j.Operation)
			})
		} else if !errors.Is(e, os.ErrNotExist) {
			return e
		}
		return recoverMySQLWholePreparationAt(c, fs, j.Operation, fence, func(c context.Context) (core.DatabaseResult, error) {
			return finishManagedMySQLWholePreparation(c, j.Operation, fence)
		})
	})
}
