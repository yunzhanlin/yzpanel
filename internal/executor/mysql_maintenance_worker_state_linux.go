//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type mysqlMaintenanceWorkAttempt struct {
	ID               string `json:"id"`
	CleanupID        string `json:"cleanup_id"`
	CreatedAt        string `json:"created_at"`
	Authority        string `json:"authority_binding,omitempty"`
	RetiredOnly      bool   `json:"retired_only"`
	BaseMissing      bool   `json:"base_missing"`
	BaseSHA          string `json:"base_SHA256,omitempty"`
	BaseCanonicalSHA string `json:"base_canonical_SHA256,omitempty"`
	BaseCount        int    `json:"base_attempts"`
}

type mysqlMaintenanceWorkController struct {
	Format        int                           `json:"format"`
	JobID         string                        `json:"job_id"`
	AdminBinding  string                        `json:"administrator_binding"`
	RetirementSHA string                        `json:"retirement_SHA256"`
	Program       string                        `json:"program"`
	ProgramSHA    string                        `json:"program_SHA256"`
	Attempts      []mysqlMaintenanceWorkAttempt `json:"attempts"`
}

type mysqlMaintenanceWorkReceipt struct {
	Format         int    `json:"format"`
	JobID          string `json:"job_id"`
	WorkerID       string `json:"worker_id"`
	InputSHA       string `json:"input_SHA256"`
	State          string `json:"state"`
	PID            int    `json:"PID,omitempty"`
	StartTicks     uint64 `json:"start_ticks,omitempty"`
	Invocation     string `json:"invocation_id,omitempty"`
	StartedAt      string `json:"started_at,omitempty"`
	FinishedAt     string `json:"finished_at,omitempty"`
	RetiredSHA     string `json:"retired_record_SHA256,omitempty"`
	CleanupSHA     string `json:"cleanup_SHA256,omitempty"`
	CleanupMissing bool   `json:"cleanup_missing,omitempty"`
	Error          string `json:"error,omitempty"`
}

func mysqlMaintenanceWorkRetirementSHA(r mysqlMaintenanceAdminRecord) string {
	raw, _ := json.Marshal(r.Retirement)
	return core.Hash(string(raw))
}

func mysqlMaintenanceWorkInput(c mysqlMaintenanceWorkController, a mysqlMaintenanceWorkAttempt) string {
	c.Attempts = []mysqlMaintenanceWorkAttempt{a}
	raw, _ := json.Marshal(c)
	return core.Hash(string(raw))
}

func mysqlMaintenanceWorkReceiptName(job, worker string) string {
	return job + ".administrator-worker-" + worker + ".json"
}

func validMySQLMaintenanceWorkController(c mysqlMaintenanceWorkController, r mysqlMaintenanceAdminRecord) bool {
	if c.Format != 1 || r.Format != 2 || r.Retirement == nil || r.Phase != "dropping" && r.Phase != "retired" || c.JobID != r.Operation.JobID || c.AdminBinding != r.Binding || c.RetirementSHA != mysqlMaintenanceWorkRetirementSHA(r) || !mysqlCleanupProgramPath.MatchString(c.Program) || filepath.Clean(c.Program) != c.Program || !validMySQLPrivilegeSHA(c.ProgramSHA) || len(c.Attempts) < 1 || len(c.Attempts) > 16 {
		return false
	}
	seen := map[string]bool{}
	for _, a := range c.Attempts {
		if !core.ValidID(a.ID) || seen[a.ID] || !core.ValidID(a.CleanupID) || a.RetiredOnly && (a.Authority != "" || r.Phase != "retired") || !a.RetiredOnly && !validMySQLPrivilegeSHA(a.Authority) {
			return false
		}
		seen[a.ID] = true
		if _, e := time.Parse(time.RFC3339, a.CreatedAt); e != nil {
			return false
		}
		if a.BaseMissing {
			if a.BaseSHA != "" || a.BaseCanonicalSHA != "" || a.BaseCount != 0 {
				return false
			}
		} else if !validMySQLPrivilegeSHA(a.BaseSHA) || !validMySQLPrivilegeSHA(a.BaseCanonicalSHA) || a.BaseCount < 1 || a.BaseCount > 16 {
			return false
		}
	}
	return true
}

func readMySQLMaintenanceWorkAt(base string, r mysqlMaintenanceAdminRecord) (mysqlMaintenanceWorkController, error) {
	var c mysqlMaintenanceWorkController
	raw, e := rehearsalPrivateBytes(base, r.Operation.JobID+".administrator-worker.json", 128<<10)
	if e != nil {
		return c, e
	}
	if decodeNginxGuardObject(raw, &c) != nil || !validMySQLMaintenanceWorkController(c, r) {
		return c, errors.New("原管理员独立工作意图不完整或绑定变化")
	}
	return c, nil
}

func saveMySQLMaintenanceWorkAt(base string, r mysqlMaintenanceAdminRecord, c mysqlMaintenanceWorkController) error {
	if !validMySQLMaintenanceWorkController(c, r) {
		return errors.New("拒绝保存无效原独立工作意图")
	}
	old, e := readMySQLMaintenanceWorkAt(base, r)
	if e == nil {
		if len(c.Attempts) != len(old.Attempts)+1 {
			return errors.New("独立工作意图只允许明确追加一次")
		}
		prefix := c
		prefix.Attempts = c.Attempts[:len(old.Attempts)]
		if !sameJournalValue(prefix, old) {
			return errors.New("原程序、绑定或历史工作尝试不能替换")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	} else if len(c.Attempts) != 1 {
		return errors.New("缺少原独立工作历史")
	}
	raw, _ := json.Marshal(c)
	if len(raw) > 128<<10 {
		return errors.New("原工作历史超过128KiB")
	}
	return atomicWrite(filepath.Join(base, c.JobID+".administrator-worker.json"), raw, 0600)
}

func validMySQLMaintenanceWorkReceipt(c mysqlMaintenanceWorkController, a mysqlMaintenanceWorkAttempt, r mysqlMaintenanceWorkReceipt) bool {
	if r.Format != 1 || r.JobID != c.JobID || r.WorkerID != a.ID || r.InputSHA != mysqlMaintenanceWorkInput(c, a) || len(r.Error) > 4096 {
		return false
	}
	if r.State == "dispatching" {
		return r.PID == 0 && r.StartTicks == 0 && r.Invocation == "" && r.StartedAt == "" && r.FinishedAt == "" && r.RetiredSHA == "" && r.CleanupSHA == "" && !r.CleanupMissing && r.Error == ""
	}
	if r.PID < 1 || r.StartTicks == 0 || !core.ValidID(r.Invocation) {
		return false
	}
	if _, e := time.Parse(time.RFC3339, r.StartedAt); e != nil {
		return false
	}
	if r.State == "running" {
		return r.FinishedAt == "" && r.Error == "" && r.RetiredSHA == "" && r.CleanupSHA == "" && !r.CleanupMissing
	}
	if _, e := time.Parse(time.RFC3339, r.FinishedAt); e != nil {
		return false
	}
	if r.State == "failed" {
		return r.Error != "" && r.RetiredSHA == "" && r.CleanupSHA == "" && !r.CleanupMissing
	}
	return r.State == "succeeded" && r.Error == "" && validMySQLPrivilegeSHA(r.RetiredSHA) && (r.CleanupMissing && r.CleanupSHA == "" || !r.CleanupMissing && validMySQLPrivilegeSHA(r.CleanupSHA))
}

func readMySQLMaintenanceWorkReceiptAt(base string, c mysqlMaintenanceWorkController, a mysqlMaintenanceWorkAttempt) (mysqlMaintenanceWorkReceipt, error) {
	var r mysqlMaintenanceWorkReceipt
	raw, e := rehearsalPrivateBytes(base, mysqlMaintenanceWorkReceiptName(c.JobID, a.ID), 16<<10)
	if e != nil {
		return r, e
	}
	if decodeNginxGuardObject(raw, &r) != nil || !validMySQLMaintenanceWorkReceipt(c, a, r) {
		return r, errors.New("原独立工作回执损坏或身份变化")
	}
	return r, nil
}

func saveMySQLMaintenanceWorkReceiptAt(base string, c mysqlMaintenanceWorkController, a mysqlMaintenanceWorkAttempt, r mysqlMaintenanceWorkReceipt) error {
	if !validMySQLMaintenanceWorkReceipt(c, a, r) {
		return errors.New("无效独立工作回执")
	}
	old, e := readMySQLMaintenanceWorkReceiptAt(base, c, a)
	if e == nil {
		if old.State == "dispatching" && r.State == "running" {
		} else if old.State == "running" && (r.State == "succeeded" || r.State == "failed") && old.PID == r.PID && old.StartTicks == r.StartTicks && old.Invocation == r.Invocation && old.StartedAt == r.StartedAt {
		} else {
			return errors.New("原工作回执不能重放或覆盖终态")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	} else if r.State != "dispatching" {
		return errors.New("原派发回执不存在，不能补造执行")
	}
	raw, _ := json.Marshal(r)
	return atomicWrite(filepath.Join(base, mysqlMaintenanceWorkReceiptName(c.JobID, a.ID)), raw, 0600)
}

func mysqlMaintenanceWorkLockAt(base, job string) (*os.File, error) {
	if !core.ValidID(job) {
		return nil, errors.New("原工作任务ID无效")
	}
	root, e := importRoot(base)
	if e != nil {
		return nil, e
	}
	defer root.Close()
	f, e := openRootPathNoLinks(root, job+".administrator-worker.lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}
	info, e := f.Stat()
	if e == nil {
		e = privateBackupEntry(info, false)
	}
	if e == nil {
		e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	}
	if e != nil {
		f.Close()
		return nil, errors.New("原工作控制器仍被使用，未创建新尝试")
	}
	return f, nil
}

func captureMySQLMaintenanceWorkBase(base string, r mysqlMaintenanceAdminRecord, a *mysqlMaintenanceWorkAttempt) error {
	v, e := readMySQLMaintenanceCleanupAt(base, r)
	if errors.Is(e, os.ErrNotExist) {
		a.BaseMissing = true
		a.CleanupID = core.Hash(r.Binding + "initial cleanup")[:32]
		return nil
	}
	if e != nil {
		return e
	}
	raw, e := rehearsalPrivateBytes(base, r.Operation.JobID+".administrator-cleanup.json", 128<<10)
	if e != nil {
		return e
	}
	canonical, _ := json.Marshal(v)
	a.BaseSHA, a.BaseCanonicalSHA, a.BaseCount = core.Hash(string(raw)), core.Hash(string(canonical)), len(v.Attempts)
	a.CleanupID = a.ID
	return nil
}

// A delayed worker may neither adopt a later journal nor issue another attempt.
// After its own append, exactly the immutable old prefix and its fixed ID are
// allowed. Its controller lock and the instance lock remain held during SQL.
func verifyMySQLMaintenanceWorkLeaseAt(ctx context.Context, base string, r mysqlMaintenanceAdminRecord, c mysqlMaintenanceWorkController, a mysqlMaintenanceWorkAttempt) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	now, e := readMySQLMaintenanceWorkAt(base, r)
	if e != nil {
		return e
	}
	if now.Attempts[len(now.Attempts)-1].ID != a.ID || mysqlMaintenanceWorkInput(now, now.Attempts[len(now.Attempts)-1]) != mysqlMaintenanceWorkInput(c, a) {
		return errors.New("原工作身份已被明确接续，未执行迟到尝试")
	}
	v, e := readMySQLMaintenanceCleanupAt(base, r)
	if errors.Is(e, os.ErrNotExist) && a.BaseMissing {
		return nil
	}
	if e != nil {
		return e
	}
	if len(v.Attempts) == a.BaseCount && !a.BaseMissing {
		raw, e := rehearsalPrivateBytes(base, r.Operation.JobID+".administrator-cleanup.json", 128<<10)
		if e != nil {
			return e
		}
		if core.Hash(string(raw)) == a.BaseSHA {
			return nil
		}
		return errors.New("原工作执行前清理记录已变化")
	}
	if len(v.Attempts) != a.BaseCount+1 || v.Attempts[len(v.Attempts)-1].ID != a.CleanupID {
		return errors.New("清理记录出现其他尝试，未接管")
	}
	if a.BaseMissing {
		return nil
	}
	v.Attempts = v.Attempts[:a.BaseCount]
	raw, _ := json.Marshal(v)
	if core.Hash(string(raw)) != a.BaseCanonicalSHA {
		return errors.New("原清理历史前缀变化")
	}
	return nil
}

func mysqlMaintenanceWorkerUnit(job, worker string) string {
	return "panel-mysql-maintenance-" + job + "-" + worker + ".service"
}
func parseMySQLMaintenanceWorkerUnit(unit string) (string, string, bool) {
	parts := strings.Split(strings.TrimSuffix(strings.TrimPrefix(unit, "panel-mysql-maintenance-"), ".service"), "-")
	if len(parts) != 2 || !core.ValidID(parts[0]) || !core.ValidID(parts[1]) || unit != mysqlMaintenanceWorkerUnit(parts[0], parts[1]) {
		return "", "", false
	}
	return parts[0], parts[1], true
}
