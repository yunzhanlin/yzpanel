//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"

	"local/panel/internal/core"
)

const intrusionMigrationNotStarted = "not_started"

type intrusionMigrationResult struct {
	Format        int               `json:"format"`
	JobID         string            `json:"job_id"`
	IntentSHA256  string            `json:"intent_sha256"`
	ClaimSHA256   string            `json:"claim_sha256"`
	State         string            `json:"state"`
	FinishedAt    string            `json:"finished_at"`
	Detail        string            `json:"detail"`
	RecoveryJobID string            `json:"recovery_job_id,omitempty"`
	StoppedUnit   map[string]string `json:"stopped_unit,omitempty"`
}

func (s *Service) intrusionMigrationResultRead(id string) (out intrusionMigrationResult, err error) {
	intent, launch, err := s.intrusionMigrationLaunchRead(id)
	if err != nil {
		return out, err
	}
	root, err := s.intrusionMigrationWorkerRoot(false)
	if err != nil {
		return out, err
	}
	defer root.Close()
	raw, pin, err := intrusionRejoinRead(root, id+".closed.json", id+".closed.json", 8192)
	if err != nil {
		return out, err
	}
	if !pin.Exists {
		return out, os.ErrNotExist
	}
	if pin.Mode != 0600 || !intrusionStartupRestartCanonical(raw, &out) || (out.Format != 1 && out.Format != 2) || out.JobID != id ||
		out.IntentSHA256 != hardeningJournalDigest(launch) || out.State != intrusionMigrationNotStarted ||
		!hardeningCanonicalTime(out.FinishedAt) || out.FinishedAt < intent.CreatedAt || len(out.Detail) < 1 || len(out.Detail) > 2048 {
		return out, errors.New("迁移准备前终态与原启动意图不匹配")
	}
	claimRaw, claimPin, err := intrusionRejoinRead(root, id+".started.json", id+".started.json", 8192)
	var claim intrusionMigrationWorkerClaim
	if err != nil || !claimPin.Exists || claimPin.Mode != 0600 || decodeIntrusionV2JSON(claimRaw, &claim) != nil ||
		claim.JobID != id || claim.IntentSHA256 != out.IntentSHA256 || !core.ValidID(claim.InvocationID) || claim.PID < 1 ||
		!hardeningCanonicalTime(claim.At) || claim.At < intent.CreatedAt || out.FinishedAt < claim.At ||
		out.ClaimSHA256 != hardeningJournalDigest(claimRaw) {
		return out, errors.New("迁移准备前终态缺原完整执行声明")
	}
	if out.Format == 1 {
		if out.RecoveryJobID != "" || out.StoppedUnit != nil {
			return out, errors.New("迁移工作进程原终态不能携带恢复身份")
		}
	} else if !core.ValidID(out.RecoveryJobID) || out.RecoveryJobID == id || validateIntrusionMigrationStopped(out.StoppedUnit, id, claim) != nil {
		return out, errors.New("迁移准备前恢复终态缺原停止单元证据")
	}
	// A preparation for this same job would contradict a no-preparation result.
	if _, _, err = s.intrusionBackendPlanRead(id); !errors.Is(err, os.ErrNotExist) {
		return out, errors.Join(errors.New("迁移准备前终态与已存在的准备证据冲突"), err)
	}
	inventory, err := s.intrusionJournalInventoryRead()
	if err != nil {
		return out, err
	}
	if inventory.TemporaryFiles != 0 {
		return out, errors.New("迁移准备前终态存在未闭合临时证据")
	}
	if _, exists := inventory.Records[id]; exists {
		return out, errors.New("迁移准备前终态与另一原事务身份冲突")
	}
	_, again, err := s.intrusionMigrationLaunchRead(id)
	if err != nil || !bytes.Equal(launch, again) {
		return out, errors.New("迁移准备前终态读取期间原启动意图改变")
	}
	return out, nil
}

// Only the already-claimed helper calls this after its controller returns.
// The same compatibility and EX journal locks serialize proof of no preparation
// with publication. A saved plan/guard never qualifies for this result.
func (s *Service) closeIntrusionMigrationBeforePreparation(ctx context.Context, id string, runErr error) error {
	if runErr == nil {
		return nil
	}
	compatible, err := s.lockIntrusionCompatibility(ctx)
	if err != nil {
		return err
	}
	defer compatible()
	lock, err := s.intrusionMutationLockContext(ctx)
	if err != nil {
		return err
	}
	defer lock.Close()
	if _, _, err = s.intrusionBackendPlanRead(id); err == nil {
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err = s.intrusionJournalRequireClosed(); err != nil {
		return err
	}
	inventory, err := s.intrusionJournalInventoryRead()
	if err != nil {
		return err
	}
	if _, exists := inventory.Records[id]; exists || inventory.TemporaryFiles != 0 {
		return errors.New("迁移准备前收尾与已有原事务或临时证据冲突")
	}
	if previous, err := s.intrusionMigrationResultRead(id); err == nil {
		if previous.State == intrusionMigrationNotStarted {
			return nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	intent, launch, err := s.intrusionMigrationLaunchRead(id)
	if err != nil {
		return err
	}
	boot, err := s.intrusionJournalBoot()
	if err != nil || boot != intent.BootID {
		return errors.New("迁移准备前收尾启动身份改变")
	}
	root, err := s.intrusionMigrationWorkerRoot(false)
	if err != nil {
		return err
	}
	defer root.Close()
	claimRaw, pin, err := intrusionRejoinRead(root, id+".started.json", id+".started.json", 8192)
	var claim intrusionMigrationWorkerClaim
	if err != nil || !pin.Exists || decodeIntrusionV2JSON(claimRaw, &claim) != nil ||
		claim.JobID != id || claim.IntentSHA256 != hardeningJournalDigest(launch) || claim.PID != os.Getpid() ||
		claim.InvocationID != os.Getenv("INVOCATION_ID") || !core.ValidID(claim.InvocationID) {
		return errors.New("迁移准备前收尾不属于原实际工作进程")
	}
	detail := runErr.Error()
	if len(detail) == 0 || len(detail) > 2048 {
		detail = "原迁移在准备前结束，详细错误见原工作单元日志"
	}
	result := intrusionMigrationResult{Format: 1, JobID: id, IntentSHA256: hardeningJournalDigest(launch), ClaimSHA256: hardeningJournalDigest(claimRaw), State: intrusionMigrationNotStarted, FinishedAt: core.Now(), Detail: detail}
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	return intrusionBackendExclusiveWrite(root, id+".closed.json", append(raw, '\n'))
}
