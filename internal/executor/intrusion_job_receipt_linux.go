//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"local/panel/internal/core"
)

var errIntrusionJobReceiptAbsent = errors.New("防入侵原任务无回执")

func (s *Service) intrusionJobReceipt(id string) (receipt core.IntrusionJobReceipt, err error) {
	return s.intrusionJobReceiptContext(context.Background(), id)
}

func (s *Service) intrusionJobReceiptContext(ctx context.Context, id string) (receipt core.IntrusionJobReceipt, err error) {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	if err = ctx.Err(); err != nil {
		return receipt, err
	}
	defer func() {
		if e := ctx.Err(); e != nil {
			receipt, err = core.IntrusionJobReceipt{}, e
		}
	}()
	lock, err := s.intrusionObservationLock()
	if err != nil {
		return receipt, err
	}
	if lock != nil {
		defer lock.Close()
	}
	defer func() {
		if err == nil || errors.Is(err, errIntrusionJobReceiptAbsent) {
			if lockErr := s.intrusionObservationLockCurrent(lock); lockErr != nil {
				receipt, err = core.IntrusionJobReceipt{}, lockErr
			}
		}
	}()
	plan, raw, pendingErr := s.intrusionJournalPending()
	if pendingErr != nil && !errors.Is(pendingErr, os.ErrNotExist) {
		// The backend protocol owns the same pending filename. Only its
		// complete canonical guard may explain a regular-journal decode error.
		g, guard, backendErr := s.intrusionBackendGuardPending()
		if backendErr != nil {
			return receipt, pendingErr
		}
		if lock == nil || g.ID != id {
			return receipt, errors.New("后端原任务或观察锁不匹配")
		}
		return s.intrusionBackendJobReceiptContext(ctx, id, guard)
	}
	inventory, err := s.intrusionJournalInventoryReadContext(ctx)
	if err != nil {
		return receipt, err
	}
	if inventory.TemporaryFiles > 0 {
		return receipt, errors.New("防入侵存在未闭合的事务证据")
	}
	if pendingErr == nil && lock == nil {
		return receipt, errors.New("防入侵待恢复记录缺少原观察锁")
	}
	backend, err := s.intrusionBackendJobReceiptContext(ctx, id, nil)
	if err != nil {
		return receipt, err
	}
	if backend.State != "" {
		if _, regular := inventory.Records[id]; lock == nil || regular || pendingErr == nil {
			return receipt, errors.New("后端恢复历史与防入侵原任务或观察锁冲突")
		}
		return backend, nil
	}
	if _, _, e := s.intrusionBackendPlanRead(id); !errors.Is(e, os.ErrNotExist) {
		return receipt, errors.Join(errors.New("后端原任务有准备证据，无法确认派发结果"), e)
	}
	state, digest, recovery := "pending", "", ""
	if pendingErr == nil {
		if plan.ID != id {
			return receipt, errors.New("另一防入侵原事务尚未闭合")
		}
		digest = hardeningJournalDigest(raw)
		if terminal, ok := inventory.Records[id]; ok && !intrusionTerminalMatches(terminal, plan, raw, terminal.State, terminal.RecoveryJobID) {
			return receipt, errors.New("防入侵终态不属于当前原待恢复记录")
		}
	} else {
		terminal, ok := inventory.Records[id]
		if !ok {
			if _, err := os.Lstat(filepath.Join(s.Config.StateDir, intrusionMigrationWorkerDirectory)); !errors.Is(err, os.ErrNotExist) {
				if result, err := s.intrusionMigrationResultRead(id); err == nil {
					state := intrusionMigrationNotStarted
					if result.Format == 2 {
						state = "previous_backend_recovered"
					}
					return core.IntrusionJobReceipt{JobID: id, Action: "backend-migration", State: state, PlanSHA256: result.IntentSHA256, RecoveryJobID: result.RecoveryJobID}, nil
				} else if !errors.Is(err, os.ErrNotExist) {
					return receipt, err
				}
				if _, launch, e := s.intrusionMigrationLaunchRead(id); e == nil {
					return core.IntrusionJobReceipt{JobID: id, Action: "backend-migration", State: "pending", PlanSHA256: hardeningJournalDigest(launch)}, nil
				} else if !errors.Is(e, os.ErrNotExist) {
					return receipt, e
				}
			}
			return receipt, errIntrusionJobReceiptAbsent
		}
		plan, state, digest = terminal.Plan, terminal.State, terminal.PlanSHA256
		recovery = terminal.RecoveryJobID
	}
	receipt = core.IntrusionJobReceipt{JobID: id, Action: plan.Action, Version: plan.TargetVersion, State: state, PlanSHA256: digest, RecoveryJobID: recovery}
	if plan.Action == "install" || plan.Action == "configure" {
		receipt.Settings = plan.TargetSettings
	}
	return receipt, nil
}

// The caller holds the existing SH lock for active evidence and verifies
// complete backend history before reporting any closed result.
func (s *Service) intrusionBackendJobReceipt(id string, pending []byte) (core.IntrusionJobReceipt, error) {
	return s.intrusionBackendJobReceiptContext(context.Background(), id, pending)
}

func (s *Service) intrusionBackendJobReceiptContext(ctx context.Context, id string, pending []byte) (core.IntrusionJobReceipt, error) {
	if e := ctx.Err(); e != nil {
		return core.IntrusionJobReceipt{}, e
	}
	var receipt core.IntrusionJobReceipt
	format, e := s.intrusionStartupRecoveryTerminalFormat(id)
	if e != nil {
		return receipt, e
	}
	if format == 3 {
		return s.intrusionStartupCurrentRecoveryReceiptContext(ctx, id, pending)
	}
	var closed []byte
	var recovery string
	if terminal, _, err := s.intrusionBackendTerminalRead(id); err == nil {
		closed, recovery = terminal.Guard, terminal.RecoveryJobID
	} else if !errors.Is(err, os.ErrNotExist) {
		return receipt, err
	}
	if terminal, _, err := s.intrusionStartupTerminalRead(id); err == nil {
		if closed != nil {
			return receipt, errors.New("同一后端原任务出现两个恢复终态")
		}
		closed, recovery = terminal.Guard, terminal.RecoveryJobID
	} else if !errors.Is(err, os.ErrNotExist) {
		return receipt, err
	}
	guard, state := closed, "previous_backend_recovered"
	if pending != nil {
		if closed != nil && !bytes.Equal(pending, closed) {
			return receipt, errors.New("后端恢复终态与原待恢复记录冲突")
		}
		inventory, err := s.intrusionJournalInventoryObserveContext(ctx)
		if err != nil {
			return receipt, err
		}
		if _, regular := inventory.Records[id]; regular || inventory.TemporaryFiles != 0 {
			return receipt, errors.New("后端待恢复记录与其他原事务证据冲突")
		}
		guard, state = pending, "pending"
		recovery = ""
	}
	if guard == nil {
		return receipt, nil
	}
	g, err := intrusionBackendGuardDecode(guard)
	if err != nil || g.ID != id {
		return receipt, errors.Join(errors.New("后端回执与原任务不匹配"), err)
	}
	if _, prepared, err := s.intrusionBackendPlanRead(id); err != nil || !bytes.Equal(prepared, g.Preparation) {
		return receipt, errors.Join(errors.New("后端原准备记录不匹配"), err)
	}
	if pending != nil {
		if _, current, err := s.intrusionBackendGuardPending(); err != nil || !bytes.Equal(pending, current) {
			return receipt, errors.Join(errors.New("后端待恢复记录在观察期间改变"), err)
		}
	}
	return core.IntrusionJobReceipt{JobID: id, Action: "backend-migration", State: state, PlanSHA256: hardeningJournalDigest(guard), RecoveryJobID: recovery}, nil
}

func (s *Service) intrusionJobReceiptRoutes(m *http.ServeMux) {
	m.HandleFunc("GET /v1/software/intrusion-prevention/jobs/{job}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		id := r.PathValue("job")
		if !core.ValidID(id) {
			respond(w, 400, map[string]string{"error": "防入侵原任务身份无效"})
			return
		}
		receipt, err := s.intrusionJobReceiptContext(r.Context(), id)
		if err != nil {
			if errors.Is(err, errIntrusionJobReceiptAbsent) {
				respond(w, 404, map[string]string{"error": "未找到防入侵原任务回执", "job_id": id, "state": "absent"})
				return
			}
			respond(w, 503, map[string]string{"error": "防入侵原任务回执暂不可核对"})
			return
		}
		respond(w, 200, receipt)
	})
}
