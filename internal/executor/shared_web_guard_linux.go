//go:build linux

package executor

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// A receipt can precede its worker snapshot, including for sites without workers.
// Check both durable sources before allowing another writer of shared Web state.
func (s *Service) sharedWebMutationGuard() error {
	if err := s.sharedSiteMutationGuard(); err != nil {
		return err
	}
	if err := s.apacheNativeBodyNoPending(); err != nil {
		return err
	}
	return s.nginxPendingGuard()
}

// Recovery of an interrupted Nginx selection may clear its own pending guard,
// but it must still respect unresolved website receipts and snapshots.
func (s *Service) sharedSiteMutationGuard() error {
	if err := s.panelAccessPendingGuard(); err != nil {
		return err
	}
	return s.sharedSiteOperationsGuard()
}
func (s *Service) sharedSiteOperationsGuard() error {
	return s.sharedSiteOperationsGuardExcept("")
}
func (s *Service) sharedSiteOperationsGuardExcept(own string) error {
	s.siteApplyQueueMu.Lock()
	items, err := readSiteApplyRecords(s.siteApplyDir())
	s.siteApplyQueueMu.Unlock()
	if err != nil {
		return fmt.Errorf("网站执行记录无法核验，暂不修改共享 Web 配置：%w", err)
	}
	for _, item := range items {
		if item.ID != own && (siteApplyPending(item.State) || item.State == "needs_attention" || item.Request.Operation == "archive" && item.Request.Site.Settings.WebServer == "apache" && !item.Acknowledged) {
			return fmt.Errorf("网站任务 %s 尚在执行或待恢复，请先在任务详情核对恢复，再修改共享 Web 配置", item.JobID)
		}
	}
	if err := s.siteWorkerGlobalGuard(""); err != nil {
		return fmt.Errorf("暂不修改共享 Web 配置：%w", err)
	}
	if err := s.siteArchiveGlobalGuard(own); err != nil {
		return fmt.Errorf("暂不修改共享 Web 配置：%w", err)
	}
	if err := s.siteArchiveRestoreGlobalGuard(own); err != nil {
		return fmt.Errorf("暂不修改共享 Web 配置：%w", err)
	}
	return nil
}

// Serialize admission with site/worker queue publication. The first check must
// precede mu: an in-progress site apply can hold mu while draining for minutes.
// Keep admission until the write finishes so no new site receipt races the write.
func (s *Service) lockWebMutation(shared bool) (func(), error) {
	return s.lockWebMutationContext(context.Background(), shared)
}

// Synchronous requests must not acquire write locks after their caller has
// disconnected or timed out. Durable queue operations retain their own context.
func lockWebMutex(ctx context.Context, mu *sync.Mutex) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if mu.TryLock() {
			if err := ctx.Err(); err != nil {
				mu.Unlock()
				return err
			}
			return nil
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (s *Service) lockWebMutationContext(ctx context.Context, shared bool) (func(), error) {
	return s.lockWebMutationAdmission(ctx, shared, false)
}

// Fixed installer inspections keep every pending-operation guard and the same
// locks, but cannot require a WAF migration before the new binary is installed.
// Callers that proceed to a website write must separately admit hot mutation.
func (s *Service) lockWebInspectionContext(ctx context.Context) (func(), error) {
	guard := func() error {
		if err := s.sharedSiteMutationGuard(); err != nil {
			return err
		}
		return s.nginxPendingGuardWithoutPanelAccess()
	}
	return s.lockWebMutationGuard(ctx, true, guard)
}

func (s *Service) lockWebMutationAdmission(ctx context.Context, shared, recoverNginx bool) (func(), error) {
	guard := s.sharedWebMutationGuard
	if recoverNginx {
		guard = s.sharedSiteMutationGuard
	}
	return s.lockWebMutationGuard(ctx, shared, guard)
}

func (s *Service) lockPanelAccessRecovery(ctx context.Context) (func(), error) {
	guard := func() error {
		if err := s.sharedSiteOperationsGuard(); err != nil {
			return err
		}
		return s.nginxPendingGuardWithoutPanelAccess()
	}
	return s.lockWebMutationGuard(ctx, true, guard)
}

func (s *Service) lockWebMutationGuard(ctx context.Context, shared bool, guard func() error) (func(), error) {
	if !shared {
		if err := lockWebMutex(ctx, &s.mu); err != nil {
			return nil, err
		}
		return s.mu.Unlock, nil
	}
	if err := lockWebMutex(ctx, &s.siteMutationAdmissionMu); err != nil {
		return nil, err
	}
	if err := guard(); err != nil {
		s.siteMutationAdmissionMu.Unlock()
		return nil, err
	}
	processLock, err := nginxLockContext(ctx, s.Config.StateDir)
	if err != nil {
		s.siteMutationAdmissionMu.Unlock()
		return nil, err
	}
	if err := lockWebMutex(ctx, &s.mu); err != nil {
		processLock.Close()
		s.siteMutationAdmissionMu.Unlock()
		return nil, err
	}
	if err := guard(); err != nil {
		s.mu.Unlock()
		processLock.Close()
		s.siteMutationAdmissionMu.Unlock()
		return nil, err
	}
	return func() {
		s.mu.Unlock()
		processLock.Close()
		s.siteMutationAdmissionMu.Unlock()
	}, nil
}

func (s *Service) lockSiteWebMutation(ctx context.Context) (func(), error) {
	lock, err := nginxLockContext(ctx, s.Config.StateDir)
	if err != nil {
		return nil, err
	}
	if err := s.nginxPendingGuard(); err != nil {
		lock.Close()
		return nil, err
	}
	return func() { lock.Close() }, nil
}

func softwareWritesSharedWeb(id string) bool {
	switch id {
	case "nginx-waf", "apache-waf", "website-analytics", "website-statistics-v2":
		return true
	}
	return false
}

func moduleWritesSharedWeb(id, action string) bool {
	return id == "load-balance" && (action == "save" || action == "remove")
}
