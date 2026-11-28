//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
)

// This producer publishes one protected handoff for the original queue job.
// The independent observer owns post-dispatch reconciliation. Completion of
// this producer cannot mean installation or a closed migration transaction.
func (s *Service) migrateIntrusionBackend(ctx context.Context, add func(string)) error {
	id, err := intrusionOriginalJob(ctx)
	if err != nil {
		return err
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
	// Any original evidence prevents a second attempt. Even a saved plan
	// without a guard is an uncertain first attempt, never a dispatch grant.
	if _, _, err = s.intrusionBackendPlanRead(id); !errors.Is(err, os.ErrNotExist) {
		return errors.Join(errors.New("原后端迁移已有准备记录，请按原任务核对；未重新派发"), err)
	}
	prepared, err := s.prepareNativeProtectedIntrusionStartup(ctx, lock)
	if err != nil {
		return err
	}
	add("已保存原迁移守卫并启动独立观察器")
	// Persist the target factory while the original legacy process still
	// protects its tickets. This MUST precede the live lease/native handoff;
	// its independent recovery owns every partial forward image.
	if err = s.persistIntrusionColdTargetFactory(ctx, lock, prepared.Guard, prepared.Raw); err != nil {
		return err
	}
	add("已绑定原配置图像并受控保存目标规则配置；原服务尚未切换")
	lease, err := s.openIntrusionStartupLease(ctx, lock, prepared.Guard, prepared.Raw, prepared.Guard.Protection.Control)
	if err != nil {
		return err
	}
	defer lease.Close()
	if _, err = lease.ProtectOriginal(ctx); err != nil {
		return err
	}
	add("已核对原封禁票据与期限并建立临时内核保护")
	if err = lease.publishAndLoadProtectedStartupFiles(ctx); err != nil {
		return err
	}
	add("已按原任务发布受管启动定义并提交一次服务交接，等待原观察器核对")
	return errors.New("原迁移交接已提交，请核对原任务与独立观察结果，再通过恢复页完成闭合核对")
}
