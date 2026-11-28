//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"time"
)

func validRootArchiveRestoreRequest(in core.ApplyRequest) bool {
	return core.ValidSiteArchiveRestoreRequest(in)
}

func (s *Service) restoreArchivedSite(ctx context.Context, in core.ApplyRequest) (core.ApplyResult, error) {
	return s.runArchivedSiteRestore(ctx, in, false)
}

// A running queue record can precede the private journal. On restart, prove
// the original archive under all mutation locks and record compensation. Never
// replay the requested publication merely because no journal was written yet.
func (s *Service) runArchivedSiteRestore(ctx context.Context, in core.ApplyRequest, recovery bool) (core.ApplyResult, error) {
	result := core.ApplyResult{Status: "needs_attention", Steps: []core.Step{}}
	if !core.ValidSiteArchiveRestoreRequest(in) {
		return result, errors.New("归档恢复请求无效")
	}
	if err := s.siteApplyGuard(in.Site.ID, in.AttemptID); err != nil {
		return result, err
	}
	if err := s.phpWorkerMutationBusy(); err != nil {
		return result, err
	}
	if err := s.phpWorkerSiteMutationGuard(in.Site.ID); err != nil {
		return result, err
	}
	guard := func() error {
		if err := s.panelAccessPendingGuard(); err != nil {
			return err
		}
		if err := s.sharedSiteOperationsGuardExcept(in.AttemptID); err != nil {
			return err
		}
		return s.nginxPendingGuard()
	}
	unlock, err := s.lockWebMutationGuard(ctx, true, guard)
	if err != nil {
		return result, err
	}
	defer unlock()
	finishWAF, err := s.lockWAFSiteMutation()
	if err != nil {
		return result, err
	}
	defer finishWAF()
	use, err := s.lockRuntimeUse()
	if err != nil {
		return result, err
	}
	defer use()
	files := s.lockSiteWorkerFiles(in.Site.ID)
	defer files()
	if tr, err := s.siteArchiveRestoreTransaction(in); err != nil {
		return result, err
	} else if tr != nil {
		return tr.recover(ctx)
	}
	// An unwritten attempt can only prove and retain the closed archive on
	// recovery. It does not need a runnable FPM pool because it never starts it.
	tr, err := s.prepareSiteArchiveRestoreIntent(ctx, in, !recovery)
	if err != nil {
		return result, err
	}
	if recovery {
		return tr.compensate(ctx, errors.New("恢复执行在持久快照发布前中断，原归档保留"))
	}
	return tr.publish(ctx)
}

func (s *Service) ackArchiveRestore(v siteApplyRecord, expected core.SiteApplyAcknowledgement) error {
	tr, err := s.siteArchiveRestoreTransaction(v.Request)
	if err != nil {
		return err
	}
	if tr == nil {
		return errors.New("恢复的完整持久快照缺失，保留保护")
	}
	return tr.acknowledge(v, expected)
}

func (t *siteArchiveRestoreTransition) archive() *siteArchiveTransition {
	return &siteArchiveTransition{t.s, t.record.Source}
}
func (t *siteArchiveRestoreTransition) verifyLiveReadOnly(ctx context.Context) error {
	if err := t.verifyApacheCurrent(ctx, true); err != nil {
		return err
	}
	a := t.archive()
	if err := a.verifyFiles(false); err != nil {
		return err
	}
	if err := a.checkBinding(false); err != nil {
		return err
	}
	if path, err := t.bindingLocation(); err != nil || t.record.Source.Binding.Exists && path != a.binding() {
		return errors.Join(err, errors.New("生效 PHP 绑定并非本次恢复的原候选文件"))
	}
	if t.record.Request.Site.PHPVersionID != "" {
		actual, err := t.s.poolIntent(ctx, t.record.Request.Site)
		if err != nil {
			return err
		}
		if actual != (phpPoolIntent{t.record.Source.PoolActive, t.record.Source.PoolEnabled}) {
			return errors.New("恢复后的 PHP 活动或自启状态不符原意图")
		}
		if !actual.active {
			return t.s.poolStopped(ctx, t.record.Request.Site)
		}
	}
	return nil
}
func (t *siteArchiveRestoreTransition) verifyLive(ctx context.Context) error {
	if err := t.verifyLiveReadOnly(ctx); err != nil {
		return err
	}
	if t.s.Config.SitesDir == "/srv/panel/sites" {
		if err := t.s.archiveRestoreLoadedDomains(ctx, t.record.Request.Site, true); err != nil {
			return err
		}
		// A successful reload submits SIGHUP; the old workers may still answer
		// briefly. Prove the exact original generation on fresh connections
		// before committing, as ordinary apply already does. Never accept a
		// generic 200, an old health body, or an unrelated domain response.
		checking := t.record.Request.Site
		checking.Status = "stopped"
		if t.record.Request.Enabled {
			checking.Status = "running"
		}
		if err := waitArchiveRestoreIngress(ctx, func(probeCtx context.Context) error {
			return verifySiteIngress(probeCtx, checking, false)
		}); err != nil {
			return err
		}
		if t.record.Apache != nil && !t.record.Apache.RestoreActive {
			// The current Nginx generation and exact stopped Apache intent were
			// both checked. An owner-stopped backend cannot pass a homepage 200
			// check; restoring must preserve that intent rather than start it.
			return nil
		}
		if t.record.Request.Site.PHPVersionID != "" && t.record.Request.Enabled && !t.record.Source.PoolActive {
			// The current configuration's health endpoint is independent of PHP.
			// Verify it and the exact stopped/empty pool without starting a pool
			// that the owner had deliberately stopped before archiving.
			return verifySiteIngress(ctx, t.record.Request.Site, false)
		}
		return t.s.verifyWorkerSite(ctx, t.record.Request.Site, t.record.Request.Enabled, t.record.Request.AttemptID+"-normal-restore")
	}
	return nil
}

func waitArchiveRestoreIngress(ctx context.Context, probe func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	var last error
	for i := 0; i < 20; i++ {
		if err := ctx.Err(); err != nil {
			return errors.Join(last, err)
		}
		if last = probe(ctx); last == nil {
			return nil
		}
		if i == 19 {
			break
		}
		select {
		case <-ctx.Done():
			return errors.Join(last, ctx.Err())
		case <-time.After(200 * time.Millisecond):
		}
	}
	return last
}

// Every original path is checked before the first compensation write. Only
// owned candidate files move back; foreign replacements retain the guard.
func (t *siteArchiveRestoreTransition) compensate(ctx context.Context, cause error) (core.ApplyResult, error) {
	result := core.ApplyResult{Status: "needs_attention", Steps: t.record.Result.Steps}
	a := t.archive()
	if err := a.checkFiles(); err != nil {
		return result, errors.Join(cause, err)
	}
	if err := a.checkBinding(true); err != nil {
		return result, errors.Join(cause, err)
	}
	if _, err := t.bindingLocation(); err != nil {
		return result, errors.Join(cause, err)
	}
	if err := t.apache().checkApacheSnapshot(); err != nil {
		return result, errors.Join(cause, err)
	}
	if err := t.phase("compensating"); err != nil {
		return result, errors.Join(cause, err)
	}
	if t.record.Apache == nil && t.record.Request.Site.PHPVersionID != "" {
		if err := t.s.retirePHPPool(ctx, t.record.Request.Site); err != nil {
			return result, errors.Join(cause, err)
		}
	}
	if exists(a.config()) {
		if err := archiveRename(a.config(), a.archivedConfig()); err != nil {
			return result, errors.Join(cause, err)
		}
	}
	if err := a.reload(ctx); err != nil {
		return result, errors.Join(cause, err)
	}
	if err := t.apache().restoreApacheSnapshot(ctx); err != nil {
		return result, errors.Join(cause, err)
	}
	if t.record.Apache != nil && t.record.Request.Site.PHPVersionID != "" {
		if err := t.s.retirePHPPool(ctx, t.record.Request.Site); err != nil {
			return result, errors.Join(cause, err)
		}
	}
	if exists(a.directory()) {
		if err := archiveRename(a.directory(), a.archivedDirectory()); err != nil {
			return result, errors.Join(cause, err)
		}
	}
	if exists(a.binding()) {
		if err := a.checkBinding(false); err != nil {
			return result, errors.Join(cause, err)
		}
		if err := archiveRename(a.binding(), t.privateBinding()); err != nil {
			return result, errors.Join(cause, err)
		}
	}
	if err := a.verifyArchivedReadOnly(ctx); err != nil {
		return result, errors.Join(cause, err)
	}
	if err := t.verifyApacheCurrent(ctx, false); err != nil {
		return result, errors.Join(cause, err)
	}
	result.Status, result.Restored = "archived", true
	result.Steps = append(result.Steps, core.Step{Time: core.Now(), Message: "恢复未提交，已核对回到原归档，PHP 池停止且原资料保留"})
	t.record.Result, t.record.Error = result, cause.Error()
	if err := t.phase("compensated"); err != nil {
		result.Status, result.Restored = "needs_attention", false
		return result, errors.Join(cause, err)
	}
	return result, cause
}
func (t *siteArchiveRestoreTransition) publish(ctx context.Context) (core.ApplyResult, error) {
	result := core.ApplyResult{Status: "needs_attention", Steps: []core.Step{}}
	fail := func(err error) (core.ApplyResult, error) { return t.compensate(context.Background(), err) }
	a := t.archive()
	if err := a.verifyArchivedReadOnly(ctx); err != nil {
		return result, err
	}
	if err := t.phase("restoring"); err != nil {
		return result, err
	}
	if err := t.apache().checkApacheSnapshot(); err != nil {
		return fail(err)
	}
	if err := archiveRename(a.archivedDirectory(), a.directory()); err != nil {
		return fail(err)
	}
	if a.record.Binding.Exists {
		if path, err := t.bindingLocation(); err != nil || path != t.privateBinding() {
			return fail(errors.Join(err, errors.New("恢复绑定候选位置已变化")))
		}
		if err := archiveRename(t.privateBinding(), a.binding()); err != nil {
			return fail(err)
		}
	}
	if t.record.Request.Site.PHPVersionID != "" {
		if err := t.s.restorePHPPool(ctx, t.record.Request.Site, phpPoolIntent{a.record.PoolActive, a.record.PoolEnabled}); err != nil {
			return fail(err)
		}
	}
	if err := t.apache().publishApacheSnapshot(ctx); err != nil {
		return fail(err)
	}
	if err := a.checkFiles(); err != nil {
		return fail(err)
	}
	if err := archiveRename(a.archivedConfig(), a.config()); err != nil {
		return fail(err)
	}
	if err := a.reload(ctx); err != nil {
		return fail(err)
	}
	if err := t.verifyLive(ctx); err != nil {
		return fail(err)
	}
	result.Status = t.record.Request.Site.Status
	result.Steps = append(result.Steps, core.Step{Time: core.Now(), Message: "原目录、配置、PHP 活动与自启状态已恢复并核对"})
	if t.record.Apache != nil {
		message := "Apache 虚拟站已恢复，当前同伴配置和共享服务意图已保留"
		if !t.record.Apache.RestoreActive {
			message += "；共享服务保持原停用状态"
		}
		result.Steps = append(result.Steps, core.Step{Time: core.Now(), Message: message})
	}
	t.record.Result, t.record.Error = result, ""
	if err := t.phase("committing"); err != nil {
		return fail(err)
	}
	// After the durable commit point, reconcile forward. Never reopen the old
	// archive compensation transaction or release protection on partial moves.
	if err := t.consumeSources(); err != nil {
		result.Status = "needs_attention"
		return result, err
	}
	return t.record.Result, nil
}
func (t *siteArchiveRestoreTransition) recover(ctx context.Context) (core.ApplyResult, error) {
	switch t.record.Phase {
	case "finalized":
		// A later archive cycle can own the live paths. Replaying this receipt
		// returns its persisted outcome and cannot touch the newer lifecycle.
		if t.record.Error != "" {
			return t.record.Result, errors.New(t.record.Error)
		}
		return t.record.Result, nil
	case "committing", "consuming", "awaiting_core":
		if err := t.verifyLive(ctx); err != nil {
			return core.ApplyResult{Status: "needs_attention"}, err
		}
		if err := t.consumeSources(); err != nil {
			return core.ApplyResult{Status: "needs_attention"}, err
		}
		return t.record.Result, nil
	case "compensated":
		if err := t.verifyApacheCurrent(ctx, false); err != nil {
			return core.ApplyResult{Status: "needs_attention"}, err
		}
		if err := t.archive().verifyArchivedReadOnly(ctx); err != nil {
			return core.ApplyResult{Status: "needs_attention"}, err
		}
		return t.record.Result, errors.New(t.record.Error)
	default:
		return t.compensate(ctx, errors.New("恢复执行在提交前中断，原归档保留"))
	}
}
