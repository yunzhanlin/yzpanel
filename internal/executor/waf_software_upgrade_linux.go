//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"strings"
)

func (s *Service) wafUpgradeKnownAttempts(in core.WAFUpgradeRequest) (*nginxGuard, []nginxGuard, error) {
	paths, err := nginxGuardPaths(filepath.Join(s.Config.StateDir, "nginx-switches"))
	if err != nil {
		return nil, nil, err
	}
	var own *nginxGuard
	previous := []nginxGuard{}
	foreignPending := false
	for _, path := range paths {
		g, err := s.readWAFSoftwareGuard(strings.TrimSuffix(filepath.Base(path), ".json"))
		if err != nil {
			return nil, nil, err
		}
		if g.JobID == in.JobID {
			return nil, nil, errors.New("原软件任务身份已用于另一恢复操作")
		}
		if g.WAF != nil && g.WAF.SoftwareJobID == in.AttemptID {
			return nil, nil, errors.New("迁移尝试身份已经属于另一原软件任务")
		}
		if g.JobID == in.AttemptID {
			if _, err := s.wafUpgradeReceipt(g, in.JobID, in.AttemptID); err != nil {
				return nil, nil, err
			}
			copy := g
			own = &copy
		} else if g.WAF != nil && g.WAF.SoftwareJobID == in.JobID {
			if !in.Retry || !wafSoftwareGuard(g) || g.State != "rolled_back" && g.State != "aborted" {
				return nil, nil, errors.New("原 WAF 任务有未核实或已提交尝试，不能另建执行")
			}
			previous = append(previous, g)
		}
		foreignPending = foreignPending || g.State == "pending" && g.JobID != in.AttemptID
	}
	if own != nil {
		return own, previous, nil // Historical observation never replays a writer.
	}
	if foreignPending {
		return nil, nil, errors.New("共享 Web 仍有待恢复的原操作，未提交新 WAF 更新")
	}
	return nil, previous, nil
}

// Bind the entire managed Nginx inventory before any outage. A browser's
// empty/paginated list must not turn the before/after site checks into a no-op.
func (s *Service) validateWAFUpgradeSites(sites []core.Site) error {
	if sites == nil || len(sites) > 4096 {
		return errors.New("WAF 更新需要完整网站清单")
	}
	if err := validateNginxSites(sites); err != nil {
		return err
	}
	listed := map[string]bool{}
	for _, site := range sites {
		if listed[site.ID] {
			return errors.New("WAF 更新网站清单重复")
		}
		listed[site.ID] = true
	}
	entries, err := os.ReadDir(s.Config.ConfDir)
	if err != nil || len(entries) > 4096 {
		return errors.New("WAF 更新无法完整核对网站配置目录")
	}
	for _, entry := range entries {
		id := strings.TrimSuffix(entry.Name(), ".conf")
		if !core.ValidID(id) || entry.Name() != id+".conf" {
			continue
		}
		path := filepath.Join(s.Config.ConfDir, entry.Name())
		if err := ownedRuntimePath(path, false); err != nil {
			return err
		}
		data, err := apacheWAFReadStableFile(path, wafTransactionBytes)
		if err != nil || !strings.HasPrefix(string(data), "# managed by panel; site="+id) || !listed[id] {
			return errors.New("WAF 更新遗漏受管网站或配置归属不可核实")
		}
	}
	return nil
}

func (s *Service) observedWAFUpgrade(g nginxGuard) (core.ApplyResult, error) {
	r, err := s.wafUpgradeReceipt(g, g.WAF.SoftwareJobID, g.JobID)
	if err != nil {
		return core.ApplyResult{}, err
	}
	status := map[string]string{"pending": "pending", "committed": "updated", "rolled_back": "restored", "aborted": "aborted"}[g.State]
	return core.ApplyResult{Status: status, Restored: g.State == "rolled_back", WAF: &r, Steps: []core.Step{{Time: core.Now(), Message: "按原任务和原尝试读取持久结果，未重复发布配置"}}}, nil
}

// The route gates catalog activation; the coordinator also keeps an exact
// internal target for pre-activation source QA. It owns every admission lock.
func (s *Service) upgradeWAFSoftware(ctx context.Context, in core.WAFUpgradeRequest) (core.ApplyResult, error) {
	var result core.ApplyResult
	if !core.ValidID(in.JobID) || !core.ValidID(in.AttemptID) || in.JobID == in.AttemptID || !wafSharedRulesVersion(in.Version) {
		return result, errors.New("WAF 原软件任务、尝试或精确目标版本无效")
	}
	if s.Config.SystemRoot != "/" || s.Config.SitesDir != "/srv/panel/sites" {
		return result, errors.New("WAF 正常更新仅可在真实受管入口执行")
	}
	unlock, err := s.lockWebMutationAdmission(ctx, true, true)
	if err != nil {
		return result, err
	}
	defer unlock()
	if err := s.gatewayMigrationPendingGuard(); err != nil {
		return result, err
	}
	own, previous, err := s.wafUpgradeKnownAttempts(in)
	if err != nil {
		return result, err
	}
	if own != nil {
		if in.VerifyOnly && own.WAF.SoftwareMode != "noop" {
			return result, errors.New("同版本签名核对不能读取变更任务")
		}
		return s.observedWAFUpgrade(*own)
	}
	lock, err := s.lockWAFConfiguration()
	if err != nil {
		return result, err
	}
	defer lock.Close()
	for _, path := range []string{s.wafPendingPath(), s.loadBalancePendingPath(), s.analyticsHTMLTransactionService().wafPendingPath()} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			return result, errors.New("WAF 或其他 Web 配置有原恢复事务，未开始版本更新")
		}
	}
	unlockRuntime, err := s.lockRuntimeUse()
	if err != nil {
		return result, err
	}
	defer unlockRuntime()
	if err := s.validateWAFUpgradeSites(in.Sites); err != nil {
		return result, err
	}
	manifest, err := s.readSoftwareManifest("nginx-waf")
	if err != nil {
		return result, err
	}
	cfg, err := core.DecodeWAFConfig(manifest.Settings)
	if err != nil || !wafHistoricalVersionValid(manifest.Version, cfg) {
		return result, errors.New("WAF 原策略或版本不可验证")
	}
	status := s.softwareStatusWithWAFLock(ctx, "nginx-waf", lock)
	if !status.Installed || !status.Healthy {
		return result, errors.New("WAF 原版本的实际规则、站点或生效指纹核对失败：" + status.Detail)
	}
	selected, err := activeNginx()
	if err != nil {
		return result, err
	}
	binary, err := nginxReleaseBinary(selected)
	if err != nil {
		return result, err
	}
	var engine wafEngineBuildRecord
	if activeNginxBodyScopes(cfg) > 0 {
		if err := verifyWAFEngineBuildContext(ctx, cfg.Body.EngineJobID); err != nil {
			return result, err
		}
		engine, err = readWAFBuildRecord(cfg.Body.EngineJobID)
		if err != nil || engine.NginxBinary != binary {
			return result, errors.New("WAF 原生引擎未绑定实际入口程序")
		}
	}
	if err := s.checkSites(ctx, in.Sites); err != nil {
		return result, fmt.Errorf("WAF 更新前完整网站验证失败：%w", err)
	}
	g, err := s.planWAFSoftwareUpgrade(in, manifest, selected, engine)
	if err != nil {
		return result, err
	}
	for _, old := range previous {
		if !sameWAFUpgradeOrigin(g, old) {
			return result, errors.New("重试前原入口、策略或文件已变化，未把旧任务绑定到新配置")
		}
	}
	if g.WAF.SoftwareMode == "noop" {
		if err := s.nginxWAFFilesMatch(g, false); err != nil {
			return result, err
		}
		if err := saveGuard(g); err != nil {
			return result, err
		}
		return s.observedWAFUpgrade(g)
	}
	result.Steps = []core.Step{{Time: core.Now(), Message: "完整网站、原规则和精确版本已核对；本次更新会短暂中断现有 Web 连接"}}
	timer := "panel-nginx-rollback@" + in.AttemptID + ".timer"
	actions := nginxSwitchActions{
		Save: saveGuard,
		Timer: func(ctx context.Context, start bool) error {
			action := "stop"
			if start {
				action = "restart"
			}
			_, err := s.Config.Run(ctx, "/usr/bin/systemctl", action, timer)
			return err
		},
		Publish:  func(ctx context.Context) error { return s.publishNginxWAFFiles(ctx, g) },
		Activate: func(ctx context.Context) error { return restartNginxCold(ctx, s.Config.Run) },
		Verify: func(ctx context.Context) error {
			if err := s.nginxRunningBinary(ctx, binary); err != nil {
				return err
			}
			if err := s.checkSites(ctx, in.Sites); err != nil {
				return err
			}
			return s.confirmNginxWAFSwitch(ctx, g)
		},
		Restore: func(ctx context.Context, pending nginxGuard) error { return restoreGuard(ctx, pending, true) },
	}
	result, err = executeNginxSwitchTransaction(ctx, g, result, actions)
	if saved, readErr := s.readWAFSoftwareGuard(in.AttemptID); readErr == nil {
		if receipt, receiptErr := s.wafUpgradeReceipt(saved, in.JobID, in.AttemptID); receiptErr == nil {
			result.WAF = &receipt
			if receipt.State == "committed" {
				result.Status = "updated"
			}
		} else {
			err = errors.Join(err, receiptErr)
		}
	} else if err == nil {
		err = readErr
	}
	return result, err
}

// Shared with private source regressions: exact old images, unchanged policy
// and installation identity are checked before any guard or file publication.
func (s *Service) planWAFSoftwareUpgrade(in core.WAFUpgradeRequest, manifest softwareManifest, selected string, engine wafEngineBuildRecord) (nginxGuard, error) {
	g := nginxGuard{JobID: in.AttemptID, OldID: selected, NewID: selected, State: "pending"}
	if !core.ValidID(in.JobID) || !core.ValidID(in.AttemptID) || in.JobID == in.AttemptID || !wafSharedRulesVersion(in.Version) {
		return g, errors.New("WAF 更新意图无效")
	}
	if in.VerifyOnly && manifest.Version != in.Version {
		return g, errors.New("正在运行的 WAF 版本已变化，请刷新后核对")
	}
	cfg, err := core.DecodeWAFConfig(manifest.Settings)
	if err != nil || manifest.ID != "nginx-waf" || !wafHistoricalVersionValid(manifest.Version, cfg) {
		return g, errors.New("WAF 更新原配置不可验证")
	}
	format, mode := 2, ""
	if manifest.Version == in.Version {
		format, mode, g.State = 3, "noop", "committed"
	} else {
		if err := s.wafLegacyMigrationReferences(cfg); err != nil {
			return g, err
		}
		if cfg.Policy.Revision == int64(^uint64(0)>>1) {
			return g, errors.New("WAF 修订号已达到上限")
		}
		cfg.Policy.Revision++
		if activeNginxBodyScopes(cfg) == 0 {
			format, mode = 3, "metadata"
		}
	}
	plan, err := s.planWAFConfigurationVersion(cfg, false, in.Version)
	if err != nil {
		return g, err
	}
	if mode != "noop" {
		if err := s.verifyWAFVersionUpgradePlan(manifest, cfg, in.Version, plan); err != nil {
			return g, err
		}
	} else if len(plan) != 0 {
		return g, errors.New("当前版本规则有偏差，不能用无操作回执认定通过")
	}
	return s.prepareNginxWAFGuardDetails(g, engine, engine, plan, format, in.JobID, mode)
}
