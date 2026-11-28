//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"os"
	"time"
)

// The installer calls this only after durable publication. Its recovery keeps
// the current DB; this small Root transaction likewise never changes the DB.
func NormalizePanelAccessRenderer() error {
	if os.Geteuid() != 0 {
		return errors.New("access renderer update requires root")
	}
	s := gatewayRootService()
	ctx, cancel := context.WithTimeout(context.Background(), 70*time.Second)
	defer cancel()
	unlock, err := s.lockWebInspectionContext(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	return s.normalizePanelAccessRenderer(ctx)
}

// Preflight refuses unknown files before the installer stops original writers.
func CheckPanelAccessRenderer() error {
	if os.Geteuid() != 0 {
		return errors.New("access renderer check requires root")
	}
	s := gatewayRootService()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return s.checkPanelAccessRenderer(ctx)
}

func (s *Service) checkPanelAccessRenderer(ctx context.Context) error {
	unlock, err := s.lockWebInspectionContext(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	_, _, _, _, err = s.panelAccessRendererInputs()
	return errors.Join(err, ctx.Err())
}

func (s *Service) panelAccessRendererInputs() (core.PanelAccess, string, string, string, error) {
	v, err := s.gatewayCurrentAccess()
	if err != nil {
		return v, "", "", "", err
	}
	if v.Revision < 1 || len(v.AllowedCIDRs) > 20 {
		return v, "", "", "", errors.New("面板访问原设置无效，保留入口")
	}
	current, err := renderPanelAccess(v)
	if err != nil {
		return v, "", "", "", err
	}
	legacy, err := renderPanelAccessLegacyHTTP(v)
	if err != nil {
		return v, "", "", "", err
	}
	preShare, err := renderPanelAccessPreShare(v)
	if err != nil {
		return v, "", "", "", err
	}
	preRelative, err := renderPanelAccessPreRelativeRedirect(v)
	if err != nil {
		return v, "", "", "", err
	}
	actual, err := gatewayRead(s.systemPath(panelAccessConfig), 256*1024)
	if err != nil {
		return v, "", "", "", err
	}
	if len(current) > 256*1024 || len(legacy) > 256*1024 || len(preShare) > 256*1024 || len(preRelative) > 256*1024 || (string(actual) != current && string(actual) != legacy && string(actual) != preShare && string(actual) != preRelative) {
		return v, "", "", "", errors.New("面板入口不是数据库对应的已知旧版或当前配置，保留外部内容")
	}
	return v, current, legacy, string(actual), nil
}

// Caller owns shared Web admission and the cross-process Nginx lock.
func (s *Service) normalizePanelAccessRenderer(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	v, current, _, actual, err := s.panelAccessRendererInputs()
	if err != nil {
		return err
	}
	if actual == current {
		return nil
	}
	independent, err := s.panelGatewayIndependent()
	if err != nil {
		return err
	}
	if !independent {
		if err := s.requireSharedWAFForHotMutation(); err != nil {
			return err
		}
	}
	lock, err := s.lockPanelAccessCommit(ctx)
	if err != nil {
		return err
	}
	if err = lock.Close(); err != nil {
		return err
	}
	if _, err = s.Config.Run(ctx, "/usr/bin/systemctl", "restart", gatewayRecoveryTimer); err != nil {
		return fmt.Errorf("未能安排旧入口渲染恢复，未修改入口：%w", err)
	}
	v.UpdatedAt = ""
	op := panelAccessOperation{Format: 2, Kind: "renderer", ID: core.ID(), State: "prepared", Previous: v, Target: v, PreviousSHA: core.Hash(actual), CandidateSHA: core.Hash(current), CreatedAt: core.Now()}
	if err = s.savePanelAccessOperation(op); err != nil {
		return err
	}
	_, err = s.recoverPanelAccess(ctx, op.ID)
	return err
}
