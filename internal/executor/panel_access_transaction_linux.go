//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"local/panel/internal/accesslock"
	"local/panel/internal/core"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"strconv"
	"time"
)

// Only this small access-setting transaction is recovered. Never restore a DB snapshot.
type panelAccessOperation struct {
	Format       int              `json:"format"`
	Kind         string           `json:"kind,omitempty"`
	ID           string           `json:"id"`
	State        string           `json:"state"`
	Previous     core.PanelAccess `json:"previous"`
	Target       core.PanelAccess `json:"target"`
	PreviousSHA  string           `json:"previous_sha256"`
	CandidateSHA string           `json:"candidate_sha256"`
	CreatedAt    string           `json:"created_at"`
	UpdatedAt    string           `json:"updated_at"`
}

func (s *Service) panelAccessOperationPath() string {
	return filepath.Join(s.Config.StateDir, "panel-access-operation.json")
}

func (s *Service) lockPanelAccessCommit(ctx context.Context) (*os.File, error) {
	group, err := user.LookupGroup("panel")
	if err != nil {
		return nil, err
	}
	gid, err := strconv.Atoi(group.Gid)
	if err != nil {
		return nil, err
	}
	return accesslock.Lock(ctx, s.systemPath(accesslock.Path), gid, true)
}

func panelAccessSame(a, b core.PanelAccess) bool {
	a.UpdatedAt, b.UpdatedAt = "", ""
	if a.AllowedCIDRs == nil {
		a.AllowedCIDRs = []string{}
	}
	if b.AllowedCIDRs == nil {
		b.AllowedCIDRs = []string{}
	}
	return reflect.DeepEqual(a, b)
}

func panelAccessTerminal(state string) bool {
	return state == "committed" || state == "rolled_back"
}

func (s *Service) readPanelAccessOperation() (panelAccessOperation, error) {
	var op panelAccessOperation
	path := s.panelAccessOperationPath()
	b, err := gatewayRead(path, 512*1024)
	if err != nil {
		return op, err
	}
	st, err := os.Lstat(path)
	if err != nil || st.Mode().Perm() != 0600 {
		return op, errors.New("面板访问恢复记录权限必须为 0600")
	}
	if err = gatewayDecode(b, &op); err != nil {
		return op, err
	}
	renderer := op.Format == 2 && op.Kind == "renderer"
	normal := op.Format == 1 && op.Kind == ""
	if (!normal && !renderer) || !core.ValidID(op.ID) || op.Previous.Revision < 1 || len(op.Previous.AllowedCIDRs) > 20 || len(op.Target.AllowedCIDRs) > 20 || (normal && op.Target.Revision != op.Previous.Revision+1) || (renderer && !panelAccessSame(op.Previous, op.Target)) {
		return op, errors.New("面板访问恢复记录参数无效")
	}
	if op.State != "prepared" && !panelAccessTerminal(op.State) {
		return op, errors.New("面板访问恢复阶段无效")
	}
	for _, value := range []string{op.CreatedAt, op.UpdatedAt} {
		if _, err = time.Parse(time.RFC3339, value); err != nil {
			return op, errors.New("面板访问恢复记录时间无效")
		}
	}
	if err = validatePanelAccessOperationRendering(op); err != nil {
		return op, err
	}
	return op, nil
}

// Completed receipts belong to the exact renderer that created them. A later
// renderer must not invalidate those receipts, nor reinterpret a still-pending
// historic transaction using new bytes. Normalization is its own transaction:
// only known older renderings may be its before-image.
func validatePanelAccessOperationRendering(op panelAccessOperation) error {
	type pair struct{ previous, candidate string }
	currentPrevious, err := renderPanelAccess(op.Previous)
	if err != nil {
		return err
	}
	currentTarget, err := renderPanelAccess(op.Target)
	if err != nil {
		return err
	}
	preRelativePrevious, err := renderPanelAccessPreRelativeRedirect(op.Previous)
	if err != nil {
		return err
	}
	preRelativeTarget, err := renderPanelAccessPreRelativeRedirect(op.Target)
	if err != nil {
		return err
	}
	preSharePrevious, err := renderPanelAccessPreShare(op.Previous)
	if err != nil {
		return err
	}
	preShareTarget, err := renderPanelAccessPreShare(op.Target)
	if err != nil {
		return err
	}
	legacyPrevious, err := renderPanelAccessLegacyHTTP(op.Previous)
	if err != nil {
		return err
	}
	pairs := []pair{{currentPrevious, currentTarget}}
	if op.Format == 2 && op.Kind == "renderer" {
		pairs = []pair{{legacyPrevious, currentTarget}, {preSharePrevious, currentTarget}, {preRelativePrevious, currentTarget}}
		if panelAccessTerminal(op.State) {
			pairs = append(pairs, pair{legacyPrevious, preShareTarget}, pair{legacyPrevious, preRelativeTarget}, pair{preSharePrevious, preRelativeTarget})
		}
	} else if panelAccessTerminal(op.State) {
		legacyTarget, err := renderPanelAccessLegacyHTTP(op.Target)
		if err != nil {
			return err
		}
		pairs = append(pairs, pair{preRelativePrevious, preRelativeTarget}, pair{preSharePrevious, preShareTarget}, pair{legacyPrevious, legacyTarget})
	}
	for _, rendering := range pairs {
		if op.Format == 2 && rendering.previous == rendering.candidate {
			continue
		}
		if len(rendering.previous) <= 256*1024 && len(rendering.candidate) <= 256*1024 && core.Hash(rendering.previous) == op.PreviousSHA && core.Hash(rendering.candidate) == op.CandidateSHA {
			return nil
		}
	}
	return errors.New("面板访问恢复配置摘要不匹配；未完成的旧模板事务须由原安装版完成")
}

func (s *Service) savePanelAccessOperation(op panelAccessOperation) error {
	if err := ownedRuntimePath(s.Config.StateDir, true); err != nil {
		return err
	}
	if _, err := s.readPanelAccessOperation(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	op.UpdatedAt = core.Now()
	b, err := json.Marshal(op)
	if err != nil {
		return err
	}
	return atomicWrite(s.panelAccessOperationPath(), b, 0600)
}

func (s *Service) panelAccessPendingGuard() error {
	op, err := s.readPanelAccessOperation()
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("面板访问恢复记录无法核验，保留共享 Web 配置：%w", err)
	}
	if !panelAccessTerminal(op.State) {
		return fmt.Errorf("面板访问事务 %s 尚待确认或恢复，暂不修改共享 Web 配置", op.ID)
	}
	return nil
}

// The old installed release validates its own receipt before installer writers
// replace the renderer. This command never applies config or writes the DB.
func CheckPanelAccessRecovery() error {
	if os.Geteuid() != 0 {
		return errors.New("access recovery check requires root")
	}
	s := gatewayRootService()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	lock, err := nginxLockContext(ctx, s.Config.StateDir)
	if err != nil {
		return err
	}
	defer lock.Close()
	return s.checkPanelAccessRecoveryState()
}

// The standalone installed checker must retain the same durable website
// protection as shared writers, including a committed Apache archive whose
// full Core acknowledgement has not yet been saved.
func (s *Service) checkPanelAccessRecoveryState() error {
	if err := s.panelAccessPendingGuard(); err != nil {
		return err
	}
	return s.sharedSiteOperationsGuard()
}

// Caller owns admission and the cross-process Nginx lock. Arm recovery before publishing.
func (s *Service) preparePanelAccess(ctx context.Context, in core.PanelAccessApplyRequest) error {
	if err := s.networkPortGuard(in.Config.Port, in.Config.HTTPPort); err != nil {
		return err
	}
	if !core.ValidID(in.OperationID) {
		return errors.New("面板访问操作标识无效，请刷新面板后重试")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	previous, err := s.gatewayCurrentAccess()
	if err != nil {
		return err
	}
	if previous.Revision < 1 || in.Config.Revision != previous.Revision+1 {
		return errors.New("面板访问设置已变化，请刷新后重试")
	}
	old, err := renderPanelAccess(previous)
	if err != nil {
		return err
	}
	candidate, err := renderPanelAccess(in.Config)
	if err != nil {
		return err
	}
	actual, err := gatewayRead(s.systemPath(panelAccessConfig), 256*1024)
	if err != nil {
		return err
	}
	if string(actual) != old {
		return errors.New("面板入口与原数据库设置不一致，拒绝覆盖，请先核对恢复")
	}
	if len(candidate) > 256*1024 || len(in.Config.AllowedCIDRs) > 20 {
		return errors.New("面板访问候选配置超出限制")
	}
	// Existing migration/selection/site guards were checked before taking admission.
	commitLock, err := s.lockPanelAccessCommit(ctx)
	if err != nil {
		return err
	}
	if err = commitLock.Close(); err != nil {
		return err
	}
	if _, err = s.Config.Run(ctx, "/usr/bin/systemctl", "restart", gatewayRecoveryTimer); err != nil {
		return fmt.Errorf("未能安排面板入口恢复，未修改入口：%w", err)
	}
	previous.UpdatedAt, in.Config.UpdatedAt = "", ""
	op := panelAccessOperation{Format: 1, ID: in.OperationID, State: "prepared", Previous: previous, Target: in.Config, PreviousSHA: core.Hash(old), CandidateSHA: core.Hash(candidate), CreatedAt: core.Now()}
	return s.savePanelAccessOperation(op)
}

// Caller owns the cross-process lock. An empty ID is reserved for the fixed Root entrypoint.
func (s *Service) recoverPanelAccess(ctx context.Context, id string) (string, error) {
	op, err := s.readPanelAccessOperation()
	if errors.Is(err, os.ErrNotExist) && id == "" {
		return "absent", nil
	}
	if err != nil {
		return "", err
	}
	if id != "" && (!core.ValidID(id) || id != op.ID) {
		return "", errors.New("面板访问确认标识不匹配，保留恢复记录")
	}
	if panelAccessTerminal(op.State) {
		return op.State, nil
	}
	// A boot-time attempt can precede gateway readiness; keep a separate retry deadline.
	if _, err = s.Config.Run(ctx, "/usr/bin/systemctl", "restart", gatewayRecoveryTimer); err != nil {
		return "", err
	}
	if err = s.sharedSiteOperationsGuard(); err != nil {
		return "", err
	}
	if err = s.nginxPendingGuardWithoutPanelAccess(); err != nil {
		return "", err
	}
	commitLock, err := s.lockPanelAccessCommit(ctx)
	if err != nil {
		return "", err
	}
	defer commitLock.Close()
	current, err := s.gatewayCurrentAccess()
	if err != nil {
		return "", err
	}
	desired, state := op.Previous, "rolled_back"
	if panelAccessSame(current, op.Target) {
		desired, state = op.Target, "committed"
	} else if !panelAccessSame(current, op.Previous) {
		return "", errors.New("面板访问数据库已有其他变更，拒绝回灌或覆盖，保留恢复记录")
	}
	actual, err := gatewayRead(s.systemPath(panelAccessConfig), 256*1024)
	if err != nil {
		return "", err
	}
	sha := core.Hash(string(actual))
	if sha != op.PreviousSHA && sha != op.CandidateSHA {
		return "", errors.New("面板入口已有其他内容，拒绝覆盖，保留恢复记录")
	}
	// Even matching bytes require actual reload and health/certificate verification.
	if _, err = s.writePanelAccess(ctx, desired); err != nil {
		return "", err
	}
	op.State = state
	if err = s.savePanelAccessOperation(op); err != nil {
		return "", err
	}
	if _, err = s.Config.Run(ctx, "/usr/bin/systemctl", "stop", gatewayRecoveryTimer); err != nil {
		return state, fmt.Errorf("入口已核验，但恢复定时器停止失败：%w", err)
	}
	return state, nil
}
