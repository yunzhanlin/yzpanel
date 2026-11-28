//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"local/panel/internal/core"
	"time"
)

// Private adapters keep the production ordering in one place. Native actions
// are fixed by switchNginx; requests cannot supply commands, paths or adapters.
type nginxSwitchActions struct {
	Save     func(nginxGuard) error
	Timer    func(context.Context, bool) error
	Publish  func(context.Context) error
	Activate func(context.Context) error
	Verify   func(context.Context) error
	Restore  func(context.Context, nginxGuard) error
}

func executeNginxSwitchTransaction(ctx context.Context, g nginxGuard, base core.ApplyResult, actions nginxSwitchActions) (result core.ApplyResult, ret error) {
	result = base
	add := func(message string) {
		result.Steps = append(result.Steps, core.Step{Time: core.Now(), Message: message})
	}
	if g.State != "pending" || actions.Save == nil || actions.Timer == nil || actions.Publish == nil || actions.Activate == nil || actions.Verify == nil || actions.Restore == nil {
		return result, errors.New("Nginx 切换动作或原恢复记录不完整")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	// Arm first. If the producer dies between these two durable boundaries,
	// the independent owner sees either the saved guard or verified absence;
	// no pending guard can be orphaned without a recovery deadline.
	if err := actions.Timer(ctx, true); err != nil {
		g.State = "aborted"
		return result, errors.Join(err, actions.Save(g))
	}
	if err := ctx.Err(); err != nil {
		g.State = "aborted"
		return result, errors.Join(err, actions.Save(g))
	}
	if err := actions.Save(g); err != nil {
		// Save may have renamed successfully before a sync error. Leave the
		// deadline armed; do not guess that a missing reply means no record.
		return result, err
	}
	add("完整恢复记录已保存，独立超时恢复计时器已启用")
	// Keep the pending image even if saving the final committed marker fails.
	// Using the mutated local state here would silently skip compensation.
	original := g
	committed := false
	defer func() {
		restored := false
		if !committed {
			restoreCtx, cancel := context.WithTimeout(context.Background(), nginxRecoveryTimeout)
			err := actions.Restore(restoreCtx, original)
			cancel()
			if err != nil {
				result.Status = "needs_attention"
				ret = errors.Join(ret, fmt.Errorf("旧入口和防护恢复失败，独立恢复保留: %w", err))
			} else {
				restored = true
				result.Restored = true
				result.Status = "restored"
				if original.WAF != nil {
					add("旧 Nginx 入口及原有防护已完整恢复")
				} else {
					add("旧 Nginx 入口已恢复")
				}
			}
		}
		if committed || restored {
			stopCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = actions.Timer(stopCtx, false)
			cancel()
		}
	}()
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if err := actions.Publish(ctx); err != nil {
		return result, err
	}
	if g.WAF != nil {
		add("匹配原生模块、完整策略及版本选择已联合发布，等待实际运行验证")
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if err := actions.Activate(ctx); err != nil {
		return result, err
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if err := actions.Verify(ctx); err != nil {
		return result, err
	}
	add("目标 Nginx 实际进程、网站和防护状态核对通过")
	if err := ctx.Err(); err != nil {
		return result, err
	}
	g.State = "committed"
	if err := actions.Save(g); err != nil {
		return result, err
	}
	committed = true
	result.Status = "running"
	result.Nginx = nginxSwitchReceipt(g)
	add("入口切换已提交，取消超时恢复")
	return result, nil
}
