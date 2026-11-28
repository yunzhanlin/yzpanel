//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"time"
)

func waitNginxManagerIdle(ctx context.Context, run Command) (nginxRestartState, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nginxRestartState{}, err
		}
		state, err := readNginxRestartState(ctx, run)
		if err != nil || state.job == "" {
			return state, err
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nginxRestartState{}, ctx.Err()
		case <-timer.C:
		}
	}
}

// Only a persisted format-2 recovery guard may select this operation. Old full
// CRS destructors dirty their inherited pages even during graceful shutdown;
// a cold format migration deliberately drops existing Web connections. Pause
// the tracked group before queueing one stop, so even the stop-to-kill interval
// cannot execute those destructors. The armed independent guard recovers if
// the producer dies after pausing. Stop prevents Restart= racing a new master;
// kernel reclamation then avoids the userspace COW allocations entirely.
// No request supplies the unit, signal, command, memory budget or retry count.
func restartNginxCold(ctx context.Context, run Command) error {
	ctx, cancel := context.WithTimeout(ctx, nginxRestartTimeout)
	defer cancel()
	if run == nil {
		return errors.New("Nginx 冷迁移执行器缺失")
	}
	before, err := waitNginxManagerIdle(ctx, run)
	if err != nil {
		return err
	}
	if before.pid > 1 {
		if before.active != "active" || before.sub != "running" {
			return errors.New("Nginx 原运行状态不支持受控停启")
		}
		if _, err = run(ctx, "/usr/bin/systemctl", "kill", "--kill-who=all", "--signal=SIGSTOP", "nginx"); err != nil {
			return fmt.Errorf("Nginx 原进程组暂停结果未确认，保留独立恢复: %w", err)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err = run(ctx, "/usr/bin/systemctl", "--no-block", "stop", "nginx"); err != nil {
			return fmt.Errorf("Nginx 原停止请求未确认，保留独立恢复: %w", err)
		}
		stopping, err := readNginxRestartState(ctx, run)
		if err != nil {
			return err
		}
		if stopping.pid > 1 {
			if stopping.pid != before.pid || stopping.active != "deactivating" && stopping.active != "active" {
				return errors.New("Nginx 停止期间主进程身份变化，未发送终止信号")
			}
			// A racing normal exit can make kill return an error. Only the
			// original manager stop's terminal state below can prove it stopped.
			_, _ = run(ctx, "/usr/bin/systemctl", "kill", "--kill-who=all", "--signal=SIGKILL", "nginx")
		}
		stopped, err := waitNginxManagerIdle(ctx, run)
		if err != nil {
			return err
		}
		if stopped.pid != 0 || stopped.active != "inactive" && stopped.active != "failed" {
			return errors.New("Nginx 原停止任务未完成，未重复停止或启动")
		}
	} else if before.pid != 0 || before.active != "inactive" && before.active != "failed" {
		return errors.New("Nginx 原服务状态无法核对，未开始受控停启")
	}
	if _, err := run(ctx, "/usr/bin/systemctl", "--no-block", "start", "nginx"); err != nil {
		return fmt.Errorf("Nginx 原启动请求未确认，保留独立恢复: %w", err)
	}
	started, err := waitNginxManagerIdle(ctx, run)
	if err != nil {
		return err
	}
	if started.active != "active" || started.sub != "running" || started.result != "success" || started.pid < 2 || started.pid == before.pid {
		return errors.New("Nginx 原启动任务未确认新主进程，保留独立恢复")
	}
	return nil
}
