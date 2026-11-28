//go:build linux

package executor

import (
	"context"
	"errors"
	"fmt"
	"local/panel/internal/nginxcontrol"
	"strconv"
	"strings"
	"time"
)

const (
	nginxRestartTimeout         = nginxcontrol.Restart
	nginxRecoveryTimeout        = nginxcontrol.Recovery
	nginxRollbackAttemptTimeout = nginxcontrol.RollbackAttempt
)

type nginxRestartState struct {
	active, sub, job, result string
	pid                      int
}

func readNginxRestartState(ctx context.Context, run Command) (nginxRestartState, error) {
	out, err := run(ctx, "/usr/bin/systemctl", "show", "nginx", "--property=ActiveState,SubState,MainPID,Job,Result")
	if err != nil {
		return nginxRestartState{}, err
	}
	fields := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nginxRestartState{}, errors.New("Nginx 重启状态不完整")
		}
		if _, exists := fields[key]; exists {
			return nginxRestartState{}, errors.New("Nginx 重启状态重复")
		}
		fields[key] = value
	}
	for _, key := range []string{"ActiveState", "SubState", "MainPID", "Job", "Result"} {
		if _, ok := fields[key]; !ok {
			return nginxRestartState{}, errors.New("Nginx 重启状态不完整")
		}
	}
	pid, err := strconv.Atoi(fields["MainPID"])
	if err != nil || pid < 0 || len(fields) != 5 || fields["ActiveState"] == "" || fields["SubState"] == "" || fields["Result"] == "" {
		return nginxRestartState{}, errors.New("Nginx 重启状态无效")
	}
	return nginxRestartState{active: fields["ActiveState"], sub: fields["SubState"], pid: pid, job: fields["Job"], result: fields["Result"]}, ctx.Err()
}

// systemctl's client may time out while PID1 continues the original job. Queue
// exactly one fixed-unit restart and observe its completion; never queue a
// second restart merely because a read was slow. Program/WAF proof follows.
func restartNginx(ctx context.Context, run Command) error {
	ctx, cancel := context.WithTimeout(ctx, nginxRestartTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	if run == nil {
		return errors.New("Nginx 重启执行器缺失")
	}
	before, err := readNginxRestartState(ctx, run)
	if err != nil {
		return err
	}
	if before.job != "" {
		return errors.New("Nginx 已有服务操作，保留原任务等待核对")
	}
	if _, err := run(ctx, "/usr/bin/systemctl", "--no-block", "restart", "nginx"); err != nil {
		return fmt.Errorf("Nginx 重启请求未确认，保留恢复记录: %w", err)
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		next, err := readNginxRestartState(ctx, run)
		if err != nil {
			return err
		}
		if next.job == "" {
			if next.active == "active" && next.sub == "running" && next.result == "success" && next.pid > 1 && next.pid != before.pid {
				return nil
			}
			if next.active == "failed" || next.active == "inactive" {
				return fmt.Errorf("Nginx 原重启任务结束但服务不可用（%s/%s，%s）", next.active, next.sub, next.result)
			}
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
