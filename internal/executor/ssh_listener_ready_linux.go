//go:build linux

package executor

import (
	"context"
	"errors"
	"time"
)

// ExecReload sends SIGHUP; systemctl completion does not mean sshd has reopened
// its sockets. Require the real kernel view, without starting a stopped service
// or accepting only a subset of the intended listeners.
func (s *Service) waitSSHListeners(ctx context.Context, ports []int) error {
	deadline, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	var last error
	for {
		if err := deadline.Err(); err != nil {
			return errors.Join(errors.New("SSH 监听等待已结束"), last, err)
		}
		last = s.verifyIntrusionSSHListeners(deadline, ports)
		if last == nil {
			return deadline.Err()
		}
		select {
		case <-deadline.Done():
			return errors.Join(errors.New("SSH 重载后实际监听未在期限内就绪"), last, deadline.Err())
		case <-ticker.C:
		}
	}
}
