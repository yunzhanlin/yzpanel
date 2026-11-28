//go:build linux

package executor

import "context"

func (s *Service) StartWAFLifecycleWorkers(ctx context.Context) {
	s.mu.Lock()
	if s.wafMaintenanceStarted {
		s.mu.Unlock()
		return
	}
	s.wafMaintenanceStarted = true
	s.mu.Unlock()
	go s.runWAFBodyLogRotationWorker(ctx)
	go s.runWAFBodyLogRetentionWorker(ctx)
}
