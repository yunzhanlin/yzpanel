//go:build !linux

package executor

import "context"

func (s *Service) StartWAFLifecycleWorkers(ctx context.Context) {}
