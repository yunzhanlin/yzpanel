//go:build !linux

package executor

import "context"

func (s *Service) StartPHPOnDemandWakeWorker(context.Context) {}
