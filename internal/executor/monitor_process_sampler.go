package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"time"
)

type monitorProcessResult struct {
	CPU            *core.MonitorCPU
	Processes      []core.MonitorProcess
	TCPConnections *int
	Err            error
}
type monitorProcessFlight struct {
	Done   chan struct{}
	Result monitorProcessResult
}

// Concurrent readers share one bounded observation. A cancelled reader cannot
// cancel another reader's observation, and each handler sorts its own slice.
func (s *Service) sharedProcessSample(ctx context.Context, collect func(context.Context) monitorProcessResult) monitorProcessResult {
	if err := ctx.Err(); err != nil {
		return monitorProcessResult{Err: err}
	}
	s.monitorProcessSampleMu.Lock()
	flight := s.monitorProcessInFlight
	if flight == nil {
		flight = &monitorProcessFlight{Done: make(chan struct{})}
		s.monitorProcessInFlight = flight
		go func() {
			bounded, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			defer func() {
				if recover() != nil {
					flight.Result = monitorProcessResult{Err: errors.New("process observation failed")}
				}
				s.monitorProcessSampleMu.Lock()
				s.monitorProcessInFlight = nil
				close(flight.Done)
				s.monitorProcessSampleMu.Unlock()
			}()
			flight.Result = collect(bounded)
		}()
	}
	s.monitorProcessSampleMu.Unlock()
	select {
	case <-ctx.Done():
		return monitorProcessResult{Err: ctx.Err()}
	case <-flight.Done:
		return flight.Result
	}
}
