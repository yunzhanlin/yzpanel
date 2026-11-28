package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type processJoinedContext struct {
	context.Context
	joined chan struct{}
	once   sync.Once
}

func (c *processJoinedContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.joined) })
	return c.Context.Done()
}

func TestMonitorProcessSamplingSharesConcurrentReadersAndCancellation(t *testing.T) {
	service := &Service{}
	entered, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	collect := func(ctx context.Context) monitorProcessResult {
		calls.Add(1)
		close(entered)
		select {
		case <-ctx.Done():
			return monitorProcessResult{Err: ctx.Err()}
		case <-release:
		}
		return monitorProcessResult{Processes: []core.MonitorProcess{{PID: 42}}}
	}
	first := make(chan monitorProcessResult, 1)
	go func() { first <- service.sharedProcessSample(context.Background(), collect) }()
	<-entered
	ctx, cancel := context.WithCancel(context.Background())
	cancelled := make(chan monitorProcessResult, 1)
	go func() { cancelled <- service.sharedProcessSample(ctx, collect) }()
	cancel()
	if result := <-cancelled; !errors.Is(result.Err, context.Canceled) {
		t.Fatal(result)
	}
	// A second live reader must observe the existing flight, not run a collector.
	joined := &processJoinedContext{Context: context.Background(), joined: make(chan struct{})}
	second := make(chan monitorProcessResult, 1)
	go func() {
		second <- service.sharedProcessSample(joined, func(context.Context) monitorProcessResult {
			t.Error("concurrent reader started another sampler")
			return monitorProcessResult{}
		})
	}()
	<-joined.joined

	close(release)
	a, b := <-first, <-second
	if a.Err != nil || b.Err != nil || len(a.Processes) != 1 || len(b.Processes) != 1 || calls.Load() != 1 {
		t.Fatal(a, b, calls.Load())
	}
}
func TestMonitorProcessSamplingFailureAllowsNextRead(t *testing.T) {
	service := &Service{}
	failure := errors.New("read failed")
	if result := service.sharedProcessSample(context.Background(), func(context.Context) monitorProcessResult { return monitorProcessResult{Err: failure} }); !errors.Is(result.Err, failure) {
		t.Fatal(result)
	}
	if r := service.sharedProcessSample(context.Background(), func(context.Context) monitorProcessResult { panic("unexpected collector failure") }); r.Err == nil {
		t.Fatal("collector failure was not released")
	}
	result := service.sharedProcessSample(context.Background(), func(ctx context.Context) monitorProcessResult {
		deadline, ok := ctx.Deadline()
		if !ok || time.Until(deadline) > 2*time.Second {
			t.Error("sampling deadline missing")
		}
		return monitorProcessResult{Processes: []core.MonitorProcess{{PID: 99}}}
	})
	if result.Err != nil || len(result.Processes) != 1 || result.Processes[0].PID != 99 {
		t.Fatal(result)
	}
}
