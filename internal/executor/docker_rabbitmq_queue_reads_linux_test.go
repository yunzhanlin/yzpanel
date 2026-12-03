//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"sync/atomic"
	"testing"
	"time"
)

type rabbitMQQueueReadOutcome struct {
	report core.RabbitMQQueueReport
	err    error
}

func awaitRabbitMQQueueReaders(t *testing.T, reads *rabbitMQQueueReads, key rabbitMQQueueKey, want int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		reads.mu.Lock()
		active := reads.active[key]
		n := 0
		if active != nil {
			n = active.waiters
		}
		reads.mu.Unlock()
		if n == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("did not observe %d readers for %+v", want, key)
}

func TestRabbitMQQueueReadsShareOnlyOverlappingRequests(t *testing.T) {
	var reads rabbitMQQueueReads
	key := rabbitMQQueueKey{project: "project", vhost: "/test"}
	var sameCalls, independentCalls atomic.Int64
	open := make(chan struct{})
	load := func(ctx context.Context, project, vhost string) (core.RabbitMQQueueReport, error) {
		if vhost == key.vhost && project == key.project {
			sameCalls.Add(1)
			select {
			case <-open:
			case <-ctx.Done():
				return core.RabbitMQQueueReport{}, ctx.Err()
			}
		} else {
			independentCalls.Add(1)
		}
		return core.RabbitMQQueueReport{ProjectID: project, VHost: vhost}, nil
	}
	start := func(ctx context.Context) <-chan rabbitMQQueueReadOutcome {
		result := make(chan rabbitMQQueueReadOutcome, 1)
		go func() {
			report, err := reads.read(ctx, key, load)
			result <- rabbitMQQueueReadOutcome{report, err}
		}()
		return result
	}

	firstCtx, cancelFirst := context.WithCancel(t.Context())
	defer cancelFirst()
	first := start(firstCtx)
	awaitRabbitMQQueueReaders(t, &reads, key, 1)
	second := start(t.Context())
	awaitRabbitMQQueueReaders(t, &reads, key, 2)

	for _, other := range []rabbitMQQueueKey{
		{project: key.project, vhost: "/other"},
		{project: "other-project", vhost: key.vhost},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		report, err := reads.read(ctx, other, load)
		cancel()
		if err != nil || report.ProjectID != other.project || report.VHost != other.vhost {
			t.Fatalf("independent request %+v failed: %+v, %v", other, report, err)
		}
	}
	cancelFirst()
	select {
	case result := <-first:
		if !errors.Is(result.err, context.Canceled) {
			t.Fatalf("canceled caller returned %v", result.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("canceled caller did not return")
	}
	close(open)
	select {
	case result := <-second:
		if result.err != nil || result.report.ProjectID != key.project || result.report.VHost != key.vhost {
			t.Fatalf("remaining reader got %+v", result)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("remaining reader did not complete")
	}
	if sameCalls.Load() != 1 || independentCalls.Load() != 2 {
		t.Fatalf("unexpected native reads: matching %d, independent %d", sameCalls.Load(), independentCalls.Load())
	}

	if _, err := reads.read(t.Context(), key, load); err != nil || sameCalls.Load() != 2 {
		t.Fatalf("a later request reused the previous report: %v, calls=%d", err, sameCalls.Load())
	}
}

func TestRabbitMQQueueReadsStopWhenLastReaderLeaves(t *testing.T) {
	var reads rabbitMQQueueReads
	key := rabbitMQQueueKey{project: "project", vhost: "/test"}
	loadDone := make(chan error, 1)
	load := func(ctx context.Context, _, _ string) (core.RabbitMQQueueReport, error) {
		<-ctx.Done()
		loadDone <- ctx.Err()
		return core.RabbitMQQueueReport{}, ctx.Err()
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	readDone := make(chan error, 1)
	go func() {
		_, err := reads.read(ctx, key, load)
		readDone <- err
	}()
	awaitRabbitMQQueueReaders(t, &reads, key, 1)
	cancel()
	for _, result := range []<-chan error{readDone, loadDone} {
		select {
		case err := <-result:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("expected cancellation, got %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("unused RabbitMQ read did not stop")
		}
	}
	awaitRabbitMQQueueReaders(t, &reads, key, 0)
}
