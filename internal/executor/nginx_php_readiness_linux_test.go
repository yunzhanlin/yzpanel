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

func TestNginxReadinessObservesPHPWhileAdmissionHeldAndIdleWorkerSkips(t *testing.T) {
	var scans atomic.Int32
	s := New(Config{Run: func(ctx context.Context, name string, args ...string) (string, error) {
		if name != "/usr/bin/ss" {
			t.Fatalf("unexpected readiness command %s", name)
		}
		scans.Add(1)
		return "", nil
	}})
	wake := time.Now()
	policy := &phpAcceptWakePolicy{identity: "before-admission", first: wake.Add(-time.Second), lastWake: wake}
	s.phpAcceptWakePolicies = map[string]*phpAcceptWakePolicy{"pool": policy}
	s.mu.Lock()
	defer s.mu.Unlock()
	probes := 0
	err := s.awaitNginxSiteReadiness(context.Background(), func(context.Context) error {
		probes++
		if s.mu.TryLock() {
			s.mu.Unlock()
			t.Fatal("readiness released lifecycle admission")
		}
		if s.phpAcceptWakePolicyMu.TryLock() {
			s.phpAcceptWakePolicyMu.Unlock()
			t.Fatal("readiness did not serialize wake evidence")
		}
		// This is the real idle-worker entrypoint while the real readiness
		// coordinator owns admission. It must return, without scanning or
		// invalidating the coordinator's consecutive-observation evidence.
		policy.identity, policy.first = "during-readiness", time.Now()
		done := make(chan struct{})
		go func() { s.runPHPAcceptWakeScan(context.Background()); close(done) }()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("idle worker blocked locked readiness")
		}
		if policy.identity != "during-readiness" || policy.lastWake != wake || scans.Load() != int32(probes) {
			t.Fatal("idle observer interfered with readiness or erased shared cooldown")
		}
		if probes == 1 {
			return errors.New("PHP response still pending")
		}
		return nil
	})
	if err != nil || probes != 2 || scans.Load() != 2 {
		t.Fatalf("readiness did not rescan under admission: %v %d %d", err, probes, scans.Load())
	}
	if policy.identity != "" || policy.lastWake != wake || s.phpAcceptWakePolicies["pool"] != policy {
		t.Fatal("readiness retained stale evidence or lost the original cooldown")
	}
	// A later idle scan shares the same cooldown object, not a new tracker.
	s.mu.Unlock()
	s.runPHPAcceptWakeScan(context.Background())
	s.mu.Lock()
	if s.phpAcceptWakePolicies["pool"] != policy || policy.lastWake != wake {
		t.Fatal("idle worker replaced readiness cooldown")
	}
}

func TestNginxReadinessCancellationBoundsScannerAndPreventsLateProbe(t *testing.T) {
	s := New(Config{Run: func(ctx context.Context, name string, args ...string) (string, error) {
		<-ctx.Done()
		return "", ctx.Err()
	}})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	s.mu.Lock()
	defer s.mu.Unlock()
	probes := 0
	started := time.Now()
	err := s.awaitNginxSiteReadiness(ctx, func(context.Context) error { probes++; return nil })
	if !errors.Is(err, context.DeadlineExceeded) || probes != 0 || time.Since(started) > time.Second {
		t.Fatalf("canceled scan escaped budget or committed late success: %v %d", err, probes)
	}
	if !s.phpAcceptWakePolicyMu.TryLock() {
		t.Fatal("cancellation leaked wake policy lock")
	}
	s.phpAcceptWakePolicyMu.Unlock()
}

func TestNginxReadinessRejectsInvalidInventoryBeforeObservation(t *testing.T) {
	calls := 0
	s := New(Config{Run: func(context.Context, string, ...string) (string, error) { calls++; return "", nil }})
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, site := range []core.Site{
		{ID: "invalid", Name: "test", Slug: "test", Domain: "test.example", Status: "running"},
		{ID: core.ID(), Name: "test", Slug: "test", Domain: "test.example", Status: "applying"},
	} {
		started := time.Now()
		if err := s.checkSites(context.Background(), []core.Site{site}); err == nil || calls != 0 || time.Since(started) > time.Second {
			t.Fatal("invalid inventory ran observations or waited for convergence", err, calls)
		}
	}
}
