//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSiteMutationWaitsForWAFObservationAndChecksPending(t *testing.T) {
	s := wafPolicyFixture(t)
	manifest := s.softwareManifestPath("nginx-waf")
	if err := os.MkdirAll(filepath.Dir(manifest), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifest, []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	observation, err := s.lockWAFObservation()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = observation.Close() })
	if unlock, err := s.lockWAFSiteMutation(); !errors.Is(err, errWAFConfigurationBusy) || unlock != nil {
		t.Fatalf("immediate caller acquired an occupied lock: %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 75*time.Millisecond)
	defer cancel()
	if unlock, err := s.lockWAFSiteMutationContext(ctx); !errors.Is(err, context.DeadlineExceeded) || unlock != nil {
		t.Fatalf("canceled site mutation did not stop waiting: %v", err)
	}

	started := make(chan struct{})
	finished := make(chan error, 1)
	go func() {
		close(started)
		unlock, err := s.lockWAFSiteMutationContext(t.Context())
		if unlock != nil {
			unlock()
		}
		finished <- err
	}()
	<-started
	select {
	case err := <-finished:
		t.Fatalf("site mutation completed before the observation released the lock: %v", err)
	case <-time.After(75 * time.Millisecond):
	}
	if err := observation.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("site mutation could not acquire the released lock")
	}

	pending := s.wafPendingPath()
	if err := os.MkdirAll(filepath.Dir(pending), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pending, []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if unlock, err := s.lockWAFSiteMutationContext(t.Context()); err == nil || unlock != nil || errors.Is(err, errWAFConfigurationBusy) {
		t.Fatalf("site mutation accepted a pending transaction: %v", err)
	}
	if raw, err := os.ReadFile(pending); err != nil || string(raw) != "{}\n" {
		t.Fatalf("pending evidence changed: %q, %v", raw, err)
	}
}
