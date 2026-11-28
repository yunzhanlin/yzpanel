package core

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestMonitoringWorkerOverviewDeadlineDoesNotCancelServiceProbe(t *testing.T) {
	s := testStore(t)
	servicesCalled := make(chan struct{}, 1)
	ex := registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/overview":
			// Exercise the production ten-second request deadline, including
			// cancellation through the HTTP transport, rather than return a
			// made-up timeout before the context has actually expired.
			<-r.Context().Done()
		case "/v1/monitor/services":
			var in struct{ Services []MonitorServiceRequest }
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Error(err)
				return
			}
			rows := make([]MonitorServiceActual, 0, len(in.Services))
			for _, item := range in.Services {
				rows = append(rows, MonitorServiceActual{Kind: item.Kind, ResourceID: item.ResourceID, ActualState: "active", LoadState: "loaded", SubState: "running"})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"services": rows})
			servicesCalled <- struct{}{}
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); RunMonitoringWorker(ctx, s, ex) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("monitoring worker did not stop after cancellation")
		}
	}()
	select {
	case <-servicesCalled:
	case <-time.After(14 * time.Second):
		t.Fatal("overview timeout prevented the independent service request")
	}
	// The handler notification precedes the transaction commit. Poll the
	// persisted result, bounded by two seconds, rather than race that commit.
	deadline := time.Now().Add(2 * time.Second)
	for {
		rows, err := s.MonitorServices()
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) == 1 && rows[0].ActualState == "active" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("healthy services were recorded as unknown after overview timeout", rows)
		}
		time.Sleep(10 * time.Millisecond)
	}
	var failures, successes int
	var message string
	if err := s.DB.QueryRow(`SELECT COUNT(*),MAX(error) FROM monitor_samples WHERE state='failed'`).Scan(&failures, &message); err != nil {
		t.Fatal(err)
	}
	if err := s.DB.QueryRow(`SELECT COUNT(*) FROM monitor_samples WHERE state='ok'`).Scan(&successes); err != nil {
		t.Fatal(err)
	}
	if failures != 1 || successes != 0 || !strings.Contains(message, "context deadline exceeded") {
		t.Fatal("the actual overview failure was hidden or fabricated", failures, successes, message)
	}
}

func TestMonitoringWorkerAlreadyCancelledDoesNotFabricateFailure(t *testing.T) {
	s := testStore(t)
	ex := registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("cancelled worker requested %s", r.URL.Path)
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	RunMonitoringWorker(ctx, s, ex)
	var samples, services int
	if err := s.DB.QueryRow(`SELECT COUNT(*) FROM monitor_samples`).Scan(&samples); err != nil {
		t.Fatal(err)
	}
	if err := s.DB.QueryRow(`SELECT COUNT(*) FROM monitor_services`).Scan(&services); err != nil {
		t.Fatal(err)
	}
	if samples != 0 || services != 0 {
		t.Fatal("normal shutdown fabricated executor failures", samples, services)
	}
}

func TestMonitoringWorkerCancellationDuringOverviewKeepsHistory(t *testing.T) {
	s := testStore(t)
	if err := s.RecordMonitorFailure(time.Now().Add(-time.Minute), "existing real failure"); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	ex := registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/overview" {
			t.Errorf("shutdown requested %s", r.URL.Path)
			return
		}
		close(started)
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); RunMonitoringWorker(ctx, s, ex) }()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("overview request never started")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown did not cancel the actual HTTP request")
	}
	var samples, services int
	var message string
	if err := s.DB.QueryRow(`SELECT COUNT(*),MAX(error) FROM monitor_samples`).Scan(&samples, &message); err != nil {
		t.Fatal(err)
	}
	if err := s.DB.QueryRow(`SELECT COUNT(*) FROM monitor_services`).Scan(&services); err != nil {
		t.Fatal(err)
	}
	if samples != 1 || message != "existing real failure" || services != 0 {
		t.Fatal("shutdown changed history or fabricated a new failure", samples, services, message)
	}
}

func TestMonitoringWorkerServiceDeadlineKeepsResourceSample(t *testing.T) {
	s := testStore(t)
	probeCancelled := make(chan struct{})
	fixtureStop := make(chan struct{})
	ex := registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/overview":
			_ = json.NewEncoder(w).Encode(monitorFixture(1000, 400, 100, 200, 40, 50, "worker-test-boot"))
		case "/v1/monitor/services":
			var in struct{ Services []MonitorServiceRequest }
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				t.Error(err)
				return
			}
			select {
			case <-r.Context().Done():
				close(probeCancelled)
			case <-fixtureStop:
			}
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
		}
	})
	// Also bound the fixture's cleanup if the transport ever fails to notify
	// its handler. This runs before the httptest server's Close cleanup.
	t.Cleanup(func() { close(fixtureStop) })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); RunMonitoringWorker(ctx, s, ex) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("service timeout prevented worker cancellation")
		}
	}()
	select {
	case <-probeCancelled:
	case <-time.After(14 * time.Second):
		t.Fatal("the service request was not bounded")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		rows, err := s.MonitorServices()
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) == 1 && rows[0].ActualState == "unknown" && strings.Contains(rows[0].Detail, "check failed") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed-out service was misreported as healthy", rows)
		}
		time.Sleep(10 * time.Millisecond)
	}
	var state, boot string
	var memory uint64
	if err := s.DB.QueryRow(`SELECT state,boot_id,memory_used FROM monitor_samples`).Scan(&state, &boot, &memory); err != nil {
		t.Fatal(err)
	}
	if state != "ok" || boot != "worker-test-boot" || memory != 400 {
		t.Fatal("service failure discarded or fabricated resource data", state, boot, memory)
	}
}
