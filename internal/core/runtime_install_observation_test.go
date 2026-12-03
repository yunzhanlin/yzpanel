package core

import (
	"context"
	"encoding/json"
	"local/panel/internal/runtimecatalog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRuntimeInstallObservationOutageNeverRestartsOrFailsLiveBuild(t *testing.T) {
	for _, stage := range []string{"start-response-lost", "start-malformed-reply", "poll-timeout", "poll-503"} {
		t.Run(stage, func(t *testing.T) {
			s := testStore(t)
			id, err := s.QueueInstall(runtimecatalog.Apache[0].ID, ID(), "admin")
			if err != nil {
				t.Fatal(err)
			}
			j, err := s.nextRuntimeInstallJob()
			if err != nil || j.ID != id {
				t.Fatal(j, err)
			}
			attempt, err := readNativeInstallAttempt(j.Payload)
			if err != nil || !ValidID(attempt.ID) || attempt.Retry {
				t.Fatal("initial attempt missing or marked retry", attempt, err)
			}
			var starts, polls atomic.Int32
			abortRequests := make(chan struct{})
			var finished atomic.Bool
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.Method == "POST" && r.URL.Path == "/v1/runtimes/install" {
					var in struct {
						AttemptID string `json:"attempt_id"`
						Retry     bool   `json:"retry"`
					}
					if json.NewDecoder(r.Body).Decode(&in) != nil || in.AttemptID != attempt.ID || in.Retry {
						t.Error("worker changed durable attempt or enabled an implicit retry", in)
					}
					starts.Add(1)
					if stage == "start-malformed-reply" {
						_, _ = w.Write([]byte(`{"state":`))
						return
					}
					if stage == "start-response-lost" {
						select {
						case <-r.Context().Done():
						case <-abortRequests:
						}
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"attempt_id": attempt.ID, "state": "running", "steps": []Step{{Time: Now(), Message: "original Root build started"}}})
					return
				}
				if r.Method != "GET" || r.URL.Path != "/v1/runtimes/jobs/"+id {
					t.Error("unexpected request", r.Method, r.URL.Path)
					http.Error(w, "unexpected", 400)
					return
				}
				polls.Add(1)
				if !finished.Load() && stage == "poll-timeout" {
					select {
					case <-r.Context().Done():
					case <-abortRequests:
					}
					return
				}
				if !finished.Load() && stage == "poll-503" {
					http.Error(w, `{"error":"temporary transport unavailable"}`, 503)
					return
				}
				state := "running"
				if finished.Load() {
					state = "succeeded"
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"attempt_id": attempt.ID, "state": state, "architecture": "amd64", "steps": []Step{{Time: Now(), Message: "same original Root build"}}})
			}))
			defer func() { close(abortRequests); server.Close() }()
			client := &ExecutorClient{Client: &http.Client{Timeout: 100 * time.Millisecond, Transport: rewriteExecutorTransport{base: http.DefaultTransport, url: server.URL}}}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { runRuntimeJob(ctx, s, client, j); close(done) }()
			defer func() { cancel(); <-done }()
			deadline := time.Now().Add(5 * time.Second)
			for {
				current, err := s.Job(id)
				if err != nil {
					t.Fatal(err)
				}
				if current.State != "running" {
					t.Fatal("observation failure changed the live build to a terminal state", current.State, current.Error)
				}
				if len(current.Steps) > 0 && strings.Contains(current.Steps[len(current.Steps)-1].Message, "继续核对原安装任务") || strings.HasPrefix(stage, "start-") && polls.Load() > 0 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("missing outage observation")
				}
				time.Sleep(20 * time.Millisecond)
			}
			if starts.Load() != 1 {
				t.Fatal("uncertain observation submitted the installation again", starts.Load())
			}
			finished.Store(true)
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("same task did not observe the real terminal result")
			}
			current, err := s.Job(id)
			if err != nil || current.State != "succeeded" || starts.Load() != 1 {
				t.Fatal(current, starts.Load(), err)
			}
		})
	}
}

func TestRuntimeInstallMissingReceiptRequiresAttention(t *testing.T) {
	s := testStore(t)
	id, err := s.QueueInstall(runtimecatalog.Apache[0].ID, ID(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	j, err := s.nextRuntimeInstallJob()
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			_ = json.NewEncoder(w).Encode(map[string]string{"state": "running"})
			return
		}
		http.Error(w, `{"error":"original receipt missing"}`, 404)
	}))
	defer server.Close()
	client := &ExecutorClient{Client: &http.Client{Transport: rewriteExecutorTransport{base: http.DefaultTransport, url: server.URL}}}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	runRuntimeJob(ctx, s, client, j)
	current, err := s.Job(id)
	if err != nil || current.State != "needs_attention" || current.Error == "" {
		t.Fatal("missing evidence was treated as a proven failed build", current, err)
	}
}

func TestRuntimeWorkerObservesOriginalAfterTemporaryStatusFailure(t *testing.T) {
	store := testStore(t)
	release := runtimecatalog.Apache[0].ID
	id, err := store.QueueInstall(release, ID(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	job, err := store.nextRuntimeInstallJob()
	if err != nil || job.ID != id {
		t.Fatal(err, job)
	}
	attempt, err := readNativeInstallAttempt(job.Payload)
	if err != nil || !ValidID(attempt.ID) {
		t.Fatal("missing original queued attempt", err)
	}
	var starts, polls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/runtimes/install":
			starts.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]string{"state": "running", "attempt_id": attempt.ID})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/runtimes/jobs/"+id:
			if polls.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "systemctl: context deadline exceeded"})
				return
			}
			var state string
			if err := store.DB.QueryRow("SELECT state FROM runtime_jobs WHERE id=?", id).Scan(&state); err != nil || state != "running" {
				t.Error("temporary read failure changed job state", state, err)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"job_id": id, "release_id": release, "attempt_id": attempt.ID, "state": "succeeded", "architecture": "amd64",
				"steps": []Step{{Time: Now(), Message: "verified native install"}},
			})
		default:
			t.Error("unexpected operation", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	client := &ExecutorClient{Client: &http.Client{Transport: rewriteExecutorTransport{base: http.DefaultTransport, url: server.URL}}}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	runRuntimeJob(ctx, store, client, job)
	var state, detail, steps string
	if err := store.DB.QueryRow("SELECT state,error,steps FROM runtime_jobs WHERE id=?", id).Scan(&state, &detail, &steps); err != nil {
		t.Fatal(err)
	}
	if state != "succeeded" || detail != "" || !strings.Contains(steps, "verified native install") ||
		!store.RuntimeInstalled(release) || starts.Load() != 1 || polls.Load() != 2 {
		t.Fatal("original native result did not settle exactly once", state, detail, steps, starts.Load(), polls.Load())
	}
}
