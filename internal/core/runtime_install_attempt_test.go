package core

import (
	"context"
	"encoding/json"
	"local/panel/internal/runtimecatalog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestNativeInstallAttemptOnlyRotatesOnExplicitRetry(t *testing.T) {
	for _, extension := range []bool{false, true} {
		t.Run(map[bool]string{false: "runtime", true: "extension"}[extension], func(t *testing.T) {
			s := testStore(t)
			key, release := ID(), runtimecatalog.PHP[0].ID
			queue := func() (string, error) { return s.QueueInstall(release, key, "admin") }
			if extension {
				if err := s.RecordInstallation(runtimecatalog.PHP[0], "amd64"); err != nil {
					t.Fatal(err)
				}
				queue = func() (string, error) {
					return s.QueuePHPExtension(release, runtimecatalog.Extensions[0].ID, key, "admin")
				}
			}
			id, err := queue()
			if err != nil {
				t.Fatal(err)
			}
			j, err := s.nextRuntimeInstallJob()
			if err != nil {
				t.Fatal(err)
			}
			first, err := readNativeInstallAttempt(j.Payload)
			if err != nil || !ValidID(first.ID) || first.Retry {
				t.Fatal(first, err)
			}
			if repeat, err := queue(); err != nil || repeat != id {
				t.Fatal("idempotent queue changed task", repeat, err)
			}
			if err := s.RetryRuntime(id, "admin"); err == nil {
				t.Fatal("live task admitted retry")
			}
			if err := s.FinishRuntime(j, "original compiler failure", []Step{{Message: "original compiler step"}}); err != nil {
				t.Fatal(err)
			}
			if err := s.RetryRuntime(id, "admin"); err != nil {
				t.Fatal(err)
			}
			retry, err := s.nextRuntimeInstallJob()
			if err != nil || retry.ID != id {
				t.Fatal(retry, err)
			}
			second, err := readNativeInstallAttempt(retry.Payload)
			if err != nil || !ValidID(second.ID) || second.ID == first.ID || !second.Retry {
				t.Fatal(second, err)
			}
			if extension {
				var payload ExtensionJobPayload
				if json.Unmarshal([]byte(retry.Payload), &payload) != nil || payload.ExtensionID != runtimecatalog.Extensions[0].ID {
					t.Fatal("extension identity lost")
				}
			}
			// Reclaim after a Core restart must reuse the pending attempt.
			if _, err := s.DB.Exec(`UPDATE runtime_jobs SET state='queued' WHERE id=?`, id); err != nil {
				t.Fatal(err)
			}
			resumed, err := s.nextRuntimeInstallJob()
			if err != nil || resumed.Payload != retry.Payload {
				t.Fatal("restart rotated request", resumed, err)
			}
			if repeat, err := queue(); err != nil || repeat != id {
				t.Fatal("retry payload broke queue idempotency", repeat, err)
			}
		})
	}
}

func TestNativeInstallWorkerRejectsUnrelatedAttemptAndPreservesUncertainty(t *testing.T) {
	for _, state := range []string{"wrong-attempt", "needs_attention"} {
		t.Run(state, func(t *testing.T) {
			s := testStore(t)
			id, err := s.QueueInstall(runtimecatalog.Apache[0].ID, ID(), "admin")
			if err != nil {
				t.Fatal(err)
			}
			j, err := s.nextRuntimeInstallJob()
			if err != nil {
				t.Fatal(err)
			}
			attempt, _ := readNativeInstallAttempt(j.Payload)
			starts := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "POST" {
					starts++
					_ = json.NewEncoder(w).Encode(map[string]string{"state": "running", "attempt_id": attempt.ID})
					return
				}
				actual, result := attempt.ID, "needs_attention"
				if state == "wrong-attempt" {
					actual, result = ID(), "succeeded"
				}
				_ = json.NewEncoder(w).Encode(map[string]string{"state": result, "attempt_id": actual, "error": "missing completion receipt"})
			}))
			defer server.Close()
			client := &ExecutorClient{Client: &http.Client{Transport: rewriteExecutorTransport{base: http.DefaultTransport, url: server.URL}}}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			runRuntimeJob(ctx, s, client, j)
			current, err := s.Job(id)
			if err != nil || current.State != "needs_attention" || current.Error == "" || starts != 1 {
				t.Fatal(current, starts, err)
			}
		})
	}
}

func TestNativeInstallAttemptLegacyResumeAndMalformedIdentity(t *testing.T) {
	legacy, err := readNativeInstallAttempt("{}")
	if err != nil || legacy.ID != "" || legacy.Retry {
		t.Fatal(legacy, err)
	}
	for _, raw := range []string{`{"native_retry":true}`, `{"native_attempt":"bad"}`, `[]`, `null`} {
		if _, err := readNativeInstallAttempt(raw); err == nil {
			t.Fatal("invalid identity accepted", raw)
		}
	}
}
