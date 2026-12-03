package core

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"local/panel/internal/runtimecatalog"
)

func TestPHPInstallTimeoutReadsAndReconcilesOriginalReceipt(t *testing.T) {
	for _, scenario := range []string{"verified", "old-executor", "different-attempt", "different-release", "still-running", "explicit-retry", "later-job", "quarantined"} {
		t.Run(scenario, func(t *testing.T) {
			s := testStore(t)
			const version = "php-8.3.37"
			id, err := s.QueueInstall(version, ID(), "test")
			if err != nil {
				t.Fatal(err)
			}
			j, err := s.nextRuntimeInstallJob()
			if err != nil || j.ID != id {
				t.Fatal(j, err)
			}
			const originalError = nativeInstallObservationError + "context deadline exceeded"
			if err := s.finishRuntime(j, originalError, []Step{{Time: Now(), Message: "原构建已启动"}}, true); err != nil {
				t.Fatal(err)
			}
			masked, err := s.Job(id)
			if err != nil || masked.State != "needs_attention" || masked.Payload != "{}" {
				t.Fatal(masked, err)
			}
			attempt, err := readNativeInstallAttempt(j.Payload)
			if err != nil || !ValidID(attempt.ID) {
				t.Fatal(attempt, err)
			}
			if scenario == "quarantined" {
				release, ok := runtimecatalog.Find(version)
				if !ok {
					t.Fatal("release not in catalogue")
				}
				if err := s.RecordInstallation(release, runtime.GOARCH); err != nil {
					t.Fatal(err)
				}
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/v1/runtimes/jobs/"+id ||
					r.URL.Query().Get("verify_php_attempt") != attempt.ID {
					t.Errorf("unexpected executor request %s %s", r.Method, r.URL)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				reply := map[string]any{
					"job_id": id, "release_id": version, "attempt_id": attempt.ID,
					"architecture": runtime.GOARCH, "state": "succeeded", "verified_installation": true,
					"steps": []Step{{Time: Now(), Message: "执行器已完成原构建"}},
				}
				switch scenario {
				case "old-executor":
					delete(reply, "verified_installation")
				case "different-attempt":
					reply["attempt_id"] = ID()
				case "different-release":
					reply["release_id"] = "php-8.4.28"
				case "still-running":
					reply["state"] = "running"
				case "explicit-retry":
					if err := s.RetryRuntime(id, "operator"); err != nil {
						t.Errorf("could not race with real retry: %v", err)
					}
				case "later-job":
					if _, err := s.QueueInstall(version, ID(), "operator"); err != nil {
						t.Errorf("could not queue newer install: %v", err)
					}
				case "quarantined":
					if _, err := s.DB.Exec("UPDATE runtime_installations SET status='quarantined' WHERE id=?", version); err != nil {
						t.Errorf("could not simulate quarantine record: %v", err)
					}
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(reply)
			}))
			defer server.Close()
			client := &ExecutorClient{Client: &http.Client{Timeout: 2 * time.Second,
				Transport: rewriteExecutorTransport{base: http.DefaultTransport, url: server.URL}}}
			resolved := s.reconcilePHPInstallReceipt(t.Context(), client, masked)
			if resolved != (scenario == "verified") || s.RuntimeInstalled(version) != resolved {
				t.Fatalf("reconciled=%v installed=%v", resolved, s.RuntimeInstalled(version))
			}
			final, err := s.Job(id)
			if err != nil {
				t.Fatal(err)
			}
			want := "needs_attention"
			if resolved {
				want = "succeeded"
			} else if scenario == "explicit-retry" {
				want = "queued"
			}
			if final.State != want {
				t.Fatalf("final state %q, expected %q", final.State, want)
			}
			if resolved {
				var messages []string
				for _, step := range final.Steps {
					messages = append(messages, step.Message)
				}
				actual := strings.Join(messages, "\n")
				var payload string
				if err := s.DB.QueryRow("SELECT payload FROM runtime_jobs WHERE id=?", id).Scan(&payload); err != nil {
					t.Fatal(err)
				}
				if payload != j.Payload || final.Payload != "{}" || !strings.Contains(actual, originalError) ||
					!strings.Contains(actual, "未发起新的构建") {
					t.Fatalf("original identity or timeout evidence lost: %v", final.Steps)
				}
			}
		})
	}
}
