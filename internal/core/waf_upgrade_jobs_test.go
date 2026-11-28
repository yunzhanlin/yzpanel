package core

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Use the normal compiled queue, not synthetic payload insertion. HTTP peers
// below are still private test servers, not the installed Root service.
func wafUpgradeJobFixture(t *testing.T) (*Store, Job, nativeInstallAttempt) {
	t.Helper()
	s := testStore(t)
	if err := s.RecordNginxInventory("1.22.1", "amd64"); err != nil {
		t.Fatal(err)
	}
	id, err := s.QueueSoftwareAction("nginx-waf", "update", nil, ID(), "admin")
	if err != nil {
		t.Fatal(err)
	}
	j, err := s.nextRuntimeControlJob()
	if err != nil || j.ID != id {
		t.Fatal(j, err)
	}
	a, err := readNativeInstallAttempt(j.Payload)
	if err != nil || !ValidID(a.ID) || a.Retry {
		t.Fatal("normal queue did not bind initial attempt", a, err)
	}
	return s, j, a
}

func TestWAFUpgradeWorkerObservesLostReplyAndNeverDuplicatesPost(t *testing.T) {
	for _, mode := range []string{"lost-post-reply", "pending-after-restart", "rolled-back", "wrong-attempt", "bare-success"} {
		t.Run(mode, func(t *testing.T) {
			s, j, a := wafUpgradeJobFixture(t)
			before := nginxSwitchSelection(t, s)
			var posts, gets atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "POST" {
					posts.Add(1)
					var in WAFUpgradeRequest
					if json.NewDecoder(r.Body).Decode(&in) != nil || in.JobID != j.ID || in.AttemptID != a.ID || in.Version != "2.6.0" || in.Sites == nil {
						t.Error("unbound update request", in)
					}
					if mode == "lost-post-reply" {
						c, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						c.Close()
						return
					}
					json.NewEncoder(w).Encode(ApplyResult{Status: "updated"})
					return
				}
				if r.URL.Path != "/v1/software/nginx-waf/upgrades/"+j.ID+"/"+a.ID {
					t.Error("wrong original observation path", r.URL.Path)
				}
				n := gets.Add(1)
				if mode == "bare-success" || mode == "lost-post-reply" && n == 1 {
					http.Error(w, "not created", 404)
					return
				}
				state := "committed"
				attempt := a.ID
				if mode == "pending-after-restart" && n == 1 {
					state = "pending"
				}
				if mode == "rolled-back" {
					state = "rolled_back"
				}
				if mode == "wrong-attempt" {
					attempt = ID()
				}
				json.NewEncoder(w).Encode(WAFUpgradeReceipt{JobID: j.ID, AttemptID: attempt, SourceVersion: "2.5.2", TargetVersion: "2.6.0", Operation: "cold", State: state, NginxReleaseID: "nginx-system", EngineJobID: strings.Repeat("d", 32), BeforeRevision: 6, Revision: 7})
			}))
			defer server.Close()
			client := &ExecutorClient{Client: &http.Client{Transport: rewriteExecutorTransport{base: http.DefaultTransport, url: server.URL}}}
			limit := 4 * time.Second
			if mode == "bare-success" {
				limit = 150 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(context.Background(), limit)
			defer cancel()
			runRuntimeJob(ctx, s, client, j)
			var state string
			if err := s.DB.QueryRow(`SELECT state FROM runtime_jobs WHERE id=?`, j.ID).Scan(&state); err != nil {
				t.Fatal(err)
			}
			want, wantPosts := "succeeded", int32(0)
			if mode == "lost-post-reply" {
				wantPosts = 1
			}
			if mode == "rolled-back" {
				want = "failed"
			}
			if mode == "wrong-attempt" {
				want = "needs_attention"
			}
			if mode == "bare-success" {
				want = "running"
				wantPosts = 1
			}
			if state != want || posts.Load() != wantPosts || nginxSwitchSelection(t, s) != before {
				t.Fatal("unbound success, duplicate execution or runtime selection changed", state, want, posts.Load(), wantPosts)
			}
		})
	}
}

func TestWAFUpgradeExplicitRetryKeepsOriginalJobAndHistoryAndRejectsStaleCompletion(t *testing.T) {
	s, j, first := wafUpgradeJobFixture(t)
	if err := s.finishWAFUpgrade(j, first.ID, "original controlled rollback", []Step{{Message: "old attempt detail"}}, false); err != nil {
		t.Fatal(err)
	}
	if err := s.RetryRuntime(j.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	retry, err := s.nextRuntimeControlJob()
	if err != nil || retry.ID != j.ID {
		t.Fatal(retry, err)
	}
	second, err := readNativeInstallAttempt(retry.Payload)
	if err != nil || second.ID == first.ID || !second.Retry || !sameSharedWAFQueueIntent(retry.Payload) {
		t.Fatal(second, err)
	}
	if err := s.finishWAFUpgrade(j, first.ID, "", nil, false); err == nil {
		t.Fatal("old worker completed new attempt")
	}
	if err := s.finishWAFUpgrade(retry, second.ID, "", []Step{{Message: "new bound attempt"}}, false); err != nil {
		t.Fatal(err)
	}
	var history string
	s.DB.QueryRow(`SELECT steps FROM runtime_jobs WHERE id=?`, j.ID).Scan(&history)
	for _, want := range []string{"old attempt detail", "original controlled rollback", first.ID, "new bound attempt"} {
		if !strings.Contains(history, want) {
			t.Fatal("lost previous failure history", history)
		}
	}
}
