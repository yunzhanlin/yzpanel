package core

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestIntrusionRecoveryWorkerBindsDispatchAndClosedReceipt(t *testing.T) {
	for _, tc := range []struct {
		name, action, state, result                                                                             string
		sent, legacy, retry, wrongID, wrongDigest, foreignRecovery, conflict, bareSuccess, targetClosure, bound bool
		posts                                                                                                   int32
	}{
		{name: "actor-bound-original-dispatches-once", action: "install", state: "pending", result: "succeeded", bound: true, posts: 1},
		{name: "actor-bound-sent-restart-does-not-replay", action: "install", state: "pending", result: "needs_attention", bound: true, sent: true},
		{name: "actor-bound-explicit-retry-keeps-original", action: "install", state: "pending", result: "succeeded", bound: true, retry: true, posts: 1},
		{name: "actor-bound-wrong-digest-never-dispatches", action: "install", state: "pending", result: "needs_attention", bound: true, wrongDigest: true},
		{name: "lost-reply-after-rollback", action: "configure", state: "pending", result: "succeeded", posts: 1},
		{name: "lost-reply-after-backend-close", action: "backend-migration", state: "pending", result: "succeeded", posts: 1},
		{name: "restart-observes-same-closed-recovery", action: "backend-migration", state: "previous_backend_recovered", result: "succeeded", sent: true},
		{name: "target-closed-after-Core-restart", action: "backend-migration", state: "target_backend_recovered", result: "succeeded", sent: true},
		{name: "target-lost-TCP-reply", action: "backend-migration", state: "pending", result: "succeeded", posts: 1, targetClosure: true},
		{name: "target-foreign-recovery", action: "backend-migration", state: "target_backend_recovered", result: "failed", foreignRecovery: true},
		{name: "target-wrong-digest", action: "backend-migration", state: "target_backend_recovered", result: "needs_attention", wrongDigest: true},
		{name: "target-wrong-job", action: "backend-migration", state: "target_backend_recovered", result: "needs_attention", wrongID: true},
		{name: "restart-keeps-pending-without-resending", action: "configure", state: "pending", result: "needs_attention", sent: true},
		{name: "legacy-running-record-is-observe-only", action: "configure", state: "pending", result: "needs_attention", legacy: true},
		{name: "explicit-retry-rearms-original-pending", action: "configure", state: "pending", result: "succeeded", retry: true, posts: 1},
		{name: "explicit-retry-of-closed-never-sends", action: "configure", state: "rolled_back", result: "succeeded", retry: true},
		{name: "foreign-recovery-is-not-our-success", action: "configure", state: "rolled_back", result: "failed", foreignRecovery: true},
		{name: "committed-producer-is-not-a-recovery", action: "configure", state: "committed", result: "failed"},
		{name: "foreign-plan-digest", action: "configure", state: "pending", result: "needs_attention", wrongDigest: true},
		{name: "foreign-plan-id", action: "configure", state: "pending", result: "needs_attention", wrongID: true},
		{name: "unknown-executor-route", result: "needs_attention"},
		{name: "root-conflict-retains-pending", action: "configure", state: "pending", result: "needs_attention", posts: 1, conflict: true},
		{name: "bare-success-without-closure", action: "configure", state: "pending", result: "needs_attention", posts: 1, bareSuccess: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := testStore(t)
			original, key := ID(), ID()
			digest := Hash(original)
			const target = "intrusion-prevention"
			settings := map[string]any{"transaction_id": original, "plan_sha256": digest, "confirm": original}
			queue := func() (string, error) {
				return s.QueueSoftwareAction(target, "recover", settings, key, "tester")
			}
			var actor identity
			if tc.bound {
				actor = accessUser(t, s, "qa-intrusion-admin", "admin", []string{"runtimes", "security"})
				queue = func() (string, error) { return s.queueIntrusionRequest("recover", settings, key, actor) }
			}
			jobID, err := queue()
			if err != nil {
				t.Fatal(err)
			}
			j, err := s.nextRuntimeControlJob()
			if err != nil || j.ID != jobID {
				t.Fatal(j, err)
			}
			originalPayload := j.Payload
			switch {
			case tc.retry:
				if err = s.markIntrusionDispatch(&j); err != nil {
					t.Fatal(err)
				}
				if err = s.finishRuntime(j, "原失联", nil, true); err != nil {
					t.Fatal(err)
				}
				if err = s.RetryRuntime(j.ID, "tester"); err != nil {
					t.Fatal(err)
				}
			case tc.sent || tc.legacy:
				if tc.sent {
					if err = s.markIntrusionDispatch(&j); err != nil {
						t.Fatal(err)
					}
				} else if _, err = s.DB.Exec("UPDATE runtime_jobs SET payload=json_remove(payload,'$.intrusion_dispatch') WHERE id=?", j.ID); err != nil {
					t.Fatal(err)
				}
				if err = s.Recover(); err != nil {
					t.Fatal(err)
				}
			}
			if tc.sent || tc.legacy || tc.retry {
				if j, err = s.nextRuntimeControlJob(); err != nil || j.ID != jobID {
					t.Fatal(j, err)
				}
			}
			var posts atomic.Int32
			e := registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet && r.URL.Path == "/v1/software/intrusion-prevention/jobs/"+original {
					if tc.state == "" {
						http.NotFound(w, r)
						return
					}
					receipt := IntrusionJobReceipt{Action: tc.action, JobID: original, State: tc.state, PlanSHA256: digest}
					if tc.action != "backend-migration" {
						receipt.Version = IntrusionAppVersion
					}
					if posts.Load() > 0 && !tc.conflict && !tc.bareSuccess {
						receipt.State = "rolled_back"
						if tc.action == "backend-migration" {
							receipt.State = "previous_backend_recovered"
							if tc.targetClosure {
								receipt.State = "target_backend_recovered"
							}
						}
					}
					if receipt.State == "rolled_back" || receipt.State == "previous_backend_recovered" || receipt.State == "target_backend_recovered" {
						receipt.RecoveryJobID = j.ID
					}
					if tc.foreignRecovery {
						receipt.RecoveryJobID = ID()
					}
					if tc.wrongID {
						receipt.JobID = ID()
					}
					if tc.wrongDigest {
						receipt.PlanSHA256 = Hash("wrong")
					}
					_ = json.NewEncoder(w).Encode(receipt)
					return
				}
				if r.Method != http.MethodPost || r.URL.Path != "/v1/software/intrusion-prevention/recover" {
					t.Error(r.Method, r.URL.Path)
					http.Error(w, "unexpected", 500)
					return
				}
				posts.Add(1)
				var request struct {
					Version  string            `json:"version"`
					ID       string            `json:"job_id"`
					Settings map[string]string `json:"settings"`
				}
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.ID != j.ID || request.Version != "" ||
					len(request.Settings) != 2 || request.Settings["transaction_id"] != original || request.Settings["plan_sha256"] != digest {
					t.Error("wrong request", request, err)
				}
				var dispatch string
				if tc.bound {
					state, bound, err := s.intrusionBoundDispatchState(j)
					if err != nil || !bound || state != "sent" || j.Payload != originalPayload {
						t.Error("independent send preceded durable state or replaced the original", state, bound, err)
					}
				} else if err := s.DB.QueryRow(`SELECT json_extract(payload,'$.intrusion_dispatch') FROM runtime_jobs WHERE id=?`, j.ID).Scan(&dispatch); err != nil || dispatch != "sent" {
					t.Error("send preceded durable state", dispatch, err)
				}
				switch {
				case tc.conflict:
					w.WriteHeader(http.StatusConflict)
					_, _ = w.Write([]byte(`{"error":"原守卫仍在"}`))
				case tc.bareSuccess:
					_, _ = w.Write([]byte(`{"status":"recovered"}`))
				default:
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					_ = conn.Close()
				}
			})
			runRuntimeJob(context.Background(), s, e, j)
			resolved, err := s.Job(j.ID)
			if err != nil || resolved.State != tc.result || posts.Load() != tc.posts {
				t.Fatal(resolved, posts.Load(), err)
			}
			if tc.conflict && !strings.Contains(resolved.Error, "原守卫仍在") {
				t.Fatal(resolved.Error)
			}
			lookup, err := s.lookupIntrusionRecoveryRequest(context.Background(), key, original, digest)
			if err != nil || !lookup.Found || lookup.JobID != j.ID || lookup.State != resolved.State {
				t.Fatal("lost browser lookup", lookup, err)
			}
			again, err := queue()
			if err != nil || again != jobID {
				t.Fatal("original idempotency changed", again, err)
			}
			if tc.bound {
				page, err := s.readIntrusionRequests(actor.ID, "")
				if err != nil || len(page.Entries) != 1 || page.Entries[0].ID != j.ID ||
					page.Entries[0].RequestSHA256 != Hash(originalPayload) || page.Entries[0].State != tc.result {
					t.Fatal("original actor-bound request history changed", page.Entries, err)
				}
			}
		})
	}
}
