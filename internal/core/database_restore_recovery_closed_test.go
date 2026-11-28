package core

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"testing"
)

func TestDatabaseRestoreRecoveryIndependentClosedDataFinalizesOnlyMetadata(t *testing.T) {
	for _, kind := range []string{"normal", "no-work", "lost-metadata-TCP", "unconfirmed-metadata", "bare-ready", "not-delivered", "changed-package"} {
		t.Run(kind, func(t *testing.T) {
			s, op, req, initial := recoveryControlFixture(t)
			r, e := s.ReserveDatabaseRestoreRecovery(op.JobID, req, initial, "admin")
			if e != nil {
				t.Fatal(e)
			}
			root := controlWorkingStatus(op, req, "interrupted")
			root.WorkerState, root.WorkerErrorSHA = "running", "" // real SIGKILL leaves this durable receipt unfinished
			root.Recovery.OriginalState, root.Recovery.OriginalError = "running", ""
			r, e = s.ObserveDatabaseRestoreRecovery(r, root)
			if e != nil || r.State != "interrupted" {
				t.Fatal(r, e)
			}
			closed := cleanupResultFixture(op, "original_preserved", "completed")
			if kind == "no-work" {
				closed = noWorkResultFixture(op)
			}
			if kind != "not-delivered" {
				if e = s.FinishDatabase(op, closed); e != nil {
					t.Fatal(e)
				}
			}
			if kind == "bare-ready" {
				closed = DatabaseResult{State: "failed", DatabaseStatus: "ready", Error: "unproved outer result"}
			}
			jobs := monthlySQLRows(t, s.DB, "SELECT rowid,* FROM mysql_jobs ORDER BY rowid")
			path := "/v1/databases/jobs/" + op.JobID
			var mu sync.Mutex
			posts := 0
			ex := recoveryCoordinatorClient(t, func(w http.ResponseWriter, request *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch {
				case request.Method == "GET" && (request.URL.Path == path+"/restore-recovery" || request.URL.Path == path+"/restore-recovery/requests/"+req.ID):
					_ = json.NewEncoder(w).Encode(root)
				case request.Method == "GET" && request.URL.Path == path:
					_ = json.NewEncoder(w).Encode(closed)
				case request.Method == "POST" && request.URL.Path == path+"/restore-recovery/complete":
					posts++
					var got DatabaseRestoreRecoveryRequest
					if json.NewDecoder(request.Body).Decode(&got) != nil || got != req {
						t.Error("metadata finalizer changed the persisted original request")
					}
					if kind != "unconfirmed-metadata" {
						root.Recovery.State, root.Recovery.Outcome, root.Recovery.Revision, root.Recovery.CleanupState = "recovered", "original_preserved", op.PreviousDatabase.Revision, "completed"
						if kind == "no-work" {
							root.Recovery.CleanupState = ""
						}
					}
					if kind == "lost-metadata-TCP" {
						conn, _, e := w.(http.Hijacker).Hijack()
						if e != nil {
							t.Error(e)
							return
						}
						_ = conn.Close()
						return
					}
					_ = json.NewEncoder(w).Encode(root)
				default:
					t.Error("metadata closure dispatched SQL or a worker", request.Method, request.URL.Path)
					w.WriteHeader(500)
				}
			})
			verify := func(context.Context, *ExecutorClient) (DatabaseRestoreRuntime, error) {
				runtime := *op.RestoreRuntime
				if kind == "changed-package" {
					runtime.ExecutorSHA256 = Hash("different program")
				}
				return runtime, nil
			}
			reconcileDatabaseRestoreRecoveryUsing(t.Context(), s, ex, verify)
			got, e := s.DatabaseRestoreRecoveryControl(req.ID)
			if e != nil {
				t.Fatal(e)
			}
			success := kind == "normal" || kind == "lost-metadata-TCP" || kind == "no-work"
			if success {
				if got.State != "completed" || got.OriginalError != r.OriginalError || got.Observation.WorkerID != r.Observation.WorkerID || got.Completion.Status.State != "interrupted" || got.Completion.Status.WorkerState != "running" || kind != "no-work" && got.Completion.Result.RestoreCleanup.State != "completed" || kind == "no-work" && got.Completion.Result.RestoreNoWork == nil {
					t.Fatal("data completion invented worker success or lost original history", got)
				}
				reconcileDatabaseRestoreRecoveryUsing(t.Context(), s, ex, verify)
			} else if got.State != "interrupted" || got.Completion != nil {
				t.Fatal("unproved metadata closure was delivered", kind, got)
			}
			mu.Lock()
			n := posts
			mu.Unlock()
			want := 0
			if success || kind == "unconfirmed-metadata" {
				want = 1
			}
			if n != want || jobs != monthlySQLRows(t, s.DB, "SELECT rowid,* FROM mysql_jobs ORDER BY rowid") {
				t.Fatal("closure replayed SQL, changed task, or repeated a metadata request", kind, n, want)
			}
		})
	}
}

func TestDatabaseRestoreRecoveryInterruptedWorkerCleanupProjection(t *testing.T) {
	s, op, req, root := recoveryControlFixture(t)
	r, e := s.ReserveDatabaseRestoreRecovery(op.JobID, req, root, "admin")
	if e != nil {
		t.Fatal(e)
	}
	closed, result := controlCompletionFixture(op, req, "original_preserved")
	closed.State, closed.WorkerState = "interrupted", "running"
	r, e = s.CompleteDatabaseRestoreRecovery(r, closed, result)
	if e != nil {
		t.Fatal(e)
	}
	view := projectDatabaseRestoreRecoveryDeliveredCleanup(op, closed, []DatabaseRestoreRecoveryControl{r})
	if view.Recovery.CleanupState != "completed" || view.State != "interrupted" || view.WorkerState != "running" || r.Completion.Status != closed || closed.Recovery.CleanupState != "pending" {
		t.Fatal("display rewrote interrupted work or kept stale cleanup", view)
	}
}
