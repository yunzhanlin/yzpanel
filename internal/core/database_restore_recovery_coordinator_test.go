package core

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func recoveryCoordinatorClient(t *testing.T, h http.HandlerFunc) *ExecutorClient {
	t.Helper()
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return &ExecutorClient{Client: &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, strings.TrimPrefix(ts.URL, "http://"))
	}}}}
}

func TestDatabaseRestoreRecoveryCoordinatorOriginalRequestAndLostTCP(t *testing.T) {
	for _, kind := range []string{"normal", "lost-post-TCP", "lost-post-and-read", "bare-post", "existing-running", "request-409", "foreign-request", "observed-then-missing", "changed-package", "missing-capability"} {
		t.Run(kind, func(t *testing.T) {
			s, op, req, root := recoveryControlFixture(t)
			control, e := s.ReserveDatabaseRestoreRecovery(op.JobID, req, root, "admin")
			if e != nil {
				t.Fatal(e)
			}
			before := monthlySQLRows(t, s.DB, "SELECT rowid,* FROM mysql_jobs ORDER BY rowid")
			root.Recovery.State, root.Recovery.OriginalState = "prepared", "failed"
			own := controlWorkingStatus(op, req, "running")
			if kind == "observed-then-missing" {
				control, e = s.ObserveDatabaseRestoreRecovery(control, own)
				if e != nil {
					t.Fatal(e)
				}
			}
			var mu sync.Mutex
			writes, capChecks, requestReads := 0, 0, 0
			stored := kind == "existing-running" || kind == "foreign-request"
			var trace []string
			ex := recoveryCoordinatorClient(t, func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				trace = append(trace, r.Method+" "+r.URL.Path)
				switch {
				case r.Method == "GET" && r.URL.Path == "/v1/databases/jobs/"+op.JobID+"/restore-recovery/requests/"+req.ID:
					requestReads++
					if kind == "request-409" || kind == "lost-post-and-read" && writes > 0 {
						w.WriteHeader(409)
						_, _ = w.Write([]byte(`{"error":"unknown original"}`))
						return
					}
					if !stored {
						w.WriteHeader(404)
						_, _ = w.Write([]byte(`{"error":"missing"}`))
						return
					}
					out := own
					if kind == "foreign-request" {
						out.RequestID = ID()
					}
					_ = json.NewEncoder(w).Encode(out)
				case r.Method == "GET" && r.URL.Path == "/v1/databases/jobs/"+op.JobID+"/restore-recovery":
					_ = json.NewEncoder(w).Encode(root)
				case r.Method == "POST" && r.URL.Path == "/v1/databases/jobs/"+op.JobID+"/restore-recovery":
					writes++
					var got DatabaseRestoreRecoveryRequest
					if json.NewDecoder(r.Body).Decode(&got) != nil || got != req {
						t.Error("changed original request", got)
					}
					if row, err := s.DatabaseRestoreRecoveryControl(req.ID); err != nil || row.ID != req.ID {
						t.Error("Root write before durable Core intention", err)
					}
					if kind == "bare-post" {
						_, _ = w.Write([]byte(`{}`))
						return
					}
					stored = true
					if strings.HasPrefix(kind, "lost-post") {
						conn, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						_ = conn.Close()
						return
					}
					_ = json.NewEncoder(w).Encode(own)
				default:
					t.Error("unexpected SQL/control call", r.Method, r.URL.Path)
					w.WriteHeader(500)
				}
			})
			verify := func(context.Context, *ExecutorClient) (DatabaseRestoreRuntime, error) {
				capChecks++
				v := *op.RestoreRuntime
				if kind == "changed-package" {
					v.CoreSHA256 = Hash("different Core")
				}
				if kind == "missing-capability" {
					return v, errors.New("old installation")
				}
				return v, nil
			}
			reconcileDatabaseRestoreRecoveryUsing(t.Context(), s, ex, verify)
			loaded, e := s.DatabaseRestoreRecoveryControl(req.ID)
			if e != nil {
				t.Fatal(e)
			}
			mu.Lock()
			wantWrite := kind == "normal" || strings.HasPrefix(kind, "lost-post") || kind == "bare-post"
			if (writes == 1) != wantWrite || !strings.HasSuffix(trace[0], "/requests/"+req.ID) {
				t.Fatal("not exact GET-before-single-POST", trace)
			}
			wantOwn := kind == "normal" || kind == "lost-post-TCP" || kind == "existing-running" || kind == "observed-then-missing"
			if (loaded.Observation != nil) != wantOwn || loaded.State != "pending" {
				t.Fatal("bare/foreign/lost response became confirmed observation", loaded)
			}
			previousWrites := writes
			mu.Unlock()
			if kind == "lost-post-and-read" || kind == "lost-post-TCP" || kind == "existing-running" || kind == "observed-then-missing" || kind == "request-409" {
				reconcileDatabaseRestoreRecoveryUsing(t.Context(), s, ex, verify)
				mu.Lock()
				if writes != previousWrites {
					t.Fatal("unconfirmed/existing work was resubmitted", trace)
				}
				mu.Unlock()
			}
			if before != monthlySQLRows(t, s.DB, "SELECT rowid,* FROM mysql_jobs ORDER BY rowid") {
				t.Fatal("control observation requeued SQL or changed first error")
			}
			if kind == "existing-running" && capChecks != 0 || requestReads == 0 {
				t.Fatal("read-only existing work required mutation capability")
			}
		})
	}
}

func TestDatabaseRestoreRecoveryInterruptedHistoryFencesUntilEveryDelivery(t *testing.T) {
	s, op, req, root := recoveryControlFixture(t)
	old, e := s.ReserveDatabaseRestoreRecovery(op.JobID, req, root, "admin")
	if e != nil {
		t.Fatal(e)
	}
	stopped := controlWorkingStatus(op, req, "interrupted")
	old, e = s.ObserveDatabaseRestoreRecovery(old, stopped)
	if e != nil {
		t.Fatal(e)
	}
	resume := req
	resume.ID, resume.AfterWorker = ID(), stopped.WorkerID
	latest, e := s.ReserveDatabaseRestoreRecovery(op.JobID, resume, stopped, "admin")
	if e != nil {
		t.Fatal(e)
	}
	closed, result := controlCompletionFixture(op, resume, "no-work")
	if _, e = s.CompleteDatabaseRestoreRecovery(latest, closed, result); e != nil {
		t.Fatal(e)
	}
	other := DatabaseOperation{Action: "backup_database", Server: op.Server, Database: *op.PreviousDatabase}
	if _, e = s.QueueDatabase(other, "new SQL before historical control delivered", "admin"); e == nil || !strings.Contains(e.Error(), "恢复控制") {
		t.Fatal("old interrupted history no longer fenced after latest delivery", e)
	}
	if pinned, err := s.BackupArtifactPinned("database", op.Backup.ID); err != nil || !pinned {
		t.Fatal("old interrupted control lost archive retention", err)
	}
	oldObservation := *old.Observation
	posts := 0
	ex := recoveryCoordinatorClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" {
			posts++
			w.WriteHeader(500)
			return
		}
		switch r.URL.Path {
		case "/v1/databases/jobs/" + op.JobID + "/restore-recovery/requests/" + req.ID:
			_ = json.NewEncoder(w).Encode(stopped)
		case "/v1/databases/jobs/" + op.JobID + "/restore-recovery":
			_ = json.NewEncoder(w).Encode(closed)
		case "/v1/databases/jobs/" + op.JobID:
			_ = json.NewEncoder(w).Encode(result)
		default:
			t.Error("unexpected request", r.URL.Path)
			w.WriteHeader(500)
		}
	})
	reconcileDatabaseRestoreRecoveryUsing(t.Context(), s, ex, nil) // Delivery is read-only even if installed capability changed.
	all, e := s.databaseRestoreRecoveryControls(op.JobID)
	if e != nil || len(all) != 2 || all[0].State != "completed" || all[1].State != "completed" || !reflect.DeepEqual(*all[0].Observation, oldObservation) || posts != 0 {
		t.Fatal("old observation rewritten or control not delivered", all, e, posts)
	}
	if _, e = s.QueueDatabase(other, "new SQL after every original delivery", "admin"); e != nil {
		t.Fatal("fully delivered instance remained artificially fenced", e)
	}
}

func TestDatabaseRestoreRecoveryCoordinatorMissingAdmissionUsesOnlyAbort(t *testing.T) {
	for _, kind := range []string{"not-admitted", "abort-TCP-lost", "abort-bare", "capability-refused", "damaged-original"} {
		t.Run(kind, func(t *testing.T) {
			s, op, req, root := recoveryControlFixture(t)
			if _, e := s.ReserveDatabaseRestoreRecovery(op.JobID, req, root, "admin"); e != nil {
				t.Fatal(e)
			}
			stored, aborts, recoveryWrites := false, 0, 0
			ex := recoveryCoordinatorClient(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == "GET" && strings.Contains(r.URL.Path, "/requests/"):
					w.WriteHeader(404)
					_, _ = w.Write([]byte(`{}`))
				case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/restore-recovery"):
					if !stored {
						w.WriteHeader(409)
						_, _ = w.Write([]byte(`{}`))
						return
					}
					v, _ := controlCompletionFixture(op, req, "no-work")
					v.RequestID, v.WorkerID, v.LatestWorkerID, v.WorkerState = "", "", "", ""
					_ = json.NewEncoder(w).Encode(v)
				case r.Method == "GET" && r.URL.Path == "/v1/databases/jobs/"+op.JobID:
					if kind == "damaged-original" {
						w.WriteHeader(409)
						_, _ = w.Write([]byte(`{}`))
						return
					}
					if !stored {
						w.WriteHeader(404)
						_, _ = w.Write([]byte(`{}`))
						return
					}
					_ = json.NewEncoder(w).Encode(noWorkResultFixture(op))
				case r.Method == "POST" && r.URL.Path == "/v1/databases/restore-aborts/"+op.JobID:
					aborts++
					var got DatabaseOperation
					if json.NewDecoder(r.Body).Decode(&got) != nil || !reflect.DeepEqual(got, op) {
						t.Error("abort changed original operation")
					}
					if kind == "abort-bare" {
						_, _ = w.Write([]byte(`{}`))
						return
					}
					stored = true
					if kind == "abort-TCP-lost" {
						conn, _, e := w.(http.Hijacker).Hijack()
						if e != nil {
							t.Error(e)
							return
						}
						_ = conn.Close()
						return
					}
					_ = json.NewEncoder(w).Encode(noWorkResultFixture(op))
				default:
					if r.Method == "POST" {
						recoveryWrites++
					}
					t.Error("unexpected executable request", r.Method, r.URL.Path)
					w.WriteHeader(500)
				}
			})
			verify := func(context.Context, *ExecutorClient) (DatabaseRestoreRuntime, error) {
				if kind == "capability-refused" {
					return DatabaseRestoreRuntime{}, errors.New("missing")
				}
				return *op.RestoreRuntime, nil
			}
			reconcileDatabaseRestoreRecoveryUsing(t.Context(), s, ex, verify)
			control, e := s.DatabaseRestoreRecoveryControl(req.ID)
			closed := kind == "not-admitted" || kind == "abort-TCP-lost"
			if e != nil || (control.State == "completed") != closed || recoveryWrites != 0 || aborts > 1 || (kind == "capability-refused" || kind == "damaged-original") && aborts != 0 {
				t.Fatal(kind, control, e, aborts, recoveryWrites)
			}
			d, _ := s.Database(op.Database.ID)
			if d.Revision != op.PreviousDatabase.Revision || (d.Status == "ready") != closed {
				t.Fatal("missing admission changed revision or readiness without closure", d)
			}
		})
	}
}

func TestDatabaseRestoreRecoveryCoordinatorExplicitResumeAndClosureValidation(t *testing.T) {
	for _, kind := range []string{"resume", "latest-running", "foreign-typed-result", "bare-worker-success", "cleanup-still-pending"} {
		t.Run(kind, func(t *testing.T) {
			s, op, req, root := recoveryControlFixture(t)
			old, e := s.ReserveDatabaseRestoreRecovery(op.JobID, req, root, "admin")
			if e != nil {
				t.Fatal(e)
			}
			stopped := controlWorkingStatus(op, req, "interrupted")
			if _, e = s.ObserveDatabaseRestoreRecovery(old, stopped); e != nil {
				t.Fatal(e)
			}
			resume := req
			resume.ID, resume.AfterWorker = ID(), stopped.WorkerID
			if _, e = s.ReserveDatabaseRestoreRecovery(op.JobID, resume, stopped, "admin"); e != nil {
				t.Fatal(e)
			}
			current := stopped
			closed, result := controlCompletionFixture(op, resume, "committed")
			if kind == "cleanup-still-pending" {
				closed, result = controlCompletionFixture(op, resume, "pending-cleanup")
			}
			if strings.Contains(kind, "typed") {
				result.RestoreCleanup.DataBinding = ""
			}
			if kind == "foreign-typed-result" || kind == "cleanup-still-pending" {
				current = closed
			}
			if kind == "bare-worker-success" {
				current = closed
				current.Recovery = stopped.Recovery
			}
			if kind == "latest-running" {
				current.State, current.Quiescent, current.WorkerState, current.WorkerErrorSHA = "running", false, "running", ""
			}
			posts := 0
			var stored bool
			ex := recoveryCoordinatorClient(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/requests/"+req.ID):
					_ = json.NewEncoder(w).Encode(stopped)
				case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/requests/"+resume.ID):
					if !stored {
						w.WriteHeader(404)
						_, _ = w.Write([]byte(`{}`))
						return
					}
					_ = json.NewEncoder(w).Encode(controlWorkingStatus(op, resume, "running"))
				case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/restore-recovery"):
					_ = json.NewEncoder(w).Encode(current)
				case r.Method == "GET" && r.URL.Path == "/v1/databases/jobs/"+op.JobID:
					_ = json.NewEncoder(w).Encode(result)
				case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/restore-recovery"):
					posts++
					stored = true
					var got DatabaseRestoreRecoveryRequest
					if json.NewDecoder(r.Body).Decode(&got) != nil || got != resume {
						t.Error("automatic/foreign resume", got)
					}
					_, _ = w.Write([]byte(`{}`))
				default:
					t.Error("unexpected", r.Method, r.URL.Path)
					w.WriteHeader(500)
				}
			})
			reconcileDatabaseRestoreRecoveryUsing(t.Context(), s, ex, func(context.Context, *ExecutorClient) (DatabaseRestoreRuntime, error) { return *op.RestoreRuntime, nil })
			if (posts == 1) != (kind == "resume") {
				t.Fatal("resume condition bypass", posts)
			}
			all, e := s.databaseRestoreRecoveryControls(op.JobID)
			if e != nil {
				t.Fatal(e)
			}
			d, _ := s.Database(op.Database.ID)
			if kind == "cleanup-still-pending" {
				if all[0].State != "completed" || all[1].State != "completed" || d.Status != "cleanup_pending" || d.Revision != op.Database.Revision {
					t.Fatal("data committed confused with administrator cleanup", all, d)
				}
			} else if d.Status != "needs_attention" || all[1].State == "completed" {
				t.Fatal("unproved completion released database", all, d)
			}
		})
	}
}

func TestDatabaseRestoreRecoveryCoordinatorFirstMarkerIsNotSQLAdmission(t *testing.T) {
	for _, kind := range []string{"failed-original", "running-original", "unknown-original", "foreign-normal-result", "runtime-mismatch"} {
		t.Run(kind, func(t *testing.T) {
			s, op, req, root := recoveryControlFixture(t)
			if _, e := s.ReserveDatabaseRestoreRecovery(op.JobID, req, root, "admin"); e != nil {
				t.Fatal(e)
			}
			original := DatabaseResult{State: "failed", DatabaseStatus: "needs_attention", Error: "real original producer stopped"}
			if kind == "running-original" {
				original = DatabaseResult{State: "running"}
			}
			if kind == "unknown-original" {
				original = DatabaseResult{State: "unknown"}
			}
			if kind == "foreign-normal-result" {
				original = noWorkResultFixture(op)
				original.RestoreNoWork.OperationSHA256 = Hash("foreign")
			}
			posted, aborts := 0, 0
			stored := false
			ex := recoveryCoordinatorClient(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.Method == "GET" && strings.Contains(r.URL.Path, "/requests/"):
					if !stored {
						w.WriteHeader(404)
						_, _ = w.Write([]byte(`{}`))
						return
					}
					_ = json.NewEncoder(w).Encode(controlWorkingStatus(op, req, "running"))
				case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/restore-recovery"):
					_ = json.NewEncoder(w).Encode(root)
				case r.Method == "GET" && r.URL.Path == "/v1/databases/jobs/"+op.JobID:
					_ = json.NewEncoder(w).Encode(original)
				case r.Method == "POST" && strings.HasSuffix(r.URL.Path, "/restore-recovery"):
					posted++
					stored = true
					var got DatabaseRestoreRecoveryRequest
					if json.NewDecoder(r.Body).Decode(&got) != nil || got != req {
						t.Error("first marker changed original intent")
					}
					_, _ = w.Write([]byte(`{}`))
				case r.Method == "POST" && strings.Contains(r.URL.Path, "restore-aborts"):
					aborts++
					w.WriteHeader(409)
					_, _ = w.Write([]byte(`{}`))
				default:
					t.Error("unexpected", r.Method, r.URL.Path)
					w.WriteHeader(500)
				}
			})
			reconcileDatabaseRestoreRecoveryUsing(t.Context(), s, ex, func(context.Context, *ExecutorClient) (DatabaseRestoreRuntime, error) {
				v := *op.RestoreRuntime
				if kind == "runtime-mismatch" {
					v.CoreSHA256 = Hash("mixed")
				}
				return v, nil
			})
			if (posted == 1) != (kind == "failed-original") || aborts != 0 {
				t.Fatal("absent recovery marker mistaken for absent SQL admission", kind, posted, aborts)
			}
			control, e := s.DatabaseRestoreRecoveryControl(req.ID)
			if e != nil || (control.Observation != nil) != (kind == "failed-original") {
				t.Fatal(control, e)
			}
		})
	}
}
