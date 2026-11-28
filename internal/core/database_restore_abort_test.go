package core

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func TestDatabaseRestoreUnacceptedAbortReconcilesOriginalWithoutSQLResubmit(t *testing.T) {
	for _, kind := range []string{"missing", "cancel-reply-lost", "pending-cancel", "accepted-running", "damaged-get", "bare-cancel-success", "foreign-proof", "cancel-not-yet-closed"} {
		t.Run(kind, func(t *testing.T) {
			s, op := cleanupStoreFixture(t)
			if e := s.FinishDatabase(op, DatabaseResult{State: "failed", DatabaseStatus: "needs_attention", Error: "original POST transport disconnected before durable confirmation"}); e != nil {
				t.Fatal(e)
			}
			var mu sync.Mutex
			gets, aborts, restorePosts := 0, 0, 0
			stored := kind == "pending-cancel" || kind == "accepted-running" || kind == "foreign-proof"
			result := DatabaseResult{State: "failed", DatabaseStatus: "needs_attention", Error: "original cancellation intent pending"}
			if kind == "accepted-running" {
				result = DatabaseResult{State: "running"}
			}
			if kind == "foreign-proof" {
				result = noWorkResultFixture(op)
				result.RestoreNoWork.OperationSHA256 = Hash("foreign original")
			}
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				switch {
				case r.Method == "GET" && r.URL.Path == "/v1/databases/jobs/"+op.JobID:
					gets++
					if kind == "damaged-get" {
						w.WriteHeader(409)
						_, _ = w.Write([]byte(`{"error":"damaged original"}`))
						return
					}
					if !stored {
						w.WriteHeader(404)
						_, _ = w.Write([]byte(`{"error":"missing original"}`))
						return
					}
					_ = json.NewEncoder(w).Encode(result)
				case r.Method == "POST" && r.URL.Path == "/v1/databases/restore-aborts/"+op.JobID:
					aborts++
					var in DatabaseOperation
					if json.NewDecoder(r.Body).Decode(&in) != nil || !reflect.DeepEqual(in, op) {
						t.Error("cancellation changed original ID/payload")
						w.WriteHeader(409)
						return
					}
					if kind == "bare-cancel-success" {
						_, _ = w.Write([]byte(`{}`))
						return
					}
					stored = true
					if kind == "cancel-not-yet-closed" {
						w.WriteHeader(500)
						return
					}
					result = noWorkResultFixture(op)
					if kind == "cancel-reply-lost" {
						conn, _, e := w.(http.Hijacker).Hijack()
						if e != nil {
							t.Error(e)
							return
						}
						_ = conn.Close()
						return
					}
					_ = json.NewEncoder(w).Encode(result)
				case r.Method == "POST" && r.URL.Path == "/v1/databases/jobs":
					restorePosts++
					w.WriteHeader(500)
				default:
					t.Error("unexpected protocol request", r.Method, r.URL.Path)
					w.WriteHeader(500)
				}
			}))
			defer ts.Close()
			ex := &ExecutorClient{Client: &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", strings.TrimPrefix(ts.URL, "http://"))
			}}}}
			reconcileDatabaseReplacementOnce(t.Context(), s, ex, op)
			d, e := s.Database(op.Database.ID)
			if e != nil {
				t.Fatal(e)
			}
			closed := kind == "missing" || kind == "cancel-reply-lost" || kind == "pending-cancel"
			if (d.Status == "ready") != closed || d.Revision != op.PreviousDatabase.Revision {
				t.Fatal("unproved cancellation changed original readiness/revision", d)
			}
			var savedError string
			if e = s.DB.QueryRow("SELECT error FROM mysql_jobs WHERE id=?", op.JobID).Scan(&savedError); e != nil {
				t.Fatal(e)
			}
			if !strings.Contains(savedError, "original POST transport disconnected") {
				t.Fatal("original transport failure was erased", savedError)
			}
			var receipts int
			_ = s.DB.QueryRow("SELECT count(*) FROM mysql_restore_no_work WHERE job_id=?", op.JobID).Scan(&receipts)
			if (receipts == 1) != closed {
				t.Fatal("proof ledger not atomic", receipts)
			}
			mu.Lock()
			if restorePosts != 0 || aborts > 1 || (kind == "damaged-get" || kind == "accepted-running" || kind == "foreign-proof") && aborts != 0 {
				t.Fatal("reconciler resubmitted executable restore", restorePosts, aborts)
			}
			mu.Unlock()
			if closed {
				reconcileDatabaseReplacementOnce(t.Context(), s, ex, op)
				var after string
				_ = s.DB.QueryRow("SELECT error FROM mysql_jobs WHERE id=?", op.JobID).Scan(&after)
				if after != savedError {
					t.Fatal("same original closure refreshed error")
				}
				mu.Lock()
				if aborts != 1 || gets != 3 {
					t.Fatal("closed original re-cancelled", aborts, gets)
				}
				mu.Unlock()
			}
		})
	}
}

func TestDatabaseRestoreAbortCannotBeUsedForLegacyOrUnboundOperation(t *testing.T) {
	s, request := restoreStoreFixture(t)
	_ = s
	for _, kind := range []string{"legacy", "missing-original", "other-action", "bad-id"} {
		t.Run(kind, func(t *testing.T) {
			op := request
			c := *request.Restore
			op.Restore = &c
			op.JobID = ID()
			op.PreviousDatabase = &request.Database
			c.Format = 2
			c.DisconnectInstanceClients = true
			c.LockInstanceAccounts = true
			switch kind {
			case "legacy":
				c.Format = 1
			case "missing-original":
				op.PreviousDatabase = nil
			case "other-action":
				op.Action = "overwrite_database"
			case "bad-id":
				op.JobID = "bad"
			}
			var result DatabaseResult
			if e := observeOrAbortUnacceptedDatabaseRestore(t.Context(), nil, op, &result); e == nil {
				t.Fatal("invalid original reached transport")
			}
		})
	}
}
