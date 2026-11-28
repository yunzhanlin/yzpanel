//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"local/panel/internal/core"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMySQLWholeRecoveryRoutesBoundedRequests(t *testing.T) {
	var starts, reads int
	m := http.NewServeMux()
	id := core.ID()
	req := MySQLWholeRecoveryRequest{ID: core.ID(), OperationSHA: core.Hash("original operation")}
	raw, _ := json.Marshal(req)
	mysqlWholeRecoveryRoutesUsing(m, func(_ context.Context, job string, got MySQLWholeRecoveryRequest) (MySQLWholeRecoveryWorkStatus, error) {
		starts++
		if job != id || got != req {
			t.Fatal("request changed at Root boundary")
		}
		return MySQLWholeRecoveryWorkStatus{State: "dispatch_unconfirmed", RequestID: got.ID}, nil
	}, func(_ context.Context, job string) (MySQLWholeRecoveryWorkStatus, error) {
		reads++
		if job != id {
			t.Fatal("GET changed original job")
		}
		return MySQLWholeRecoveryWorkStatus{State: "running"}, nil
	}, func(context.Context, string, string) (MySQLWholeRecoveryWorkStatus, error) {
		return MySQLWholeRecoveryWorkStatus{}, os.ErrNotExist
	})
	path := "/v1/databases/jobs/" + id + "/restore-recovery"
	for _, tc := range []struct{ name, method, path, body string }{
		{"unknown_program", "POST", path, strings.TrimSuffix(string(raw), "}") + `,"program":"/tmp/other"}`},
		{"large_body", "POST", path, string(raw) + strings.Repeat(" ", 4096)},
		{"additional_object", "POST", path, string(raw) + `{}`},
		{"empty_identity", "POST", path, `{}`},
		{"invalid_after", "POST", path, strings.TrimSuffix(string(raw), "}") + `,"after_worker":"../worker"}`},
		{"query_control", "POST", path + "?resume=true", string(raw)},
		{"invalid_job", "POST", "/v1/databases/jobs/not-a-job/restore-recovery", string(raw)},
		{"GET_body", "GET", path, `{}`},
		{"GET_query", "GET", path + "?start=1", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			m.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body)))
			if w.Code != 400 || starts != 0 || reads != 0 {
				t.Fatal("invalid request reached mutation/inspection callback", w.Code, starts, reads)
			}
		})
	}
	w := httptest.NewRecorder()
	m.ServeHTTP(w, httptest.NewRequest("POST", path, strings.NewReader(string(raw))))
	if w.Code != 202 || starts != 1 || reads != 0 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal(w.Code, starts, reads)
	}
	w = httptest.NewRecorder()
	m.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
	if w.Code != 200 || starts != 1 || reads != 1 {
		t.Fatal("GET mutated or POST lost original identity", w.Code, starts, reads)
	}
}

// A real TCP reply is discarded AFTER durable private fixture submission.
// This tests the new Root HTTP contract with fixed package-private observers;
// it is not an installed worker, Core/offline test or native SQL recovery.
func TestMySQLWholeRecoveryRootLostTCPReplyKeepsOriginalWorker(t *testing.T) {
	_, j, base := wholeWorkFixture(t)
	req := wholeWorkRequest(j, "")
	raw, _ := json.Marshal(req)
	var submitted, posts atomic.Int32
	committed, returnReply, firstFinished := make(chan struct{}), make(chan struct{}), make(chan struct{})
	m := http.NewServeMux()
	mysqlWholeRecoveryRoutesUsing(m, func(ctx context.Context, id string, got MySQLWholeRecoveryRequest) (MySQLWholeRecoveryWorkStatus, error) {
		s, e := startMySQLWholeRecoveryWorkerAt(ctx, base, j, got, func(context.Context) error { return nil }, wholeWorkStopped, func(context.Context, mysqlWholeRecoveryController, mysqlWholeRecoveryAttempt) error {
			submitted.Add(1)
			return nil
		})
		if posts.Add(1) == 1 {
			close(committed)
			<-returnReply
			defer close(firstFinished)
		}
		return s, e
	}, func(ctx context.Context, id string) (MySQLWholeRecoveryWorkStatus, error) {
		return inspectMySQLWholeRecoveryWorkerAt(ctx, base, j, wholeWorkStopped)
	}, func(ctx context.Context, id, request string) (MySQLWholeRecoveryWorkStatus, error) {
		return inspectMySQLWholeRecoveryRequestAt(ctx, base, j, request, wholeWorkStopped)
	})
	server := httptest.NewServer(m)
	defer server.Close()
	conn, e := net.DialTimeout("tcp", server.Listener.Addr().String(), time.Second)
	if e != nil {
		t.Fatal(e)
	}
	path := "/v1/databases/jobs/" + j.Operation.JobID + "/restore-recovery"
	_, e = fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: owned-source-test\r\nContent-Length: %d\r\nContent-Type: application/json\r\n\r\n%s", path, len(raw), raw)
	if e != nil {
		conn.Close()
		close(returnReply)
		t.Fatal(e)
	}
	select {
	case <-committed:
	case <-time.After(5 * time.Second):
		conn.Close()
		close(returnReply)
		t.Fatal("original submit did not complete")
	}
	before, e := os.ReadFile(filepath.Join(base, j.Operation.JobID+".controller.json"))
	if e != nil {
		t.Fatal(e)
	}
	conn.Close() // Actual response loss; do not submit again under a new ID.
	close(returnReply)
	<-firstFinished
	response, e := server.Client().Post(server.URL+path, "application/json", strings.NewReader(string(raw)))
	if e != nil {
		t.Fatal(e)
	}
	defer response.Body.Close()
	var got MySQLWholeRecoveryWorkStatus
	if response.StatusCode != 202 || json.NewDecoder(response.Body).Decode(&got) != nil || !core.ValidID(got.WorkerID) || submitted.Load() != 1 {
		t.Fatal("lost reply caused a new submission", response.StatusCode, got, submitted.Load())
	}
	read, e := server.Client().Get(server.URL + path)
	if e != nil {
		t.Fatal(e)
	}
	defer read.Body.Close()
	var status MySQLWholeRecoveryWorkStatus
	if read.StatusCode != 200 || json.NewDecoder(read.Body).Decode(&status) != nil || status.WorkerID != got.WorkerID || status.RequestID != req.ID || status.State != "dispatch_unconfirmed" {
		t.Fatal("GET did not observe the same original worker", status)
	}
	_, _ = io.Copy(io.Discard, read.Body)
	after, _ := os.ReadFile(filepath.Join(base, j.Operation.JobID+".controller.json"))
	if string(before) != string(after) || submitted.Load() != 1 || posts.Load() != 2 {
		t.Fatal("original worker history changed or another submit ran")
	}
}
