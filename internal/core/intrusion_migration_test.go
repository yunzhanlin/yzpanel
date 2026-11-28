package core

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestIntrusionMigrationQueueRetainsReleaseGate(t *testing.T) {
	s := testStore(t)
	for _, settings := range []map[string]any{nil, {"max_retry": 5}, {"confirm": true}} {
		if _, err := s.QueueSoftwareAction("intrusion-prevention", "migrate", settings, "migration-gated", "tester"); err == nil {
			t.Fatal("unqualified migration queued")
		}
	}
	if _, err := s.QueueSoftwareAction("nginx-waf", "migrate", nil, "wrong-target", "tester"); err == nil {
		t.Fatal("migration accepted for another software")
	}
	var count int
	if err := s.DB.QueryRow("SELECT count(*) FROM runtime_jobs").Scan(&count); err != nil || count != 0 {
		t.Fatal(count, err)
	}
	if CheckIntrusionMigrationRelease() == nil {
		t.Fatal("migration release qualified before installed acceptance")
	}
}

func TestIntrusionMigrationWorkerLosesReplyAndReclaimsSameJob(t *testing.T) {
	s := testStore(t)
	// Private queue fixture exercises the worker independently of the closed
	// release gate. It is not evidence of a successful public migration enqueue.
	id := ID()
	payload := softwareActionPayload{Settings: nil, Version: IntrusionAppVersion, IntrusionDispatch: "prepared"}
	raw, _ := json.Marshal(payload)
	if _, err := s.DB.Exec("INSERT INTO runtime_jobs(id,target_id,kind,state,payload,idempotency_key,created_at,updated_at) VALUES(?,?,'software_migrate','queued',?,?,?,?)", id, "intrusion-prevention", string(raw), "private-migration-worker", Now(), Now()); err != nil {
		t.Fatal(err)
	}
	j, err := s.nextRuntimeControlJob()
	if err != nil || j.ID != id {
		t.Fatal(j, err)
	}
	var posts atomic.Int32
	e := registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && r.URL.Path == "/v1/software/intrusion-prevention/jobs/"+id:
			if posts.Load() == 0 {
				w.WriteHeader(404)
				json.NewEncoder(w).Encode(IntrusionJobReceipt{JobID: id, State: "absent"})
				return
			}
			json.NewEncoder(w).Encode(IntrusionJobReceipt{JobID: id, Action: "backend-migration", State: "pending", PlanSHA256: strings.Repeat("a", 64)})
		case r.Method == "POST" && r.URL.Path == "/v1/software/intrusion-prevention/migrate":
			var in struct {
				JobID    string         `json:"job_id"`
				Version  string         `json:"version"`
				Settings map[string]any `json:"settings"`
			}
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.JobID != id || in.Version != IntrusionAppVersion || len(in.Settings) != 0 {
				t.Error(in, err)
			}
			var dispatch string
			if err := s.DB.QueryRow("SELECT json_extract(payload,'$.intrusion_dispatch') FROM runtime_jobs WHERE id=?", id).Scan(&dispatch); err != nil || dispatch != "sent" {
				t.Error(dispatch, err)
			}
			posts.Add(1)
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			conn.Close()
		default:
			t.Error(r.Method, r.URL.Path)
			http.Error(w, "unexpected", 500)
		}
	})
	runRuntimeJob(context.Background(), s, e, j)
	var state, detail string
	if err = s.DB.QueryRow("SELECT state,error FROM runtime_jobs WHERE id=?", id).Scan(&state, &detail); err != nil || state != "needs_attention" || posts.Load() != 1 || !strings.Contains(detail, "尚未闭合") {
		t.Fatal(state, detail, posts.Load(), err)
	}
	// Explicitly reclaim this same private row to model a restarted worker.
	if _, err = s.DB.Exec("UPDATE runtime_jobs SET state='queued' WHERE id=?", id); err != nil {
		t.Fatal(err)
	}
	j, err = s.nextRuntimeControlJob()
	if err != nil || j.ID != id {
		t.Fatal(j, err)
	}
	runRuntimeJob(context.Background(), s, e, j)
	if err = s.DB.QueryRow("SELECT state FROM runtime_jobs WHERE id=?", id).Scan(&state); err != nil || state != "needs_attention" || posts.Load() != 1 {
		t.Fatal(state, posts.Load(), err)
	}
}

func TestIntrusionMigrationEarlyRefusalIsFailedAndCannotInstall(t *testing.T) {
	for _, action := range []string{"migrate", "install"} {
		t.Run(action, func(t *testing.T) {
			s := testStore(t)
			id := ID()
			payload := softwareActionPayload{Version: IntrusionAppVersion, IntrusionDispatch: "sent"}
			raw, _ := json.Marshal(payload)
			if _, err := s.DB.Exec("INSERT INTO runtime_jobs(id,target_id,kind,state,payload,idempotency_key,created_at,updated_at) VALUES(?,? ,?,'queued',?,?,?,?)", id, "intrusion-prevention", "software_"+action, string(raw), "private-early", Now(), Now()); err != nil {
				t.Fatal(err)
			}
			j, err := s.nextRuntimeControlJob()
			if err != nil {
				t.Fatal(err)
			}
			posts := 0
			e := registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" {
					posts++
					t.Error("repeated an operation")
					http.Error(w, "unexpected", 500)
					return
				}
				json.NewEncoder(w).Encode(IntrusionJobReceipt{JobID: id, Action: "backend-migration", State: "not_started", PlanSHA256: strings.Repeat("a", 64)})
			})
			runRuntimeJob(context.Background(), s, e, j)
			var state string
			if err = s.DB.QueryRow("SELECT state FROM runtime_jobs WHERE id=?", id).Scan(&state); err != nil {
				t.Fatal(err)
			}
			want := "failed"
			if action == "install" {
				want = "needs_attention"
			}
			if state != want || posts != 0 {
				t.Fatal(state, want, posts)
			}
		})
	}
}
