package core

import (
	"database/sql"
	"path/filepath"
	"testing"
)

func TestIntrusionBoundDispatchPreservesOriginalPayloadHashAndRestart(t *testing.T) {
	s, _, _ := wafTaskTestServer(t)
	u := wafArchivePendingIdentity(t, s, "waf-admin")
	id, err := s.queueIntrusionRequest("configure", map[string]any{"max_retry": 5, "find_time_minutes": 10, "ban_time_minutes": 60}, ID(), u)
	if err != nil {
		t.Fatal(err)
	}
	j, err := s.NextRuntimeJob()
	if err != nil || j.ID != id {
		t.Fatal(j, err)
	}
	original := j.Payload
	if err = s.markIntrusionDispatch(&j); err != nil {
		t.Fatal(err)
	}
	if j.Payload != original {
		t.Fatal("dispatch changed caller's immutable original")
	}
	var payload, digest string
	if err = s.DB.QueryRow(`SELECT j.payload,r.payload_sha256 FROM runtime_jobs j JOIN intrusion_requests r ON r.job_id=j.id WHERE j.id=?`, id).Scan(&payload, &digest); err != nil || payload != original || digest != Hash(original) {
		t.Fatal("original request changed", err)
	}
	page, err := s.readIntrusionRequests(u.ID, "")
	if err != nil || len(page.Entries) != 1 {
		t.Fatal("dispatched original became unreadable", err)
	}
	if err = s.markIntrusionDispatch(&j); err == nil {
		t.Fatal("same original dispatched twice")
	}
	var seq int
	var name, file string
	if err = s.DB.QueryRow(`PRAGMA database_list`).Scan(&seq, &name, &file); err != nil || !filepath.IsAbs(file) {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	reopened := &Store{DB: db}
	state, bound, err := reopened.intrusionBoundDispatchState(j)
	if err != nil || !bound || state != "sent" {
		t.Fatal("restart rearmed dispatch", state, bound, err)
	}
	if err = reopened.markIntrusionDispatch(&j); err == nil {
		t.Fatal("restart dispatched the original again")
	}
}
