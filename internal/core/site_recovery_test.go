package core

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func recoveryJob(t *testing.T) (*Store, Job, ApplyRequest) {
	t.Helper()
	s, j, _ := pendingSiteApply(t)
	if err := s.Finish(j, "running", "", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.QueueSiteAction(j.SiteID, "disable_site", "admin"); err != nil {
		t.Fatal(err)
	}
	j, err := s.NextJob()
	if err != nil {
		t.Fatal(err)
	}
	site, _ := s.Site(j.SiteID)
	in, err := s.freezeSiteApply(j, ApplyRequest{JobID: j.ID, Site: site, Sites: []Site{site}, Enabled: false})
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(j, "needs_attention", "unknown external configuration", nil); err != nil {
		t.Fatal(err)
	}
	j, err = s.Job(j.ID)
	if err != nil {
		t.Fatal(err)
	}
	return s, j, in
}

func TestSiteRecoveryDurableIntentCASAndRetryRotation(t *testing.T) {
	s, j, in := recoveryJob(t)
	if err := s.Retry(j.ID, "admin"); err == nil {
		t.Fatal("retry erased unresolved transaction")
	}
	queued, err := s.QueueSiteRecovery(j, "admin")
	if err != nil {
		t.Fatal(err)
	}
	token := siteRecoveryToken(queued.Payload)
	if token == "" {
		t.Fatal("missing recovery intent")
	}
	duplicate, err := s.QueueSiteRecovery(j, "admin")
	if err != nil || siteRecoveryToken(duplicate.Payload) != token {
		t.Fatal("duplicate recovery changed token", err)
	}
	claimed, err := s.NextJob()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Recover(); err != nil {
		t.Fatal(err)
	}
	claimed, err = s.NextJob()
	if err != nil || siteRecoveryToken(claimed.Payload) != token {
		t.Fatal("restart lost recovery intent", err)
	}
	frozen, _ := s.frozenSiteApply(j.ID)
	if frozen.AttemptID != in.AttemptID || frozen.Enabled != in.Enabled {
		t.Fatal("recovery regenerated website request")
	}
	if err = s.Finish(claimed, "needs_attention", "still external change", nil); err != nil {
		t.Fatal(err)
	}
	current, _ := s.Job(j.ID)
	if current.RecoveryRequested || siteRecoveryToken(current.Payload) != "" {
		t.Fatal("terminal marker retained")
	}
	if _, err = s.QueueSiteRecovery(j, "admin"); err == nil {
		t.Fatal("stale job admitted")
	}
	queued, err = s.QueueSiteRecovery(current, "admin")
	if err != nil || siteRecoveryToken(queued.Payload) == token {
		t.Fatal("new explicit recovery reused terminal token", err)
	}
	claimed, _ = s.NextJob()
	if err = s.Finish(claimed, "running", "restored old state", nil); err != nil {
		t.Fatal(err)
	}
	if err = s.Retry(j.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	claimed, _ = s.NextJob()
	fresh, err := s.freezeSiteApply(claimed, in)
	if err != nil || fresh.AttemptID == in.AttemptID {
		t.Fatal("explicit retry did not rotate attempt", err)
	}
}

func TestSiteRecoveryRejectsChangedRevisionAndConcurrentSiteTask(t *testing.T) {
	for _, conflict := range []string{"revision", "task"} {
		t.Run(conflict, func(t *testing.T) {
			s, j, _ := recoveryJob(t)
			if conflict == "revision" {
				_, _ = s.DB.Exec(`UPDATE sites SET settings_revision=settings_revision+1 WHERE id=?`, j.SiteID)
			} else {
				_, err := s.DB.Exec(`INSERT INTO jobs(id,site_id,kind,state,payload,created_at,updated_at,steps) VALUES(?,?,'disable_site','queued','{}',?,?,'[]')`, ID(), j.SiteID, Now(), Now())
				if err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.QueueSiteRecovery(j, "admin"); err == nil {
				t.Fatal("conflict overwritten")
			}
			current, _ := s.Job(j.ID)
			if current.Payload != j.Payload || current.State != j.State {
				t.Fatal("failed admission changed original task")
			}
		})
	}
}

func TestSiteRecoveryLostACKAndCoreRestartObserveSameRecovery(t *testing.T) {
	s, j, in := recoveryJob(t)
	queued, err := s.QueueSiteRecovery(j, "admin")
	if err != nil {
		t.Fatal(err)
	}
	token := siteRecoveryToken(queued.Payload)
	accepted, posts := false, 0
	done := false
	ex := &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		v := SiteApplyOperation{ID: in.AttemptID, JobID: j.ID, SiteID: j.SiteID, State: "needs_attention", CanRecover: true}
		if r.Method == "POST" {
			posts++
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body["job_id"] != j.ID || body["recovery_id"] != token {
				t.Fatal("recovery identity changed")
			}
			accepted = true
			return nil, errors.New("lost ACK after accepted recovery")
		}
		if accepted {
			v.RecoveryID, v.State = token, "running"
		}
		if done {
			v.State, v.Error, v.Result = "failed", "old website restored", ApplyResult{Status: "running", Restored: true}
		}
		raw, _ := json.Marshal(v)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})}}
	claimed, _ := s.NextJob()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	var result ApplyResult
	if err = ex.RecoverSitePersistent(ctx, s, claimed, &result); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if err = s.Recover(); err != nil {
		t.Fatal(err)
	}
	claimed, _ = s.NextJob()
	done = true
	err = ex.RecoverSitePersistent(context.Background(), s, claimed, &result)
	if err == nil || !result.Restored || result.Status != "running" || posts != 1 {
		t.Fatal("lost ACK replayed recovery or lost proof", err, posts, result)
	}
	if err = s.Finish(claimed, result.Status, err.Error(), nil); err != nil {
		t.Fatal(err)
	}
	site, _ := s.Site(j.SiteID)
	if site.Status != "running" {
		t.Fatal("recovered disable task lost authoritative old status")
	}
}

func TestSiteRecoveryRefusesForeignOrInvalidRestoredReceipts(t *testing.T) {
	for _, fault := range []string{"job", "status", "token"} {
		t.Run(fault, func(t *testing.T) {
			s, j, in := recoveryJob(t)
			q, _ := s.QueueSiteRecovery(j, "admin")
			claimed, _ := s.NextJob()
			ex := &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				v := SiteApplyOperation{ID: in.AttemptID, JobID: j.ID, SiteID: j.SiteID, RecoveryID: siteRecoveryToken(q.Payload), State: "failed", Error: "restored", Result: ApplyResult{Status: "running", Restored: true}}
				if fault == "job" {
					v.JobID = ID()
				}
				if fault == "status" {
					v.Result.Status = "needs_attention"
				}
				if fault == "token" {
					v.RecoveryID = ID()
				}
				raw, _ := json.Marshal(v)
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
			})}}
			var out ApplyResult
			if err := ex.RecoverSitePersistent(context.Background(), s, claimed, &out); err == nil || out.Restored {
				t.Fatal("untrusted recovery receipt consumed", fault, err, out)
			}
		})
	}
}

func TestSiteRecoveryArchivedHistoryIsReadableButNeverRetryable(t *testing.T) {
	s, j, _ := recoveryJob(t)
	_, err := s.DB.Exec(`UPDATE sites SET status='archived' WHERE id=?`, j.SiteID)
	if err != nil {
		t.Fatal(err)
	}
	a := &Server{Store: s, Executor: &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("archived task contacted Root")
		return nil, errors.New("unexpected")
	})}}}
	status, err := a.siteRecoveryStatus(context.Background(), j)
	if err != nil || !status.Required || status.CanRecover || status.Message == "" {
		t.Fatal(status, err)
	}
	if err = s.Retry(j.ID, "admin"); err == nil {
		t.Fatal("archived task retry admitted")
	}
	current, _ := s.Job(j.ID)
	if current.Payload != j.Payload || current.State != j.State {
		t.Fatal("archived history changed")
	}
}
