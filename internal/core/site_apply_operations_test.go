package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func pendingSiteApply(t *testing.T) (*Store, Job, ApplyRequest) {
	t.Helper()
	s := testStore(t)
	if _, e := s.CreateSite("持久网站", "durable-site", ID(), "admin"); e != nil {
		t.Fatal(e)
	}
	j, e := s.NextJob()
	if e != nil {
		t.Fatal(e)
	}
	site, e := s.Site(j.SiteID)
	if e != nil {
		t.Fatal(e)
	}
	return s, j, ApplyRequest{JobID: j.ID, Site: site, Enabled: true, Sites: []Site{site}}
}

func TestSiteApplyCoreRecoveryRetainsExactFrozenAttemptAndExplicitRetryRotates(t *testing.T) {
	s, j, in := pendingSiteApply(t)
	saved, e := s.freezeSiteApply(j, in)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Recover(); e != nil {
		t.Fatal(e)
	}
	site, _ := s.Site(j.SiteID)
	if site.Status != in.Site.Status {
		t.Fatal("unobserved Root attempt changed Core site status", site)
	}
	j2, e := s.NextJob()
	if e != nil || j2.ID != j.ID {
		t.Fatal(j2, e)
	}
	in.Site.Domain = "different.localhost"
	in.Sites = nil
	resumed, e := s.freezeSiteApply(j2, in)
	if e != nil || resumed.AttemptID != saved.AttemptID || resumed.Site.Domain != saved.Site.Domain || len(resumed.Sites) != 1 {
		t.Fatal(resumed, e)
	}
	if e = s.Finish(j2, site.Status, "pre-mutation failure", nil); e != nil {
		t.Fatal(e)
	}
	if e = s.Retry(j2.ID, "admin"); e != nil {
		t.Fatal(e)
	}
	j3, e := s.NextJob()
	if e != nil {
		t.Fatal(e)
	}
	fresh, e := s.freezeSiteApply(j3, ApplyRequest{JobID: j.ID, Site: site, Enabled: true})
	if e != nil || fresh.AttemptID == saved.AttemptID {
		t.Fatal(fresh, e)
	}
}

func TestSiteApplyObserverCancellationAndResumeNeverDuplicateAcceptedAttempt(t *testing.T) {
	s, j, in := pendingSiteApply(t)
	var mu sync.Mutex
	var accepted ApplyRequest
	created := 0
	done := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == "POST" {
			var request ApplyRequest
			_ = json.NewDecoder(r.Body).Decode(&request)
			if accepted.AttemptID == "" {
				accepted = request
				created++
			}
			if request.AttemptID != accepted.AttemptID {
				t.Error("new Root attempt after restart")
			}
		}
		state := "running"
		if done {
			state = "succeeded"
		}
		_ = json.NewEncoder(w).Encode(SiteApplyOperation{ID: accepted.AttemptID, JobID: j.ID, SiteID: j.SiteID, State: state, Result: ApplyResult{Status: "running"}})
	}))
	defer server.Close()
	ex := &ExecutorClient{Client: server.Client()}
	ex.Client.Transport = rewriteExecutorTransport{base: http.DefaultTransport, url: server.URL}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	var out ApplyResult
	if e := ex.ApplySitePersistent(ctx, s, j, in, &out); !errors.Is(e, context.DeadlineExceeded) {
		t.Fatal(e)
	}
	if e := s.Recover(); e != nil {
		t.Fatal(e)
	}
	resumed, e := s.NextJob()
	if e != nil {
		t.Fatal(e)
	}
	mu.Lock()
	done = true
	mu.Unlock()
	if e = ex.ApplySitePersistent(context.Background(), s, resumed, in, &out); e != nil {
		t.Fatal(e)
	}
	mu.Lock()
	n := created
	mu.Unlock()
	if n != 1 || out.Status != "running" {
		t.Fatal(n, out)
	}
}

func TestSiteApplyDefinitiveRejectionDoesNotLoopOrLoseRestoredProof(t *testing.T) {
	s, j, in := pendingSiteApply(t)
	ex := &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		var request ApplyRequest
		_ = json.NewDecoder(r.Body).Decode(&request)
		body, _ := json.Marshal(SiteApplyOperation{ID: request.AttemptID, JobID: request.JobID, SiteID: request.Site.ID, State: "rejected", Error: "busy", Result: ApplyResult{Restored: true}})
		return &http.Response{StatusCode: 409, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})}}
	var out ApplyResult
	if e := ex.ApplySitePersistent(context.Background(), s, j, in, &out); e == nil || !out.Restored {
		t.Fatal(e, out)
	}
}

func TestSiteApplyLostAcknowledgementSubmitsSameFrozenAttempt(t *testing.T) {
	s, j, in := pendingSiteApply(t)
	var saved ApplyRequest
	calls := 0
	ex := &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		var request ApplyRequest
		_ = json.NewDecoder(r.Body).Decode(&request)
		calls++
		if calls == 1 {
			saved = request
			return nil, errors.New("response lost after accepted request")
		}
		if request.AttemptID != saved.AttemptID || request.JobID != saved.JobID {
			t.Error("lost ACK started a new attempt")
		}
		body, _ := json.Marshal(SiteApplyOperation{ID: saved.AttemptID, JobID: saved.JobID, SiteID: saved.Site.ID, State: "succeeded", Result: ApplyResult{Status: "running"}})
		return &http.Response{StatusCode: 202, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})}}
	var out ApplyResult
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if e := ex.ApplySitePersistent(ctx, s, j, in, &out); e != nil || calls != 2 || out.Status != "running" {
		t.Fatal(e, calls, out)
	}
}
