package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func ackFixture(t *testing.T) (*Store, Job, SiteApplyOperation) {
	t.Helper()
	s, j, in := pendingSiteApply(t)
	frozen, err := s.freezeSiteApply(j, in)
	if err != nil {
		t.Fatal(err)
	}
	v := SiteApplyOperation{ID: frozen.AttemptID, JobID: j.ID, SiteID: j.SiteID, RequestSHA: SiteApplyRequestSHA(frozen), State: "succeeded", Result: ApplyResult{Status: "running", Steps: []Step{{Time: Now(), Message: "actual receipt"}}}}
	return s, j, v
}

func ackCounts(t *testing.T, s *Store) (pending, complete int) {
	t.Helper()
	if err := s.DB.QueryRow(`SELECT count(*) FROM site_apply_acknowledgements WHERE state='pending'`).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if err := s.DB.QueryRow(`SELECT count(*) FROM site_apply_acknowledgements WHERE state='complete'`).Scan(&complete); err != nil {
		t.Fatal(err)
	}
	return
}

func finishAckFixture(t *testing.T, s *Store, j Job, v SiteApplyOperation) {
	t.Helper()
	out := v.Result
	out.Receipt = &v
	if err := s.FinishSiteApply(j, v.Result.Status, v.Error, out); err != nil {
		t.Fatal(err)
	}
	if p, c := ackCounts(t, s); p != 1 || c != 0 {
		t.Fatal(p, c)
	}
}

func ackReply(v SiteApplyOperation, status int) *http.Response {
	b, _ := json.Marshal(v)
	return &http.Response{StatusCode: status, Body: io.NopCloser(bytes.NewReader(b))}
}

func TestSiteAcknowledgementFinishCommitIsAtomicAndRejectsForeignReceipt(t *testing.T) {
	for _, name := range []string{"foreign_attempt", "foreign_job", "foreign_site", "changed_request", "changed_recovery", "changed_outcome", "commit_rollback"} {
		t.Run(name, func(t *testing.T) {
			s, j, v := ackFixture(t)
			switch name {
			case "foreign_attempt":
				v.ID = ID()
			case "foreign_job":
				v.JobID = ID()
			case "foreign_site":
				v.SiteID = ID()
			case "changed_request":
				v.RequestSHA = Hash("foreign")
			case "changed_recovery":
				v.RecoveryID = ID()
			case "changed_outcome":
				v.State = "failed"
			case "commit_rollback":
				if _, err := s.DB.Exec(`CREATE TRIGGER fail_ack_core_commit BEFORE UPDATE OF state ON jobs WHEN NEW.state='succeeded' BEGIN SELECT RAISE(ABORT,'injected Core commit failure'); END`); err != nil {
					t.Fatal(err)
				}
			}
			out := v.Result
			out.Receipt = &v
			if err := s.FinishSiteApply(j, "running", "", out); err == nil {
				t.Fatal("untrusted or uncommitted receipt acknowledged")
			}
			if p, c := ackCounts(t, s); p != 0 || c != 0 {
				t.Fatal("ACK escaped failed Core transaction", p, c)
			}
			var state string
			s.DB.QueryRow(`SELECT state FROM jobs WHERE id=?`, j.ID).Scan(&state)
			if state != "running" {
				t.Fatal("Core transaction not rolled back", state)
			}
		})
	}
}

func TestSiteAcknowledgementLostResponseSurvivesDatabaseReopenWithoutNewMutation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "panel.db")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.CreateSite("ACK真实重开", "ack-reopen", ID(), "admin"); err != nil {
		t.Fatal(err)
	}
	j, err := s.NextJob()
	if err != nil {
		t.Fatal(err)
	}
	site, err := s.Site(j.SiteID)
	if err != nil {
		t.Fatal(err)
	}
	in, err := s.freezeSiteApply(j, ApplyRequest{JobID: j.ID, Site: site, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	v := SiteApplyOperation{ID: in.AttemptID, JobID: j.ID, SiteID: j.SiteID, RequestSHA: SiteApplyRequestSHA(in), State: "succeeded", Result: ApplyResult{Status: "running"}}
	finishAckFixture(t, s, j, v)
	calls := 0
	rootDurableACK := false
	ex := &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Path != "/v1/site-apply-operations/"+v.ID+"/ack" {
			t.Fatal("ACK retried a mutation", r.URL.Path)
		}
		var target SiteApplyAcknowledgement
		json.NewDecoder(r.Body).Decode(&target)
		if err := ValidateSiteApplyAcknowledgement(target, v); err != nil {
			t.Fatal(err)
		}
		rootDurableACK = true
		if calls == 1 {
			return nil, errors.New("lost response after durable Root ACK")
		}
		v.Acknowledged = true
		return ackReply(v, 200), nil
	})}}
	if err = ex.RetrySiteApplyAcknowledgements(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if !rootDurableACK {
		t.Fatal("fixture ACK not accepted")
	}
	if p, c := ackCounts(t, s); p != 1 || c != 0 {
		t.Fatal(p, c)
	}
	// The second immediate observation cannot send another HTTP request.
	if err = ex.RetrySiteApplyAcknowledgements(context.Background(), s); err != nil || calls != 1 {
		t.Fatal(err, calls)
	}
	if err = s.DB.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	if _, err = s.DB.Exec(`UPDATE site_apply_acknowledgements SET next_attempt_at=0 WHERE state='pending'`); err != nil {
		t.Fatal(err)
	}
	if err = ex.RetrySiteApplyAcknowledgements(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if p, c := ackCounts(t, s); p != 0 || c != 1 || calls != 2 {
		t.Fatal(p, c, calls)
	}
	if err = ex.RetrySiteApplyAcknowledgements(context.Background(), s); err != nil || calls != 2 {
		t.Fatal(err, calls)
	}
	var jobState string
	s.DB.QueryRow(`SELECT state FROM jobs WHERE id=?`, j.ID).Scan(&jobState)
	if jobState != "succeeded" {
		t.Fatal(jobState)
	}
}

func TestSiteAcknowledgementRejectsInvalidProofAndRetainsPending(t *testing.T) {
	for _, name := range []string{"not_acknowledged", "foreign_attempt", "foreign_job", "foreign_site", "request_digest", "receipt_steps", "recovery_identity", "terminal_changed", "error_changed", "HTTP_409", "HTTP_404", "transport"} {
		t.Run(name, func(t *testing.T) {
			s, j, v := ackFixture(t)
			finishAckFixture(t, s, j, v)
			v.Acknowledged = true
			status := 200
			switch name {
			case "not_acknowledged":
				v.Acknowledged = false
			case "foreign_attempt":
				v.ID = ID()
			case "foreign_job":
				v.JobID = ID()
			case "foreign_site":
				v.SiteID = ID()
			case "request_digest":
				v.RequestSHA = Hash("foreign")
			case "receipt_steps":
				v.Result.Steps = []Step{{Message: "changed"}}
			case "recovery_identity":
				v.RecoveryID = ID()
			case "terminal_changed":
				v.State = "running"
			case "error_changed":
				v.Error = "changed"
			case "HTTP_409":
				status = 409
			case "HTTP_404":
				status = 404
			}
			ex := &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				if name == "transport" {
					return nil, errors.New("Root unreachable")
				}
				return ackReply(v, status), nil
			})}}
			if err := ex.RetrySiteApplyAcknowledgements(context.Background(), s); err != nil {
				t.Fatal(err)
			}
			if p, c := ackCounts(t, s); p != 1 || c != 0 {
				t.Fatal(p, c)
			}
			var attempts, next int
			var message string
			s.DB.QueryRow(`SELECT attempts,next_attempt_at,last_error FROM site_apply_acknowledgements`).Scan(&attempts, &next, &message)
			if attempts != 1 || next <= int(time.Now().Unix()) || message == "" {
				t.Fatal(attempts, next, message)
			}
		})
	}
}

func TestSiteAcknowledgementRejectedOrUnresolvedAttemptsAreNeverACKed(t *testing.T) {
	for _, name := range []string{"pre_submission_rejection", "needs_attention", "failed_restored"} {
		t.Run(name, func(t *testing.T) {
			s, j, v := ackFixture(t)
			out := ApplyResult{Status: "running", Restored: true}
			detail := "Root rejected before writes"
			status := "running"
			if name != "pre_submission_rejection" {
				v.State = "failed"
				v.Error = "restored after actual failure"
				v.Result.Restored = true
				out = v.Result
				out.Receipt = &v
				detail = v.Error
			}
			if name == "needs_attention" {
				v.State = "needs_attention"
				v.Result.Restored = false
				out.Receipt = &v
				status = "needs_attention"
			}
			if err := s.FinishSiteApply(j, status, detail, out); err != nil {
				t.Fatal(err)
			}
			p, c := ackCounts(t, s)
			expected := 0
			if name == "failed_restored" {
				expected = 1
			}
			if p != expected || c != 0 {
				t.Fatal(p, c)
			}
		})
	}
}

func TestSiteAcknowledgementOldAttemptRetainedAcrossExplicitRetry(t *testing.T) {
	s, j, v := ackFixture(t)
	v.State = "failed"
	v.Error = "actual failure restored"
	v.Result.Restored = true
	finishAckFixture(t, s, j, v)
	if err := s.Retry(j.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	next, err := s.NextJob()
	if err != nil {
		t.Fatal(err)
	}
	site, err := s.Site(j.SiteID)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := s.freezeSiteApply(next, ApplyRequest{JobID: next.ID, Site: site, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if fresh.AttemptID == v.ID {
		t.Fatal("retry reused old attempt")
	}
	ex := &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if !strings.Contains(r.URL.Path, v.ID) {
			t.Fatal("ACK used newly retried attempt")
		}
		v.Acknowledged = true
		return ackReply(v, 200), nil
	})}}
	if err = ex.RetrySiteApplyAcknowledgements(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if p, c := ackCounts(t, s); p != 0 || c != 1 {
		t.Fatal(p, c)
	}
}

func TestSiteAcknowledgementMalformedOutboxFailsClosedAndCancelledWorkerStops(t *testing.T) {
	s, j, v := ackFixture(t)
	finishAckFixture(t, s, j, v)
	if _, err := s.DB.Exec(`UPDATE site_apply_acknowledgements SET receipt_sha256='broken'`); err != nil {
		t.Fatal(err)
	}
	calls := 0
	ex := &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) { calls++; return ackReply(v, 200), nil })}}
	if err := ex.RetrySiteApplyAcknowledgements(context.Background(), s); err == nil || calls != 0 {
		t.Fatal(err, calls)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() { RunSiteApplyAcknowledgementWorker(ctx, s, ex); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("ACK worker ignored cancellation")
	}
	if calls != 0 {
		t.Fatal(calls)
	}
}

func TestSiteAcknowledgementBackoffAndBatchAreBounded(t *testing.T) {
	for attempts, want := range map[int]int64{0: 2, 1: 4, 2: 8, 3: 16, 4: 32, 5: 60, 20: 60} {
		if got := siteApplyAcknowledgementDelay(attempts); got != want {
			t.Fatal(attempts, got)
		}
	}
	s, j, v := ackFixture(t)
	finishAckFixture(t, s, j, v)
	for i := 0; i < 9; i++ {
		if _, err := s.DB.Exec(`INSERT INTO site_apply_acknowledgements SELECT ?,recovery_id,job_id,site_id,request_sha256,receipt_sha256,target,state,attempts,next_attempt_at,last_error,created_at,updated_at FROM site_apply_acknowledgements WHERE attempt_id=?`, ID(), v.ID); err != nil {
			t.Fatal(err)
		}
	}
	items, err := s.pendingSiteApplyAcknowledgements(time.Now().Unix())
	if err != nil || len(items) != 8 {
		t.Fatal(len(items), err)
	}
}
