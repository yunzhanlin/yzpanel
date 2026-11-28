package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestSiteApplyRoutesCoexistWithCompleteExecutorHandler(t *testing.T) {
	_ = New(Config{StateDir: t.TempDir()}).Handler()
}

func siteApplyInput() core.ApplyRequest {
	return core.ApplyRequest{JobID: core.ID(), AttemptID: core.ID(), Enabled: true, Site: core.Site{ID: core.ID(), Name: "durable", Slug: "durable-site", Domain: "durable-site.localhost"}}
}

func TestSiteApplyPersistsExactRequestBeforeACKAndRejectsConflictingAttempt(t *testing.T) {
	s := New(Config{StateDir: t.TempDir()})
	s.siteApplyQueueStarted = true
	s.siteApplyQueueWake = make(chan struct{}, 1)
	in := siteApplyInput()
	op, e := s.enqueueSiteApply(in)
	if e != nil {
		t.Fatal(e)
	}
	st, e := os.Stat(filepath.Join(s.siteApplyDir(), op.ID+".json"))
	if e != nil || st.Mode().Perm() != 0600 || op.State != "queued" {
		t.Fatal(st, op, e)
	}
	got, e := s.enqueueSiteApply(in)
	if e != nil || got.ID != op.ID {
		t.Fatal(got, e)
	}
	in.Site.Name = "changed"
	if _, e = s.enqueueSiteApply(in); e == nil {
		t.Fatal("idempotency payload mismatch accepted")
	}
	in.AttemptID = core.ID()
	if _, e = s.enqueueSiteApply(in); e == nil {
		t.Fatal("concurrent site attempt accepted")
	}
	if _, e = s.ackSiteApply(op.ID, op.JobID); e == nil {
		t.Fatal("pending operation acknowledged")
	}
	if e = s.siteApplyGuard(op.SiteID, ""); e == nil {
		t.Fatal("pending site not protected")
	}
	if e = s.siteApplyGuard(core.ID(), ""); e != nil {
		t.Fatal("unrelated site blocked", e)
	}
}

func TestSiteApplySurvivesRequestCancellationAndKeepsFailureReceipt(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	s := testService(t, func(ctx context.Context, binary string, args ...string) (string, error) {
		if binary == "/usr/bin/systemctl" {
			if args[0] == "is-active" || args[0] == "is-enabled" {
				return "inactive", errors.New("inactive")
			}
			return "", nil
		}
		close(started)
		<-release
		if ctx.Err() != nil {
			t.Error("browser cancellation propagated to accepted apply")
		}
		return "", errors.New("injected invalid nginx config")
	})
	if e := s.StartSiteApplyOperations(); e != nil {
		t.Fatal(e)
	}
	m := http.NewServeMux()
	s.siteApplyOperationRoutes(m)
	in := siteApplyInput()
	b, _ := json.Marshal(in)
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest("POST", "/v1/site-apply-operations", bytes.NewReader(b)).WithContext(ctx)
	w := httptest.NewRecorder()
	m.ServeHTTP(w, req)
	cancel()
	if w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("background apply did not start")
	}
	got, e := s.siteApplyOperation(in.AttemptID)
	if e != nil || got.State != "running" {
		t.Fatal(got, e)
	}
	close(release)
	deadline := time.Now().Add(3 * time.Second)
	for {
		got, e = s.siteApplyOperation(in.AttemptID)
		if e != nil {
			t.Fatal(e)
		}
		if got.State != "running" && got.State != "queued" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("result not saved")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got.State != "failed" || !got.Result.Restored || got.Error == "" {
		t.Fatal(got)
	}
	// Lost response/restarted observer consumes the failed receipt without running again.
	duplicate, e := s.enqueueSiteApply(in)
	if e != nil || duplicate.State != got.State {
		t.Fatal(duplicate, e)
	}
	if _, e = s.ackSiteApply(got.ID, core.ID()); e == nil {
		t.Fatal("foreign job acknowledged")
	}
	if _, e = s.ackSiteApply(got.ID, got.JobID); e != nil {
		t.Fatal(e)
	}
}

func TestSiteApplyRestartProtectsInterruptedMutationInsteadOfReplaying(t *testing.T) {
	dir := t.TempDir()
	s := New(Config{StateDir: dir})
	in := siteApplyInput()
	now := core.Now()
	v := siteApplyRecord{SiteApplyOperation: core.SiteApplyOperation{ID: in.AttemptID, JobID: in.JobID, SiteID: in.Site.ID, State: "running", CreatedAt: now}, Request: in, RequestSHA: siteApplyHash(in)}
	if e := s.saveSiteApply(v); e != nil {
		t.Fatal(e)
	}
	fresh := New(Config{StateDir: dir, Run: func(context.Context, string, ...string) (string, error) {
		t.Error("interrupted request replayed")
		return "", nil
	}})
	if e := fresh.StartSiteApplyOperations(); e != nil {
		t.Fatal(e)
	}
	op, e := fresh.siteApplyOperation(in.AttemptID)
	if e != nil || op.State != "needs_attention" || op.Result.Restored || op.Error == "" {
		t.Fatal(op, e)
	}
	in.AttemptID = core.ID()
	if _, e = fresh.enqueueSiteApply(in); e == nil {
		t.Fatal("interrupted mutation overwritten")
	}
}

func TestSiteApplyCorruptOrLinkedRecordsFailClosed(t *testing.T) {
	for _, kind := range []string{"digest", "state", "identity", "time", "link"} {
		t.Run(kind, func(t *testing.T) {
			s := New(Config{StateDir: t.TempDir()})
			in := siteApplyInput()
			v := siteApplyRecord{SiteApplyOperation: core.SiteApplyOperation{ID: in.AttemptID, JobID: in.JobID, SiteID: in.Site.ID, State: "queued", CreatedAt: core.Now()}, Request: in, RequestSHA: siteApplyHash(in)}
			switch kind {
			case "digest":
				v.Request.Site.Name = "tampered"
			case "state":
				v.State = "done"
			case "identity":
				v.JobID = core.ID()
			case "time":
				v.CreatedAt = "bad"
			}
			if e := s.saveSiteApply(v); e != nil {
				t.Fatal(e)
			}
			if kind == "link" {
				p := filepath.Join(s.siteApplyDir(), v.ID+".json")
				target := filepath.Join(t.TempDir(), "outside")
				if e := os.Rename(p, target); e != nil {
					t.Fatal(e)
				}
				if e := os.Symlink(target, p); e != nil {
					t.Fatal(e)
				}
			}
			if e := s.StartSiteApplyOperations(); e == nil {
				t.Fatal("corrupt record accepted")
			}
		})
	}
}
