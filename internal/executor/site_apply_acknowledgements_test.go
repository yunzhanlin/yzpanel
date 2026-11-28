package executor

import (
	"bytes"
	"encoding/json"
	"fmt"
	"local/panel/internal/core"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func rootACKFixture(t *testing.T) (*Service, siteApplyRecord, core.SiteApplyAcknowledgement) {
	t.Helper()
	s := New(Config{StateDir: t.TempDir()})
	in := siteApplyInput()
	v := siteApplyRecord{SiteApplyOperation: core.SiteApplyOperation{ID: in.AttemptID, JobID: in.JobID, SiteID: in.Site.ID, State: "succeeded", CreatedAt: core.Now(), UpdatedAt: core.Now(), Result: core.ApplyResult{Status: "running", Steps: []core.Step{{Time: core.Now(), Message: "actual durable result"}}}}, Request: in, RequestSHA: siteApplyHash(in)}
	if err := s.saveSiteApply(v); err != nil {
		t.Fatal(err)
	}
	op := siteApplyReceipt(v)
	inACK := core.SiteApplyAcknowledgement{JobID: v.JobID, SiteID: v.SiteID, RequestSHA: v.RequestSHA, State: v.State, ReceiptSHA: core.SiteApplyReceiptSHA(op)}
	return s, v, inACK
}

func rootACKPruneFixture(t *testing.T) (*Service, siteApplyRecord) {
	t.Helper()
	s := New(Config{StateDir: t.TempDir()})
	s.siteApplyQueueStarted = true
	s.siteApplyQueueWake = make(chan struct{}, 1)
	var first siteApplyRecord
	for i := 1; i <= 128; i++ {
		in := siteApplyInput()
		in.AttemptID = fmt.Sprintf("%032x", i)
		v := siteApplyRecord{SiteApplyOperation: core.SiteApplyOperation{ID: in.AttemptID, JobID: in.JobID, SiteID: in.Site.ID, State: "succeeded", CreatedAt: core.Now(), UpdatedAt: core.Now(), Result: core.ApplyResult{Status: "running"}}, Request: in, RequestSHA: siteApplyHash(in), Acknowledged: true}
		if err := s.saveSiteApply(v); err != nil {
			t.Fatal(err)
		}
		if i == 1 {
			first = v
		}
	}
	return s, first
}

func TestSiteAcknowledgementRootPruningRetainsProofForLostResponse(t *testing.T) {
	s, first := rootACKPruneFixture(t)
	if _, err := s.enqueueSiteApply(siteApplyInput()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.siteApplyDir(), first.ID+".json")); !os.IsNotExist(err) {
		t.Fatal("old queue receipt not pruned", err)
	}
	history, err := s.siteApplyHistory(first.ID)
	if err != nil || !history.Acknowledged || history.RequestSHA != first.RequestSHA {
		t.Fatal(history, err)
	}
	op := siteApplyReceipt(first)
	in := core.SiteApplyAcknowledgement{JobID: first.JobID, SiteID: first.SiteID, RequestSHA: first.RequestSHA, State: first.State, ReceiptSHA: core.SiteApplyReceiptSHA(op)}
	reopened := New(Config{StateDir: s.Config.StateDir})
	got, err := reopened.ackSiteApply(first.ID, first.JobID, in)
	if err != nil || !got.Acknowledged || core.SiteApplyReceiptSHA(got) != in.ReceiptSHA {
		t.Fatal(got, err)
	}
	got, err = reopened.siteApplyOperation(first.ID)
	if err != nil || !got.Acknowledged {
		t.Fatal(got, err)
	}
	// Submission with the old attempt consumes history and cannot apply again.
	reopened.siteApplyQueueStarted = true
	reopened.siteApplyQueueWake = make(chan struct{}, 1)
	got, err = reopened.enqueueSiteApply(first.Request)
	if err != nil || got.ID != first.ID || got.State != "succeeded" {
		t.Fatal(got, err)
	}
	changed := first.Request
	changed.Site.Name = "foreign replacement"
	if _, err = reopened.enqueueSiteApply(changed); err == nil {
		t.Fatal("historical attempt request was replaced")
	}
}

func TestSiteAcknowledgementRootHistoryCorruptionOrSymlinkPreservesQueue(t *testing.T) {
	for _, name := range []string{"corrupt", "symlink", "different_receipt"} {
		t.Run(name, func(t *testing.T) {
			s, first := rootACKPruneFixture(t)
			if err := os.MkdirAll(s.siteApplyHistoryDir(), 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(s.siteApplyHistoryDir(), first.ID+".json")
			switch name {
			case "corrupt":
				if err := os.WriteFile(path, []byte("invalid"), 0600); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Symlink(filepath.Join(s.siteApplyDir(), first.ID+".json"), path); err != nil {
					t.Fatal(err)
				}
			case "different_receipt":
				copy := first
				copy.Result.Steps = []core.Step{{Message: "changed outcome"}}
				b, _ := json.Marshal(copy)
				if err := os.WriteFile(path, b, 0600); err != nil {
					t.Fatal(err)
				}
			}
			before, err := os.ReadFile(filepath.Join(s.siteApplyDir(), first.ID+".json"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err = s.enqueueSiteApply(siteApplyInput()); err == nil {
				t.Fatal("unsafe history allowed pruning")
			}
			after, err := os.ReadFile(filepath.Join(s.siteApplyDir(), first.ID+".json"))
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("unsafe history removed queue proof", err)
			}
		})
	}
}

func TestSiteAcknowledgementRootStrictIdentityRejectsBeforeWriting(t *testing.T) {
	for _, name := range []string{"foreign_job", "foreign_site", "request_digest", "receipt_digest", "state_changed", "recovery_changed", "missing_digest", "partial_identity", "pending", "needs_attention"} {
		t.Run(name, func(t *testing.T) {
			s, v, in := rootACKFixture(t)
			switch name {
			case "foreign_job":
				in.JobID = core.ID()
			case "foreign_site":
				in.SiteID = core.ID()
			case "request_digest":
				in.RequestSHA = core.Hash("different")
			case "receipt_digest":
				in.ReceiptSHA = core.Hash("different")
			case "state_changed":
				in.State = "failed"
			case "recovery_changed":
				in.RecoveryID = core.ID()
			case "missing_digest":
				in.ReceiptSHA = ""
			case "partial_identity":
				in = core.SiteApplyAcknowledgement{JobID: v.JobID, SiteID: v.SiteID}
			case "pending":
				v.State = "running"
				if err := s.saveSiteApply(v); err != nil {
					t.Fatal(err)
				}
			case "needs_attention":
				v.State = "needs_attention"
				if err := s.saveSiteApply(v); err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(s.siteApplyDir(), v.ID+".json")
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			mux := http.NewServeMux()
			s.siteApplyOperationRoutes(mux)
			body, _ := json.Marshal(in)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/site-apply-operations/"+v.ID+"/ack", bytes.NewReader(body)))
			if w.Code != 409 {
				t.Fatal(w.Code, w.Body.String())
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("foreign ACK changed Root record", err)
			}
		})
	}
}

func TestSiteAcknowledgementRootLostResponseThenReopenIsIdempotent(t *testing.T) {
	s, v, in := rootACKFixture(t)
	first, err := s.ackSiteApply(v.ID, v.JobID, in)
	if err != nil || !first.Acknowledged || first.RequestSHA != v.RequestSHA {
		t.Fatal(first, err)
	}
	// Simulate loss of this response, then reopen the persisted executor state.
	reopened := New(Config{StateDir: s.Config.StateDir})
	second, err := reopened.ackSiteApply(v.ID, v.JobID, in)
	if err != nil || !second.Acknowledged || core.SiteApplyReceiptSHA(second) != in.ReceiptSHA {
		t.Fatal(second, err)
	}
	records, err := readSiteApplyRecords(s.siteApplyDir())
	if err != nil || len(records) != 1 || !records[0].Acknowledged || records[0].RequestSHA != v.RequestSHA {
		t.Fatal(records, err)
	}
	var vHTTP core.SiteApplyOperation
	mux := http.NewServeMux()
	reopened.siteApplyOperationRoutes(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/site-apply-operations/"+v.ID, nil))
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &vHTTP) != nil || !vHTTP.Acknowledged || vHTTP.RequestSHA != v.RequestSHA {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestSiteAcknowledgementRootOldOutcomeCannotConfirmNewRecovery(t *testing.T) {
	s, v, in := rootACKFixture(t)
	v.RecoveryID = core.ID()
	v.State = "failed"
	v.Error = "verified compensation"
	v.Result.Restored = true
	if err := s.saveSiteApply(v); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ackSiteApply(v.ID, v.JobID, in); err == nil {
		t.Fatal("old ACK consumed new recovery")
	}
	op := siteApplyReceipt(v)
	in.RecoveryID = v.RecoveryID
	in.State = v.State
	in.ReceiptSHA = core.SiteApplyReceiptSHA(op)
	if out, err := s.ackSiteApply(v.ID, v.JobID, in); err != nil || !out.Acknowledged {
		t.Fatal(out, err)
	}
}

func TestSiteAcknowledgementRootLegacyJobOnlyRemainsCompatible(t *testing.T) {
	s, v, _ := rootACKFixture(t)
	body, _ := json.Marshal(map[string]string{"job_id": v.JobID})
	mux := http.NewServeMux()
	s.siteApplyOperationRoutes(mux)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/site-apply-operations/"+v.ID+"/ack", bytes.NewReader(body)))
	var out core.SiteApplyOperation
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || !out.Acknowledged {
		t.Fatal(w.Code, w.Body.String())
	}
	// The stronger contract does not alter the original request hash.
	if out.RequestSHA != siteApplyHash(v.Request) {
		t.Fatal("legacy request hash changed")
	}
}
