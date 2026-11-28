//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"local/panel/internal/core"
)

func TestIntrusionJobReceiptObservesOnlyOriginalClosedJournal(t *testing.T) {
	s, _, lock, plan, raw := intrusionTerminalFixture(t, "committed")
	mux := http.NewServeMux()
	s.intrusionMutationRoutes(mux)
	read := func(id string, code int) core.IntrusionJobReceipt {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/v1/software/intrusion-prevention/jobs/"+id, nil)
		out := httptest.NewRecorder()
		mux.ServeHTTP(out, req)
		if out.Code != code || out.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(out.Code, code, out.Body.String())
		}
		var receipt core.IntrusionJobReceipt
		if code == 200 {
			if err := json.Unmarshal(out.Body.Bytes(), &receipt); err != nil {
				t.Fatal(err)
			}
		}
		return receipt
	}
	read("malformed", 400)
	read(plan.ID, 503)
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, plan.ID)
	if err := s.intrusionJournalWriteTerminal(ctx, lock, plan, raw, "committed", ""); err != nil {
		t.Fatal(err)
	}
	lock.Close()
	pending := read(plan.ID, 200)
	if pending.State != "pending" || pending.PlanSHA256 != hardeningJournalDigest(raw) || pending.Settings != nil {
		t.Fatal(pending)
	}
	read(core.ID(), 503)
	lock, err := s.intrusionMutationLock()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.intrusionJournalCloseTerminal(ctx, lock, plan, raw, "committed", ""); err != nil {
		lock.Close()
		t.Fatal(err)
	}
	lock.Close()
	file := filepath.Join(s.Config.SecurityDir, intrusionJournalDirectory, plan.ID+".json")
	before, err := os.Lstat(file)
	if err != nil {
		t.Fatal(err)
	}
	closed := read(plan.ID, 200)
	if closed.State != "committed" || closed.JobID != plan.ID || closed.Action != plan.Action || closed.Version != plan.TargetVersion || closed.PlanSHA256 != pending.PlanSHA256 {
		t.Fatal(closed)
	}
	read(core.ID(), 404)
	after, err := os.Lstat(file)
	if err != nil || !os.SameFile(before, after) || !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("observation changed original receipt", err)
	}
	if err = os.WriteFile(filepath.Join(s.Config.SecurityDir, intrusionPendingName), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	read(plan.ID, 503)
}

func TestIntrusionJobReceiptKeepsOriginalBackendEvidence(t *testing.T) {
	s, lock, g := intrusionBackendGuardFixture(t)
	mux := http.NewServeMux()
	s.intrusionJobReceiptRoutes(mux)
	read := func(id string, status int) core.IntrusionJobReceipt {
		t.Helper()
		out := httptest.NewRecorder()
		mux.ServeHTTP(out, httptest.NewRequest(http.MethodGet, "/v1/software/intrusion-prevention/jobs/"+id, nil))
		if out.Code != status || out.Header().Get("Cache-Control") != "no-store" {
			t.Fatal(out.Code, status, out.Body.String())
		}
		var receipt core.IntrusionJobReceipt
		if status == 200 {
			if err := json.Unmarshal(out.Body.Bytes(), &receipt); err != nil {
				t.Fatal(err)
			}
		}
		return receipt
	}
	t.Run("prepared-original-is-not-absent", func(t *testing.T) {
		read(g.ID, 503) // The original writer still holds EX.
		lock.Close()
		read(g.ID, 503)
		read(core.ID(), 404)
		ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
		if err := s.applyIntrusionOperation(ctx, nil, "install", func(string) { t.Fatal("installation started") }); err == nil {
			t.Fatal("ordinary POST reused existing backend job ID")
		}
	})
	var raw []byte
	t.Run("original-pending-read-only", func(t *testing.T) {
		exclusive, err := s.intrusionMutationLock()
		if err != nil {
			t.Fatal(err)
		}
		raw, err = s.intrusionBackendGuardStore(exclusive, g)
		exclusive.Close()
		if err != nil {
			t.Fatal(err)
		}
		want := core.IntrusionJobReceipt{JobID: g.ID, Action: "backend-migration", State: "pending", PlanSHA256: hardeningJournalDigest(raw)}
		pending := filepath.Join(s.Config.SecurityDir, intrusionPendingName)
		before, err := os.Stat(pending)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 2; i++ {
			got := read(g.ID, 200)
			if got.JobID != want.JobID || got.State != want.State || got.Action != want.Action ||
				got.PlanSHA256 != want.PlanSHA256 || got.Version != "" || got.Settings != nil {
				t.Fatal("wrong original identity or package projection", got)
			}
		}
		read(core.ID(), 503)
		_, saved, err := s.intrusionBackendGuardPending()
		after, statErr := os.Stat(pending)
		if err != nil || statErr != nil || !bytes.Equal(raw, saved) || !intrusionCleanupRecordSame(before, after) {
			t.Fatal("observing the pending guard changed its evidence", err, statErr)
		}
	})
	t.Run("partial-plan-retains-latch", func(t *testing.T) {
		path := filepath.Join(s.Config.SecurityDir, intrusionBackendPlanDirectory, g.ID+".json")
		if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
			t.Fatal(err)
		}
		read(g.ID, 503)
	})
}

func TestIntrusionJobReceiptRejectsIncompleteBackendClosure(t *testing.T) {
	s, terminal, _ := intrusionBackendTerminalFixture(t)
	if err := s.intrusionBackendTerminalPublish(terminal); err != nil {
		t.Fatal(err)
	}
	pending, err := s.intrusionJobReceipt(terminal.ID)
	if err != nil || pending.State != "pending" || pending.PlanSHA256 != terminal.GuardSHA256 {
		t.Fatal("a saved terminal superseded the active guard", pending, err)
	}
	if err = os.Remove(filepath.Join(s.Config.SecurityDir, intrusionPendingName)); err != nil {
		t.Fatal(err)
	}
	if receipt, err := s.intrusionJobReceipt(terminal.ID); err == nil || errors.Is(err, errIntrusionJobReceiptAbsent) {
		t.Fatal("unclosed backend history was treated as a result or absence", receipt, err)
	}
}
