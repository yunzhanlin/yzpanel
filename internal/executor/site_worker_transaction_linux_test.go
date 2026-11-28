//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func snapshotFixture(t *testing.T) siteWorkerTransactionRecord {
	t.Helper()
	site := core.Site{ID: core.ID(), Name: "txn", Slug: "txn", Domain: "txn.localhost", PHPVersionID: "php-8.4.25", Settings: core.DefaultSiteSettings(core.SiteSettings{})}
	in := core.ApplyRequest{AttemptID: core.ID(), JobID: core.ID(), Site: site, Enabled: true}
	in.Site.PHPVersionID = "php-8.2.33"
	w := operationWorker()
	w.SiteID = site.ID
	w.ObservedReleaseID = site.PHPVersionID
	w.Enabled = true
	next := w
	next.ObservedReleaseID = in.Site.PHPVersionID
	raw, _ := json.Marshal(w)
	nextRaw, _ := json.Marshal(next)
	v := siteWorkerTransactionRecord{ID: in.AttemptID, Request: in, OldSite: site, OldEnabled: true, Binding: []byte("binding"), Nginx: []byte("old"), CandidateNginx: []byte("new"), Workers: []siteWorkerSnapshot{{Old: w, New: next, OldManifest: raw, NewManifest: nextRaw, OldUnit: []byte("unit-old"), NewUnit: []byte("unit-new")}}, Phase: "prepared"}
	v.SHA = siteWorkerSnapshotHash(v)
	return v
}
func TestSiteWorkerSnapshotPersistsBeforeMutationAndKeepsBothVersions(t *testing.T) {
	s := New(Config{StateDir: t.TempDir()})
	v := snapshotFixture(t)
	if e := s.saveSiteWorkerTransaction(v); e != nil {
		t.Fatal(e)
	}
	st, e := os.Stat(filepath.Join(s.siteWorkerTransactionDir(), v.ID+".json"))
	if e != nil || st.Mode().Perm() != 0600 {
		t.Fatal(st, e)
	}
	got, e := readSiteWorkerTransactions(s.siteWorkerTransactionDir())
	if e != nil || len(got) != 1 || got[0].OldSite.PHPVersionID == got[0].Request.Site.PHPVersionID {
		t.Fatal(got, e)
	}
	if found, e := s.siteWorkerRecoveryPending(v.Request); !found || e != nil {
		t.Fatal(found, e)
	}
	if s.siteWorkerGlobalGuard(core.ID()) == nil {
		t.Fatal("shared web config unprotected")
	}
	if s.removeSiteWorkerTransaction(v.ID) == nil {
		t.Fatal("pending snapshot removed")
	}
	v.Phase = "restored"
	if e = s.saveSiteWorkerTransaction(v); e != nil {
		t.Fatal(e)
	}
	if e = s.siteWorkerGlobalGuard(core.ID()); e != nil {
		t.Fatal(e)
	}
	if e = s.removeSiteWorkerTransaction(v.ID); e != nil {
		t.Fatal(e)
	}
}
func TestSiteWorkerSnapshotRejectsCorruptionAndImpossibleIntent(t *testing.T) {
	for _, mode := range []string{"digest", "phase", "identity", "intent", "time", "link", "foreign-runtime", "completed-receipt"} {
		t.Run(mode, func(t *testing.T) {
			s := New(Config{StateDir: t.TempDir()})
			v := snapshotFixture(t)
			if e := s.saveSiteWorkerTransaction(v); e != nil {
				t.Fatal(e)
			}
			path := filepath.Join(s.siteWorkerTransactionDir(), v.ID+".json")
			b, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			json.Unmarshal(b, &v)
			switch mode {
			case "digest":
				v.Nginx = []byte("tampered")
			case "phase":
				v.Phase = "fake-success"
			case "identity":
				v.OldSite.ID = core.ID()
				v.SHA = siteWorkerSnapshotHash(v)
			case "intent":
				v.Workers[0].New.Enabled = false
				v.Workers[0].NewManifest, _ = json.Marshal(v.Workers[0].New)
				v.SHA = siteWorkerSnapshotHash(v)
			case "time":
				v.UpdatedAt = "invalid"
			case "foreign-runtime":
				v.Request.Site.PHPVersionID = "../../foreign"
				v.SHA = siteWorkerSnapshotHash(v)
			case "completed-receipt":
				v.Phase = "committed"
				v.Result.Status = "fake-success"
			case "link":
				target := filepath.Join(t.TempDir(), "record")
				os.WriteFile(target, b, 0600)
				os.Remove(path)
				os.Symlink(target, path)
			}
			if mode != "link" {
				b, _ = json.Marshal(v)
				os.WriteFile(path, b, 0600)
			}
			if _, e = readSiteWorkerTransactions(s.siteWorkerTransactionDir()); e == nil {
				t.Fatal("corrupt snapshot accepted")
			}
		})
	}
}
func TestSiteWorkerProbeNeverOverwritesUnknownFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "probe.php")
	if e := writeWorkerProbe(path, []byte("owned")); e != nil {
		t.Fatal(e)
	}
	if e := writeWorkerProbe(path, []byte("owned")); e != nil {
		t.Fatal(e)
	}
	if e := writeWorkerProbe(path, []byte("different")); e == nil {
		t.Fatal("overwrote unknown probe")
	}
	b, _ := os.ReadFile(path)
	if string(b) != "owned" {
		t.Fatal(string(b))
	}
}
func TestSiteAndWorkerAdmissionCannotPublishConflictingOperations(t *testing.T) {
	for n := 0; n < 20; n++ {
		s := New(Config{StateDir: t.TempDir()})
		s.siteApplyQueueStarted = true
		s.siteApplyQueueWake = make(chan struct{}, 1)
		s.phpWorkerQueueStarted = true
		s.phpWorkerQueueWake = make(chan struct{}, 1)
		in := siteApplyInput()
		w := operationWorker()
		w.SiteID = in.Site.ID
		start := make(chan struct{})
		errs := make(chan error, 2)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); <-start; _, e := s.enqueueSiteApply(in); errs <- e }()
		go func() { defer wg.Done(); <-start; _, e := s.enqueuePHPWorkerOperation(w, "stop", ""); errs <- e }()
		close(start)
		wg.Wait()
		close(errs)
		success := 0
		for e := range errs {
			if e == nil {
				success++
			}
		}
		if success != 1 {
			t.Fatal("conflicting queues published", success)
		}
	}
}
func TestSiteWorkerRecoveryDoesNotRunInsideQueueLock(t *testing.T) {
	s := New(Config{StateDir: t.TempDir()})
	v := snapshotFixture(t)
	if e := s.saveSiteWorkerTransaction(v); e != nil {
		t.Fatal(e)
	}
	// Recovery discovery only reads the durable snapshot. It never stops a process
	// or waits on HTTP while holding the receipt/query mutex during startup.
	s.Config.Run = func(context.Context, string, ...string) (string, error) {
		t.Fatal("discovery performed mutation")
		return "", nil
	}
	if found, e := s.siteWorkerRecoveryPending(v.Request); !found || e != nil {
		t.Fatal(found, e)
	}
}

func TestSiteWorkerEmptyFileSnapshotMatchesJSONRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "empty.conf")
	if e := os.WriteFile(p, []byte{}, 0600); e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(workerFileSnapshot{Exists: true, Data: []byte{}})
	var saved workerFileSnapshot
	if e := json.Unmarshal(raw, &saved); e != nil {
		t.Fatal(e)
	}
	if e := allowedSnapshotFile(p, saved, saved); e != nil {
		t.Fatal(e)
	}
	if e := allowedSnapshotFile(p, workerFileSnapshot{}, workerFileSnapshot{}); e == nil {
		t.Fatal("missing and empty conflated")
	}
}

func TestSiteWorkerExplicitRecoveryRetainsFrozenRequestAndNeverAcceptsMissingSnapshot(t *testing.T) {
	s := New(Config{StateDir: t.TempDir()})
	s.siteApplyQueueStarted = true
	s.siteApplyQueueWake = make(chan struct{}, 1)
	v := snapshotFixture(t)
	r := siteApplyRecord{SiteApplyOperation: core.SiteApplyOperation{ID: v.ID, JobID: v.Request.JobID, SiteID: v.Request.Site.ID, State: "needs_attention", CreatedAt: core.Now()}, Request: v.Request, RequestSHA: siteApplyHash(v.Request), Acknowledged: true}
	if e := s.saveSiteApply(r); e != nil {
		t.Fatal(e)
	}
	if _, e := s.recoverSiteApply(v.ID, v.Request.JobID); e == nil {
		t.Fatal("recovery without snapshot admitted")
	}
	if e := s.saveSiteWorkerTransaction(v); e != nil {
		t.Fatal(e)
	}
	if _, e := s.recoverSiteApply(v.ID, core.ID()); e == nil {
		t.Fatal("foreign job admitted")
	}
	got, e := s.recoverSiteApply(v.ID, v.Request.JobID)
	if e != nil || got.State != "queued" {
		t.Fatal(got, e)
	}
	records, e := readSiteApplyRecords(s.siteApplyDir())
	if e != nil || len(records) != 1 || !records[0].Recovery || records[0].Acknowledged || records[0].RequestSHA != r.RequestSHA {
		t.Fatal(records, e)
	}
	if _, e := s.recoverSiteApply(v.ID, v.Request.JobID); e != nil {
		t.Fatal("duplicate recovery not idempotent", e)
	}
	token := records[0].RecoveryID
	if _, e := s.recoverSiteApply(v.ID, v.Request.JobID, core.ID()); e == nil {
		t.Fatal("second recovery admitted while pending")
	}
	completed := records[0]
	completed.State, completed.Recovery, completed.Error = "failed", false, "restored"
	completed.Result = core.ApplyResult{Status: "running", Restored: true}
	if e := s.saveSiteApply(completed); e != nil {
		t.Fatal(e)
	}
	got, e = s.recoverSiteApply(v.ID, v.Request.JobID, token)
	if e != nil || got.State != "failed" || got.RecoveryID != token {
		t.Fatal("lost terminal ACK repeated compensation", got, e)
	}
	fresh := core.ID()
	got, e = s.recoverSiteApply(v.ID, v.Request.JobID, fresh)
	if e != nil || got.State != "queued" || got.RecoveryID != fresh {
		t.Fatal("new explicit compensation not admitted", got, e)
	}
	if _, e := s.recoverSiteApply(v.ID, v.Request.JobID, "invalid"); e == nil {
		t.Fatal("invalid recovery identity accepted")
	}
}
