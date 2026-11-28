//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func restoreQueueWait(t *testing.T, s *Service, in core.ApplyRequest) core.SiteApplyOperation {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for {
		v, err := s.siteApplyOperation(in.AttemptID)
		if err != nil {
			t.Fatal(err)
		}
		if !siteApplyPending(v.State) {
			return v
		}
		if time.Now().After(deadline) {
			t.Fatal("restore queue did not persist terminal receipt", v)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func restoreQueueACK(v core.SiteApplyOperation) core.SiteApplyAcknowledgement {
	return core.SiteApplyAcknowledgement{JobID: v.JobID, SiteID: v.SiteID, RequestSHA: v.RequestSHA, ReceiptSHA: core.SiteApplyReceiptSHA(v), State: v.State, RecoveryID: v.RecoveryID}
}

func restoreQueueStart(t *testing.T, s *Service) {
	t.Helper()
	if err := s.StartSiteApplyOperations(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { close(s.siteApplyQueueWake) })
}

func restoreQueueRecord(t *testing.T, s *Service, in core.ApplyRequest, state string) {
	t.Helper()
	v := siteApplyRecord{SiteApplyOperation: core.SiteApplyOperation{ID: in.AttemptID, JobID: in.JobID, SiteID: in.Site.ID, State: state, CreatedAt: core.Now()}, Request: in, RequestSHA: siteApplyHash(in)}
	if err := s.saveSiteApply(v); err != nil {
		t.Fatal(err)
	}
}

func TestNormalArchiveRestoreQueueDispatchesExactIntentAndRequiresFullACK(t *testing.T) {
	for _, source := range []string{"manifest", "legacy_transaction"} {
		t.Run(source, func(t *testing.T) {
			s, in, model := normalRestoreFixture(t, true, source, phpPoolIntent{true, false}, true)
			restoreQueueStart(t, s)
			accepted, err := s.enqueueSiteApply(in)
			if err != nil || accepted.ID != in.AttemptID || accepted.RequestSHA != siteApplyHash(in) {
				t.Fatal(accepted, err)
			}
			v := restoreQueueWait(t, s, in)
			if v.State != "succeeded" || v.Result.Status != "running" || v.Result.Restored || v.Error != "" || v.Acknowledged {
				t.Fatal(v)
			}
			tr, err := s.siteArchiveRestoreTransaction(in)
			if err != nil || tr == nil || tr.record.Phase != "awaiting_core" || model.states[model.old] != (phpPoolIntent{true, false}) {
				t.Fatal(tr, err, model.states)
			}
			if err = s.sharedSiteOperationsGuard(); err == nil {
				t.Fatal("terminal but unacknowledged restore lost Web protection")
			}
			if _, err = s.ackSiteApply(v.ID, v.JobID); err == nil {
				t.Fatal("legacy job-only ACK released restore")
			}
			bad := restoreQueueACK(v)
			bad.ReceiptSHA = core.Hash("another result")
			if _, err = s.ackSiteApply(v.ID, v.JobID, bad); err == nil {
				t.Fatal("wrong receipt ACK released restore")
			}
			acked, err := s.ackSiteApply(v.ID, v.JobID, restoreQueueACK(v))
			if err != nil || !acked.Acknowledged {
				t.Fatal(acked, err)
			}
			if err = s.sharedSiteOperationsGuard(); err != nil {
				t.Fatal("full ACK did not release restore", err)
			}
			if _, err = s.recoverSiteApply(v.ID, v.JobID, core.ID()); err == nil {
				t.Fatal("ACKed restore reopened for explicit recovery")
			}
			archive := core.ApplyRequest{Operation: "archive", AttemptID: core.ID(), JobID: core.ID(), Site: in.Site, Enabled: in.Enabled}
			if _, err = archiveSubmit(s, archive); err != nil {
				t.Fatal("subsequent archive failed", err)
			}
			duplicate, err := s.enqueueSiteApply(in)
			if err != nil || core.SiteApplyReceiptSHA(duplicate) != core.SiteApplyReceiptSHA(v) || !duplicate.Acknowledged {
				t.Fatal("cached old restore changed", duplicate, err)
			}
			if exists(tr.archive().directory()) || exists(tr.archive().config()) {
				t.Fatal("old attempt reopened later archive")
			}
		})
	}
}

func TestNormalArchiveRestoreQueueStartupCompensatesBeforeCommitAndFinishesAfter(t *testing.T) {
	for _, stage := range []string{"no-journal", "prepared", "directory", "committing", "one-source", "awaiting-core"} {
		t.Run(stage, func(t *testing.T) {
			s, in, model := normalRestoreFixture(t, true, "manifest", phpPoolIntent{true, true}, true)
			if stage != "no-journal" {
				tr := normalRestorePrepare(t, s, in)
				switch stage {
				case "directory":
					if err := tr.phase("restoring"); err != nil {
						t.Fatal(err)
					}
					if err := archiveRename(tr.archive().archivedDirectory(), tr.archive().directory()); err != nil {
						t.Fatal(err)
					}
				case "committing", "one-source", "awaiting-core":
					normalRestoreLiveBeforeCommit(t, tr)
					if stage == "one-source" {
						if err := os.MkdirAll(tr.sourceHistoryDir(), 0700); err != nil {
							t.Fatal(err)
						}
						if err := tr.phase("consuming"); err != nil {
							t.Fatal(err)
						}
						pairs, err := tr.sourceLocations()
						if err != nil {
							t.Fatal(err)
						}
						if err = archiveRename(pairs[0][0], pairs[0][1]); err != nil {
							t.Fatal(err)
						}
					} else if stage == "awaiting-core" {
						if err := tr.consumeSources(); err != nil {
							t.Fatal(err)
						}
					}
				}
			}
			restoreQueueRecord(t, s, in, "running")
			fresh := New(s.Config)
			restoreQueueStart(t, fresh)
			v := restoreQueueWait(t, fresh, in)
			precommit := stage == "no-journal" || stage == "prepared" || stage == "directory"
			tr, err := fresh.siteArchiveRestoreTransaction(in)
			if err != nil || tr == nil {
				t.Fatal(tr, err)
			}
			if precommit {
				if v.State != "failed" || v.Result.Status != "archived" || !v.Result.Restored || v.Error == "" || tr.record.Phase != "compensated" || model.states[model.old] != (phpPoolIntent{}) {
					t.Fatal("restart replayed original restore instead of compensating", v, tr.record.Phase, model.states)
				}
				if err = tr.archive().verifyArchivedReadOnly(context.Background()); err != nil {
					t.Fatal(err)
				}
			} else if v.State != "succeeded" || v.Result.Status != "running" || v.Result.Restored || v.Error != "" || tr.record.Phase != "awaiting_core" || model.states[model.old] != (phpPoolIntent{true, true}) {
				t.Fatal("committed restart did not recover forward", v, tr.record.Phase, model.states)
			}
			if _, err = fresh.ackSiteApply(v.ID, v.JobID, restoreQueueACK(v)); err != nil {
				t.Fatal(err)
			}
			if err = fresh.sharedSiteOperationsGuard(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestNormalArchiveRestoreQueueMissingUnwrittenSourceRetainsAttention(t *testing.T) {
	s, in, _ := normalRestoreFixture(t, false, "manifest", phpPoolIntent{}, true)
	if err := os.Remove(filepath.Join(s.siteArchiveManifestDir(), in.Site.ID+".json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(s.siteArchiveTransactionDir(), in.ArchiveRestore.SourceAttempt+".json")); err != nil {
		t.Fatal(err)
	}
	restoreQueueRecord(t, s, in, "running")
	fresh := New(s.Config)
	restoreQueueStart(t, fresh)
	v := restoreQueueWait(t, fresh, in)
	if v.State != "needs_attention" || v.Result.Restored || v.Error == "" {
		t.Fatal(v)
	}
	if _, err := fresh.ackSiteApply(v.ID, v.JobID, restoreQueueACK(v)); err == nil {
		t.Fatal("unproved result acknowledged")
	}
	if err := fresh.sharedSiteOperationsGuard(); err == nil {
		t.Fatal("unproved source protection cleared")
	}
}

func TestNormalArchiveRestoreQueueFinalizedBeforeACKSaveReopensExactHistory(t *testing.T) {
	s, in, _ := normalRestoreFixture(t, false, "manifest", phpPoolIntent{}, true)
	tr := normalRestorePrepare(t, s, in)
	result, err := tr.publish(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	v := siteApplyRecord{SiteApplyOperation: core.SiteApplyOperation{ID: in.AttemptID, JobID: in.JobID, SiteID: in.Site.ID, State: "succeeded", Result: result, CreatedAt: core.Now()}, Request: in, RequestSHA: siteApplyHash(in)}
	if err = s.saveSiteApply(v); err != nil {
		t.Fatal(err)
	}
	ack := restoreQueueACK(siteApplyReceipt(v))
	if err = tr.acknowledge(v, ack); err != nil {
		t.Fatal(err)
	}
	// Simulate exit before queue Acknowledged=true; Core must retry the exact
	// receipt and find the immutable finalized journal after a fresh open.
	fresh := New(s.Config)
	got, err := fresh.ackSiteApply(v.ID, v.JobID, ack)
	if err != nil || !got.Acknowledged {
		t.Fatal(got, err)
	}
	items, err := readSiteApplyRecords(fresh.siteApplyDir())
	if err != nil || len(items) != 1 || !items[0].Acknowledged {
		t.Fatal(items, err)
	}
	if err = fresh.retainSiteApplyHistory(items[0]); err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(filepath.Join(fresh.siteApplyDir(), v.ID+".json")); err != nil {
		t.Fatal(err)
	}
	got, err = fresh.ackSiteApply(v.ID, v.JobID, ack)
	if err != nil || !got.Acknowledged || core.SiteApplyReceiptSHA(got) != ack.ReceiptSHA {
		t.Fatal(got, err)
	}
	if _, err = fresh.ackSiteApply(v.ID, v.JobID); err == nil {
		t.Fatal("historical restore accepted job-only ACK")
	}
	bad := ack
	bad.RecoveryID = core.ID()
	if _, err = fresh.ackSiteApply(v.ID, v.JobID, bad); err == nil {
		t.Fatal("historical restore accepted another recovery ACK")
	}
	old, err := fresh.siteApplyHistory(v.ID)
	if err != nil || !reflect.DeepEqual(old.Request, in) {
		t.Fatal(old, err)
	}
	data, err := os.ReadFile(filepath.Join(fresh.siteArchiveRestoreHistoryDir(), in.AttemptID+".json"))
	var ledger siteArchiveRestoreRecord
	if err != nil || json.Unmarshal(data, &ledger) != nil || ledger.Phase != "finalized" || ledger.SHA != tr.record.SHA {
		t.Fatal("private journal history lost", err)
	}
}
