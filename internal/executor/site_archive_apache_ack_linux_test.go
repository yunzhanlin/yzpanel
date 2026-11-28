//go:build linux

package executor

import (
	"context"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func apacheArchiveACKFixture(t *testing.T, outcome string) (*Service, siteApplyRecord) {
	t.Helper()
	tr, release, model := apacheArchiveSnapshotFixture(t, true, true)
	var result core.ApplyResult
	var err error
	if outcome == "before-preparation" {
		result = core.ApplyResult{Status: "running", Restored: true, Steps: []core.Step{}}
		err = errors.New("preparation rejected before journal")
	} else {
		prepareApacheArchiveFixture(t, tr, release)
		if outcome == "compensated" {
			model.restartFailures = 1
		}
		result, err = tr.publish(context.Background())
	}
	v := siteApplyRecord{SiteApplyOperation: core.SiteApplyOperation{ID: tr.record.Request.AttemptID, JobID: tr.record.Request.JobID, SiteID: tr.record.Request.Site.ID, State: "succeeded", Result: result, CreatedAt: core.Now()}, Request: tr.record.Request, RequestSHA: siteApplyHash(tr.record.Request)}
	if outcome != "committed" {
		if err == nil {
			t.Fatal("failed fixture succeeded")
		}
		v.State, v.Error = "failed", err.Error()
	} else if err != nil {
		t.Fatal(err)
	}
	if err = tr.s.saveSiteApply(v); err != nil {
		t.Fatal(err)
	}
	base := tr.s.Config.Run
	tr.s.Config.Run = func(ctx context.Context, bin string, args ...string) (string, error) {
		if bin != "/usr/bin/systemctl" || len(args) != 2 || args[1] != "panel-apache" || args[0] != "is-active" && args[0] != "is-enabled" {
			t.Fatal("ACK performed a mutation or command validation", bin, args)
		}
		return base(ctx, bin, args...)
	}
	tr.s.siteApplyQueueStarted = true
	tr.s.siteApplyQueueWake = make(chan struct{}, 1)
	return tr.s, v
}

func TestApacheArchiveACKRequiresFullReceiptAndReadOnlyEvidence(t *testing.T) {
	for _, outcome := range []string{"committed", "compensated", "before-preparation"} {
		t.Run(outcome, func(t *testing.T) {
			s, v := apacheArchiveACKFixture(t, outcome)
			if err := s.sharedSiteOperationsGuard(); err == nil {
				t.Fatal("unacknowledged terminal archive released shared guard")
			}
			if err := s.checkPanelAccessRecoveryState(); err == nil {
				t.Fatal("unacknowledged terminal archive allowed the installed update checker")
			}
			if _, err := s.enqueueSiteApply(siteApplyInput()); err == nil {
				t.Fatal("unacknowledged archive admitted another writer")
			}
			before := archiveInventoryTree(t, filepath.Dir(s.Config.StateDir))
			if _, err := s.ackSiteApply(v.ID, v.JobID); err == nil {
				t.Fatal("job-only ACK accepted")
			}
			bad := restoreQueueACK(siteApplyReceipt(v))
			bad.ReceiptSHA = core.Hash("changed outcome")
			if _, err := s.ackSiteApply(v.ID, v.JobID, bad); err == nil {
				t.Fatal("mismatched ACK accepted")
			}
			if after := archiveInventoryTree(t, filepath.Dir(s.Config.StateDir)); !reflect.DeepEqual(before, after) {
				t.Fatal("rejected ACK changed files")
			}
			acked, err := s.ackSiteApply(v.ID, v.JobID, restoreQueueACK(siteApplyReceipt(v)))
			if err != nil || !acked.Acknowledged {
				t.Fatal(acked, err)
			}
			if err = s.sharedSiteOperationsGuard(); err != nil {
				t.Fatal("complete ACK did not release guard", err)
			}
			if err = s.checkPanelAccessRecoveryState(); err != nil {
				t.Fatal("complete ACK did not release the installed update checker", err)
			}
			// Later legitimate peer changes must not cause cached ACK replay to
			// reopen or revalidate an already acknowledged old shared snapshot.
			if err = os.WriteFile(s.Config.ApacheSiteConfig, []byte("later peer configuration"), 0640); err != nil {
				t.Fatal(err)
			}
			if _, err = s.ackSiteApply(v.ID, v.JobID, restoreQueueACK(siteApplyReceipt(v))); err != nil {
				t.Fatal("cached ACK replay failed", err)
			}
		})
	}
}

func TestApacheArchiveACKRetainsProtectionOnChangedSharedSource(t *testing.T) {
	for _, outcome := range []string{"committed", "compensated", "before-preparation"} {
		t.Run(outcome, func(t *testing.T) {
			s, v := apacheArchiveACKFixture(t, outcome)
			path := s.Config.ApacheSiteConfig
			if outcome == "before-preparation" {
				path = filepath.Join(s.Config.SitesDir, v.SiteID, ".panel-site.json")
			}
			if err := os.WriteFile(path, []byte("foreign material"), 0640); err != nil {
				t.Fatal(err)
			}
			before := archiveInventoryTree(t, filepath.Dir(s.Config.StateDir))
			if _, err := s.ackSiteApply(v.ID, v.JobID, restoreQueueACK(siteApplyReceipt(v))); err == nil {
				t.Fatal("changed source released ACK")
			}
			if after := archiveInventoryTree(t, filepath.Dir(s.Config.StateDir)); !reflect.DeepEqual(before, after) {
				t.Fatal("failed ACK overwrote material")
			}
			current, err := s.siteApplyOperation(v.ID)
			if err != nil || current.Acknowledged {
				t.Fatal(current, err)
			}
			if err = s.sharedSiteOperationsGuard(); err == nil {
				t.Fatal("failed ACK released shared guard")
			}
		})
	}
}
