//go:build linux

package executor

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestSiteApplyRecoveryCommandFailureKeepsNeedsAttention(t *testing.T) {
	s := testService(t, func(context.Context, string, ...string) (string, error) {
		return "inactive", errors.New("injected validation or recovery command failure")
	})
	if e := s.StartSiteApplyOperations(); e != nil {
		t.Fatal(e)
	}
	in := siteApplyInput()
	if _, e := s.enqueueSiteApply(in); e != nil {
		t.Fatal(e)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		got, e := s.siteApplyOperation(in.AttemptID)
		if e != nil {
			t.Fatal(e)
		}
		if got.State != "queued" && got.State != "running" {
			if got.State != "needs_attention" || got.Result.Restored || got.Error == "" {
				t.Fatal(got)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("recovery failure not persisted")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if e := s.siteApplyGuard(in.Site.ID, ""); e == nil {
		t.Fatal("unverified restoration lost its guard")
	}
}
