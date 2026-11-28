//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"local/panel/internal/core"
)

func TestIntrusionCurrentRecoveryOwnerEncodingCompatibility(t *testing.T) {
	g := intrusionBackendGuard{ID: core.ID(), Attempt: core.ID()}
	old := intrusionStartupCloseAuthorization{Format: 1, Kind: "current-target-close-v1"}
	raw, e := json.Marshal(old)
	if e != nil || bytes.Contains(raw, []byte("recovery_job_id")) || !intrusionStartupCloseAuthorizationVersion(old, g) {
		t.Fatal("legacy wire changed", e)
	}
	owner := core.ID()
	for _, tc := range []struct {
		name     string
		format   int
		kind, id string
		valid    bool
	}{
		{"new-owner", 2, "current-target-close-v2", owner, true},
		{"missing-owner", 2, "current-target-close-v2", "", false},
		{"original-job", 2, "current-target-close-v2", g.ID, false},
		{"attempt", 2, "current-target-close-v2", g.Attempt, false},
		{"old-with-owner", 1, "current-target-close-v1", owner, false},
		{"mixed-version", 2, "current-target-close-v1", owner, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := old
			a.Format, a.Kind, a.RecoveryJobID = tc.format, tc.kind, tc.id
			if intrusionStartupCloseAuthorizationVersion(a, g) != tc.valid {
				t.Fatal(a)
			}
		})
	}
}

// Private files/retirement are actual. The current process/ticket/native read
// adapters are constructed, not an installed Root/native migration proof.
func TestIntrusionCurrentRecoveryNormalRoutingAndOwnedReceipt(t *testing.T) {
	x := intrusionCurrentCloseFixture(t)
	f, c := x.f, x.f.c
	r, e := c.s.intrusionBackendArchive(true)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(r.Name(), c.g.ID+".json"), c.g.Preparation, 0600); e != nil {
		t.Fatal(e)
	}
	r.Close()
	initial := bytes.Clone(x.published.candidate.raw)
	owner := core.ID()
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, owner)
	before, e := c.s.intrusionBackendJobReceipt(c.g.ID, c.guard)
	if e != nil || before.State != "pending" || before.RecoveryJobID != "" {
		t.Fatal(before, e)
	}
	noArchive := func(context.Context, *os.File, intrusionBackendGuard, []byte) (intrusionStartupProtocolTargetArchive, error) {
		t.Fatal("existing terminal recaptured archive")
		return intrusionStartupProtocolTargetArchive{}, nil
	}
	noRetire := func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive) (intrusionStartupRetiredTargetArchive, error) {
		t.Fatal("existing terminal repeated retirement")
		return intrusionStartupRetiredTargetArchive{}, nil
	}
	noPublish := func(context.Context, *os.File, intrusionBackendGuard, []byte, string, intrusionStartupRetiredTargetArchive) (intrusionStartupPublishedCurrentTargetTerminal, error) {
		t.Fatal("existing terminal republished")
		return intrusionStartupPublishedCurrentTargetTerminal{}, nil
	}
	complete := func(ctx context.Context, l *os.File, g intrusionBackendGuard, b []byte, a intrusionStartupRetiredTargetArchive, p intrusionStartupPublishedCurrentTargetTerminal) error {
		return c.s.completeIntrusionStartupCurrentTargetRecoveryWithChecks(ctx, l, g, b, a, p, f.read, intrusionCurrentCloseComponentFinal)
	}
	ops := intrusionCurrentRecoveryOperations{noArchive, noRetire, noPublish, complete}
	handled, e := c.s.recoverIntrusionStartupCurrentTargetWithOperations(ctx, c.lock, c.g.ID, hardeningJournalDigest(c.guard), owner, func(string) {}, ops)
	if !handled || e != nil {
		t.Fatal("normal target route", handled, e)
	}
	after, e := c.s.intrusionBackendJobReceipt(c.g.ID, nil)
	if e != nil || after.State != intrusionStartupTargetTerminalState || after.RecoveryJobID != owner || after.JobID != c.g.ID || after.PlanSHA256 != hardeningJournalDigest(c.guard) || after.Version != "" || after.Settings != nil {
		t.Fatal(after, e)
	}
	actual, _, e := c.s.readIntrusionStartupTargetTerminal(c.g.ID)
	if e != nil || !bytes.Equal(actual.raw, initial) || actual.record.RecoveryJobID != x.published.candidate.record.RecoveryJobID || actual.record.RecoveryJobID == owner {
		t.Fatal("original terminal overwritten", e)
	}
	baseline := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
	// The fixed normal entry can re-observe complete originals without any
	// service/native action. It does not credit a different recovery job.
	handled, e = c.s.recoverIntrusionStartupCurrentTargetOperation(ctx, c.lock, c.g.ID, after.PlanSHA256, owner, func(string) {})
	if !handled || e != nil {
		t.Fatal("fixed entry closed read", e)
	}
	foreign := core.ID()
	foreignCtx := context.WithValue(context.Background(), intrusionJobContextKey{}, foreign)
	if h, e := c.s.recoverIntrusionStartupCurrentTargetWithOperations(foreignCtx, c.lock, c.g.ID, after.PlanSHA256, foreign, func(string) {}, ops); !h || e == nil {
		t.Fatal("foreign owner stole closure", h, e)
	}
	if !reflect.DeepEqual(baseline, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("closed observation changed history")
	}
}

func TestIntrusionCurrentRecoveryPostUnlinkUnknownKeepsOriginalOwner(t *testing.T) {
	x := intrusionCurrentCloseFixture(t)
	f, c := x.f, x.f.c
	owner := core.ID()
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, owner)
	unknown := errors.New("private post-unlink callback; not Root kill or TCP")
	final := func(_ context.Context, _ intrusionStartupCurrentTargetHealth, finish func() error) error {
		if e := finish(); e != nil {
			return e
		}
		return unknown
	}
	if e := c.s.completeIntrusionStartupCurrentTargetRecoveryWithChecks(ctx, c.lock, c.g, c.guard, f.retired, x.published, f.read, final); !errors.Is(e, unknown) {
		t.Fatal(e)
	}
	// First final callback is the factory move. Complete its immutable receipt
	// explicitly, then lose only the pending unlink acknowledgement.
	if e := c.s.retireIntrusionStartupTargetFactoryWithChecks(ctx, c.lock, c.g, c.guard, f.retired, x.published, f.read, intrusionCurrentCloseComponentFinal); e != nil {
		t.Fatal(e)
	}
	if e := c.s.closeIntrusionStartupCurrentTargetPendingWithChecks(ctx, c.lock, c.g, c.guard, f.retired, x.published, f.read, final); !errors.Is(e, unknown) {
		t.Fatal(e)
	}
	_, before, e := c.s.intrusionStartupClosingImage(c.g, x.published)
	if e != nil || !before.AuthPin.Exists || before.ReceiptPin.Exists || before.Authorization.RecoveryJobID != owner {
		t.Fatal(before, e)
	}
	baseline := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
	foreign := context.WithValue(context.Background(), intrusionJobContextKey{}, core.ID())
	if e := c.s.completeIntrusionStartupCurrentTargetRecoveryWithChecks(foreign, c.lock, c.g, c.guard, f.retired, x.published, f.read, intrusionCurrentCloseComponentFinal); e == nil {
		t.Fatal("unknown outcome stolen")
	}
	if !reflect.DeepEqual(baseline, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("foreign owner wrote history")
	}
	noRead := func(context.Context, *os.File, intrusionBackendGuard, []byte, intrusionStartupProtocolTargetArchive, *os.Root) (intrusionStartupCurrentTargetHealth, error) {
		t.Fatal("metadata finish replayed native read")
		return intrusionStartupCurrentTargetHealth{}, nil
	}
	noFinal := func(context.Context, intrusionStartupCurrentTargetHealth, func() error) error {
		t.Fatal("metadata finish replayed native action")
		return nil
	}
	if e := c.s.completeIntrusionStartupCurrentTargetRecoveryWithChecks(ctx, c.lock, c.g, c.guard, f.retired, x.published, noRead, noFinal); e != nil {
		t.Fatal(e)
	}
	_, after, e := c.s.intrusionStartupClosingImage(c.g, x.published)
	if e != nil || !after.ReceiptPin.Exists || after.AuthPin != before.AuthPin || !bytes.Equal(after.AuthRaw, before.AuthRaw) {
		t.Fatal("original authorization changed", e)
	}
}
