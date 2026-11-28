//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

// Physical private files and immutable close receipts are actual; the live
// service/ticket/native checks used to create them are constructed adapters.
func TestIntrusionCurrentWorkspacePendingAndClosedHistory(t *testing.T) {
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
	c.lock.Close()
	c.s.Config.Run = func(context.Context, string, ...string) (string, error) {
		t.Fatal("workspace ran a mutation helper")
		return "", nil
	}
	c.s.Config.Inspect = func(context.Context, string, ...string) (string, error) {
		return "", errors.New("current health deliberately unknown")
	}
	view, e := c.s.inspectIntrusionWorkspace(context.Background())
	if e != nil || view.Pending == nil || view.Pending.State != "target_backend_recovered_pending_cleanup" || view.Pending.RecoveryPermitted || view.Current != nil || view.StateKnown {
		t.Fatal("target pending lost or promoted", view, e)
	}
	// A separate reader can still acquire SH; no attempted EX conversion.
	shared, e := c.s.intrusionObservationLock()
	if e != nil || shared == nil {
		t.Fatal(e)
	}
	shared.Close()
	c.lock, e = c.s.intrusionMutationLock()
	if e != nil {
		t.Fatal(e)
	}
	owner := core.ID()
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, owner)
	if e = c.s.completeIntrusionStartupCurrentTargetRecoveryWithChecks(ctx, c.lock, c.g, c.guard, f.retired, x.published, f.read, intrusionCurrentCloseComponentFinal); e != nil {
		t.Fatal(e)
	}
	c.lock.Close()
	before := intrusionUpgradeInventory(t, c.s.Config.SystemRoot)
	start := time.Now()
	view, e = c.s.inspectIntrusionWorkspace(context.Background())
	t.Logf("closed workspace wall elapsed %s", time.Since(start))
	if e != nil || view.Pending != nil || view.Current != nil || view.StateKnown || len(view.History) != 1 {
		t.Fatal("closed target workspace", view, e)
	}
	row := view.History[0]
	if row.ID != c.g.ID || row.State != intrusionStartupTargetTerminalState || row.RecoveryJobID != owner || row.RecoveryPermitted || row.FinishedAt == "" || row.SHA256 != hardeningJournalDigest(c.guard) {
		t.Fatal(row)
	}
	_, records, e := c.s.intrusionStartupClosingImage(c.g, x.published)
	if e != nil || row.FinishedAt != records.Receipt.ClosedAt {
		t.Fatal("reported preparation time instead of actual close", e)
	}
	encoded, _ := json.Marshal(view)
	for _, private := range []string{`"guard"`, `"kernel"`, `"current_tickets"`, `"authorization"`, `"original"`, `"installed"`, `"healthy"`} {
		if strings.Contains(string(encoded), private) {
			t.Fatal("private authority or false health leaked", private)
		}
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SystemRoot)) {
		t.Fatal("workspace changed private files")
	}
}

func TestIntrusionCurrentWorkspaceMissingClosureNeverBecomesHistory(t *testing.T) {
	x := intrusionCurrentCloseFixture(t)
	f, c := x.f, x.f.c
	owner := core.ID()
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, owner)
	if e := c.s.completeIntrusionStartupCurrentTargetRecoveryWithChecks(ctx, c.lock, c.g, c.guard, f.retired, x.published, f.read, intrusionCurrentCloseComponentFinal); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(c.s.Config.SecurityDir, intrusionStartupClosures, intrusionBackendOperationName(c.g), intrusionStartupCloseReceiptLeaf)
	if e := os.Remove(path); e != nil {
		t.Fatal(e)
	}
	before := intrusionUpgradeInventory(t, c.s.Config.SystemRoot)
	if _, _, e := c.s.intrusionBackendWorkspaceHistory(); e == nil {
		t.Fatal("missing synchronized receipt became closed history")
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SystemRoot)) {
		t.Fatal("GET repaired unknown history")
	}
}
