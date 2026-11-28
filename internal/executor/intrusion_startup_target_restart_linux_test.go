//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"local/panel/internal/core"
)

func TestIntrusionStartupTargetRestartBindingIsReadOnly(t *testing.T) {
	_, s, lock, g, guard, _ := intrusionTargetDecisionControlProfileFixture(t, false, 1)
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
	if err := s.prepareIntrusionStartupTargetDecision(ctx, lock, g, guard, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	before := intrusionUpgradeInventory(t, s.Config.SecurityDir)
	check, err := s.bindIntrusionStartupTargetRestart(ctx, lock, g, guard)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = check(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SecurityDir)) {
		t.Fatal("pre-restart observation changed original evidence")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err = check(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled dispatch boundary admitted", err)
	}
	if err = check(context.WithValue(ctx, intrusionJobContextKey{}, core.ID())); err == nil {
		t.Fatal("foreign original task admitted")
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SecurityDir)) {
		t.Fatal("rejected observations rewrote original evidence")
	}
}

// Only private files and the fixed original graph are real here. Source
// service/PID/kernel observations remain constructed, never native acceptance.
func TestIntrusionStartupTargetRestartBindingRejectsChangedCustody(t *testing.T) {
	for _, kind := range []string{"same-bytes-new-inode", "partial-decision", "unsafe-mode", "unknown-record", "accepted-before-dispatch", "changed-target", "same-target-new-inode", "changed-factory-receipt"} {
		t.Run(kind, func(t *testing.T) {
			_, s, lock, g, guard, _ := intrusionTargetDecisionControlProfileFixture(t, false, 1)
			ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
			if err := s.prepareIntrusionStartupTargetDecision(ctx, lock, g, guard, func(context.Context) error { return nil }); err != nil {
				t.Fatal(err)
			}
			check, err := s.bindIntrusionStartupTargetRestart(ctx, lock, g, guard)
			if err != nil {
				t.Fatal(err)
			}
			target, _, err := s.intrusionStartupTargetRoot(g, false)
			if err != nil {
				t.Fatal(err)
			}
			defer target.Close()
			decisionPath := filepath.Join(target.Name(), intrusionStartupTargetDecisionLeaf)
			replace := func(path string) {
				original, e := os.ReadFile(path)
				if e != nil {
					t.Fatal(e)
				}
				info, e := os.Stat(path)
				if e != nil {
					t.Fatal(e)
				}
				// Keep old inode alive so the replacement cannot reuse it.
				old, e := os.Open(path)
				if e != nil {
					t.Fatal(e)
				}
				defer old.Close()
				if e = os.Remove(path); e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(path, original, info.Mode().Perm()); e != nil {
					t.Fatal(e)
				}
			}
			switch kind {
			case "same-bytes-new-inode":
				replace(decisionPath)
			case "partial-decision":
				err = os.WriteFile(decisionPath, []byte("{"), 0600)
			case "unsafe-mode":
				err = os.Chmod(decisionPath, 0644)
			case "unknown-record":
				err = target.WriteFile("unknown.json", []byte("{}"), 0600)
			case "accepted-before-dispatch":
				err = target.WriteFile(intrusionStartupTargetAcceptedLeaf, []byte("{}"), 0600)
			case "changed-target":
				path := s.systemPath("/etc/fail2ban/jail.d/" + intrusionFactoryBaseName)
				err = os.WriteFile(path, []byte("[foreign]\nenabled=true\n"), 0600)
			case "same-target-new-inode":
				replace(s.systemPath("/etc/fail2ban/jail.d/" + intrusionFactoryBaseName))
			case "changed-factory-receipt":
				path := filepath.Join(s.Config.StateDir, intrusionFactoryTransitionDirectory, g.ID+"-"+g.Attempt, "forward.observed.json")
				err = os.WriteFile(path, []byte("{}"), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			before := intrusionUpgradeInventory(t, s.Config.SecurityDir)
			if err = check(ctx); err == nil {
				t.Fatal("changed/partial original custody accepted")
			}
			if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SecurityDir)) {
				t.Fatal("refusal repaired or replaced evidence")
			}
		})
	}
}
