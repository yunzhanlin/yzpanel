//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestIntrusionFactoryCustodyRejectsMissingReservation(t *testing.T) {
	for _, kind := range []string{"state-parent", "factory-base", "attempt", "plan"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, guard, arm, _, _ := intrusionColdFactoryFixture(t)
			path := s.Config.StateDir
			switch kind {
			case "factory-base":
				path = filepath.Join(path, intrusionFactoryTransitionDirectory)
			case "attempt":
				path = filepath.Join(path, intrusionFactoryTransitionDirectory, g.ID+"-"+g.Attempt)
			case "plan":
				path = filepath.Join(path, intrusionFactoryTransitionDirectory, g.ID+"-"+g.Attempt, "plan.json")
			}
			retained := path + ".retained"
			if err := os.Rename(path, retained); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Rename(retained, path) })
			s.Config.Run = func(context.Context, string, ...string) (string, error) {
				t.Fatal("missing reservation queried or dispatched runtime")
				return "", nil
			}
			s.Config.Inspect = s.Config.Run
			err := s.recoverIntrusionColdFactoryBeforeLease(context.Background(), lock, arm, guard)
			if err == nil || !strings.Contains(err.Error(), "预留缺失或未知") {
				t.Fatal("lost reservation treated as noop", err)
			}
		})
	}
}

func TestIntrusionFactoryCustodyRejectsIdenticalPublishedReplacement(t *testing.T) {
	s, lock, g, guard, arm, _, factory := intrusionColdFactoryFixture(t)
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		record, recordErr := os.ReadFile(filepath.Join(s.Config.StateDir, intrusionFactoryTransitionDirectory, g.ID+"-"+g.Attempt, "forward.stage.json"))
		intent, intentErr := os.ReadFile(filepath.Join(s.Config.StateDir, intrusionFactoryTransitionDirectory, g.ID+"-"+g.Attempt, "forward.intent.json"))
		pin, pinErr := s.readIntrusionFactoryFilePin("diagnostic-current")
		t.Logf("original guard time=%s; now=%s; intent=%s readErr=%v; stage=%s readErr=%v; current=%+v readErr=%v", g.StartedAt, time.Now().UTC().Format(time.RFC3339Nano), intent, intentErr, record, recordErr, pin, pinErr)
	})
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
	if err := s.persistIntrusionColdTargetFactoryAt(ctx, lock, g, guard); err != nil {
		t.Fatal(err)
	}
	status, err := s.inspectIntrusionFactoryTransition(g, guard)
	if err != nil || !status.ForwardOwned || !status.ForwardObserved {
		t.Fatal(status, err)
	}
	if _, err = s.readIntrusionStartupTargetFactory(g, guard); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(factory)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(factory, factory+".administrator"); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(factory, data, 0644); err != nil {
		t.Fatal(err)
	}
	// The source runner has umask 0077. Preserve the actual target mode so
	// this case isolates inode substitution, not a different-mode image.
	if err = os.Chmod(factory, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err = s.inspectIntrusionFactoryTransition(g, guard); err == nil {
		t.Fatal("foreign same-byte inode adopted")
	}
	if _, err = s.readIntrusionStartupTargetFactory(g, guard); err == nil {
		t.Fatal("target credential admitted a substituted factory")
	}
	intrusionColdFixtureFence(t, s, arm)
	if err = s.restoreIntrusionColdFactoryAt(ctx, lock, arm, guard, func(context.Context) error { return nil }); err == nil {
		t.Fatal("foreign target overwritten")
	}
	after, _ := os.ReadFile(factory)
	if !bytes.Equal(after, data) {
		t.Fatal("foreign target changed")
	}
}

func TestIntrusionFactoryCustodyUnpublishedStageRestoresWithoutRewrite(t *testing.T) {
	for _, partial := range []bool{false, true} {
		t.Run(map[bool]string{false: "complete", true: "partial-record"}[partial], func(t *testing.T) {
			s, lock, g, guard, arm, _, factory := intrusionColdFactoryFixture(t)
			ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
			before, err := s.readIntrusionColdFactoryPin()
			if err != nil {
				t.Fatal(err)
			}
			cause := errors.New("constructed interruption after durable stage before rename")
			err = s.transitionIntrusionFactory(ctx, lock, g, guard, "", func(_ context.Context, _, stage string) error {
				if stage != "" {
					return cause
				}
				return nil
			})
			if !errors.Is(err, cause) {
				t.Fatal(err)
			}
			leaf := ".panel-factory-" + g.ID + "-" + g.Attempt + ".tmp"
			stage, err := s.readIntrusionFactoryStagePin(leaf)
			if err != nil {
				t.Fatal(err)
			}
			r, _, err := s.intrusionFactoryTransitionRoot(g, false)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			if partial {
				if err = r.WriteFile("forward.stage.json", []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			original := intrusionUpgradeInventory(t, s.Config.StateDir)
			intrusionColdFixtureFence(t, s, arm)
			err = s.restoreIntrusionColdFactoryAt(ctx, lock, arm, guard, func(context.Context) error { return nil })
			if partial {
				if err == nil || !reflect.DeepEqual(original, intrusionUpgradeInventory(t, s.Config.StateDir)) {
					t.Fatal("partial custody repaired/replayed", err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				status, err := s.inspectIntrusionFactoryTransition(g, guard)
				if err != nil || status.State != "before" || !status.RecoveryObserved || status.ForwardObserved {
					t.Fatal(status, err)
				}
				if _, err = r.Lstat("forward.observed.json"); !os.IsNotExist(err) {
					t.Fatal("unknown forward converted to success", err)
				}
			}
			after, err := s.readIntrusionColdFactoryPin()
			if err != nil || after != before {
				t.Fatal("unchanged original file rewritten", factory, err)
			}
			again, err := s.readIntrusionFactoryStagePin(leaf)
			if err != nil || again != stage {
				t.Fatal("original unrenamed stage changed", err)
			}
		})
	}
}
