//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
)

func intrusionBeforeRestartFilesFixture(t *testing.T) (*Service, *os.File, intrusionBackendGuard, []byte, intrusionBackendArm, *intrusionStartupFileControl, string) {
	return intrusionBeforeRestartFilesFixtureCold(t, false)
}

func intrusionBeforeRestartFilesFixtureCold(t *testing.T, publishCold bool) (*Service, *os.File, intrusionBackendGuard, []byte, intrusionBackendArm, *intrusionStartupFileControl, string) {
	t.Helper()
	s, lock, g, guard, arm, _, factory := intrusionColdFactoryFixture(t)
	if publishCold {
		ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
		if err := s.persistIntrusionColdTargetFactoryAt(ctx, lock, g, guard); err != nil {
			t.Fatal(err)
		}
	}
	c, err := s.openIntrusionStartupFileControl(lock, g, guard, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.boundary = func(context.Context) error {
		if err := s.intrusionBackendGuardIdentity(lock, g, guard); err != nil {
			return err
		}
		_, err := c.projectionForPublication()
		return err
	}
	return s, lock, g, guard, arm, c, factory
}

func TestIntrusionBeforeRestartReaderPreservesOriginalAcrossRetraction(t *testing.T) {
	s, lock, g, guard, _, c, _ := intrusionBeforeRestartFilesFixture(t)
	for _, name := range []string{"launcher", "service-dropin"} {
		if err := c.Publish(context.Background(), name); err != nil {
			t.Fatal(err)
		}
	}
	before, pins, err := s.readIntrusionStartupBeforeRestart(lock, g, guard)
	if err != nil || !before || len(pins) == 0 {
		t.Fatal(before, pins, err)
	}
	c.boundary = func(context.Context) error { _, err := c.projection(); return err }
	if err = c.Retract(context.Background()); err != nil {
		t.Fatal(err)
	}
	again, after, err := s.readIntrusionStartupBeforeRestart(lock, g, guard)
	if err != nil || !again || !reflect.DeepEqual(pins, after) {
		t.Fatal("original publication custody changed during its own rollback", again, err)
	}
}

func TestIntrusionBeforeRestartPresentDispatchNeverAuthorizesRollback(t *testing.T) {
	for _, kind := range []string{"stop-partial", "restart-ack-empty", "restart-link", "claim-directory", "accepted-empty", "loaded-partial", "unknown-handoff", "foreign-decision"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, guard, _, c, factory := intrusionBeforeRestartFilesFixture(t)
			for _, name := range []string{"launcher", "service-dropin"} {
				if err := c.Publish(context.Background(), name); err != nil {
					t.Fatal(err)
				}
			}
			base := filepath.Join(c.root.Name(), intrusionStartupDefinitionDirectory)
			if err := os.Mkdir(base, 0700); err != nil {
				t.Fatal(err)
			}
			leaf := filepath.Join(base, intrusionStartupStopLeaf)
			data := []byte("{")
			switch kind {
			case "restart-ack-empty":
				leaf = filepath.Join(base, intrusionStartupRestartAckLeaf)
				data = nil
			case "restart-link", "claim-directory", "unknown-handoff":
				base = filepath.Join(base, intrusionStartupHandoffDirectory)
				if err := os.Mkdir(base, 0700); err != nil {
					t.Fatal(err)
				}
				leaf = filepath.Join(base, map[string]string{"restart-link": intrusionStartupRestartLeaf, "claim-directory": intrusionStartupClaimLeaf, "unknown-handoff": "unknown.json"}[kind])
			case "accepted-empty", "loaded-partial", "foreign-decision":
				base = filepath.Join(base, intrusionStartupTargetDirectory)
				if err := os.Mkdir(base, 0700); err != nil {
					t.Fatal(err)
				}
				leaf = filepath.Join(base, map[string]string{"accepted-empty": intrusionStartupTargetAcceptedLeaf, "loaded-partial": intrusionStartupTargetLoadedLeaf, "foreign-decision": intrusionStartupTargetDecisionLeaf}[kind])
				if kind == "accepted-empty" {
					data = nil
				}
				if kind == "foreign-decision" {
					data = []byte("{}\n")
				}
			}
			var err error
			if kind == "restart-link" {
				err = os.Symlink("absent-retained", leaf)
			} else if kind == "claim-directory" {
				err = os.Mkdir(leaf, 0700)
			} else {
				err = os.WriteFile(leaf, data, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			original, _ := os.ReadFile(factory)
			info, err := os.Lstat(leaf)
			if err != nil {
				t.Fatal(err)
			}
			s.Config.Run = func(context.Context, string, ...string) (string, error) {
				t.Fatal("record-only rejection dispatched/queried runtime")
				return "", nil
			}
			s.Config.Inspect = s.Config.Run
			before, _, err := s.readIntrusionStartupBeforeRestart(lock, g, guard)
			if before || slices.Contains([]string{"unknown-handoff", "foreign-decision"}, kind) && err == nil {
				t.Fatal("dispatch/unknown custody admitted as pre-stop", kind, before, err)
			}
			if !slices.Contains([]string{"unknown-handoff", "foreign-decision"}, kind) && err != nil {
				t.Fatal("presence should select replacement-aware read without interpreting its bytes", err)
			}
			after, _ := os.ReadFile(factory)
			end, statErr := os.Lstat(leaf)
			if statErr != nil || !os.SameFile(info, end) || !bytes.Equal(original, after) {
				t.Fatal("unknown original record/factory changed", statErr)
			}
		})
	}
}

// Actual private publication/retraction and factory transitions, with fake
// systemd/F2B/kernel observations and NO native/gate records. This is not a
// live old-lease/Fail2ban recovery or independent observer acceptance.
func TestIntrusionBeforeRestartPrivateFilesAndFactoryRollback(t *testing.T) {
	s, lock, g, guard, arm, c, factory := intrusionBeforeRestartFilesFixtureCold(t, true)
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
	for _, name := range []string{"launcher", "service-dropin"} {
		if err := c.Publish(ctx, name); err != nil {
			t.Fatal(err)
		}
	}
	before, pins, err := s.readIntrusionStartupBeforeRestart(lock, g, guard)
	if err != nil || !before {
		t.Fatal(before, err)
	}
	intrusionColdFixtureFence(t, s, arm)
	oldRun := s.Config.Run
	s.Config.Run = func(ctx context.Context, program string, args ...string) (string, error) {
		if program == "/usr/bin/busctl" {
			for _, arg := range args {
				switch arg {
				case "GetNameOwner":
					return `{"type":"s","data":[":1.7"]}`, nil
				case "GetUnit":
					return `{"type":"o","data":["/org/freedesktop/systemd1/unit/fail2ban_2eservice"]}`, nil
				case "Job":
					return `{"type":"(uo)","data":[0,"/"]}`, nil
				}
			}
			t.Fatalf("unexpected systemd mutation in no-load fixture: %v", args)
		}
		return oldRun(ctx, program, args...)
	}
	if err = s.recoverIntrusionStartupBeforeRestart(ctx, lock, arm, guard, pins, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	status, err := s.inspectIntrusionFactoryTransition(g, guard)
	if err != nil || status.State != "before" || !status.RecoveryObserved || status.ObserverArmSHA256 == "" {
		t.Fatal(status, err)
	}
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	actual, _ := os.ReadFile(factory)
	if !bytes.Equal(actual, p.Observation.FactoryFile.Data) {
		t.Fatal("original factory not restored")
	}
	state := intrusionUpgradeInventory(t, s.Config.StateDir)
	security := intrusionUpgradeInventory(t, s.Config.SecurityDir)
	if err = s.recoverIntrusionStartupBeforeRestart(ctx, lock, arm, guard, pins, func(context.Context) error { return nil }); err != nil {
		t.Fatal("original interrupted controller readback", err)
	}
	if !reflect.DeepEqual(state, intrusionUpgradeInventory(t, s.Config.StateDir)) || !reflect.DeepEqual(security, intrusionUpgradeInventory(t, s.Config.SecurityDir)) {
		t.Fatal("completed original restore refreshed history")
	}
}

func TestIntrusionBeforeRestartRequiresIndependentBoundary(t *testing.T) {
	s := &Service{}
	stopped := errors.New("original observer boundary refused")
	if err := s.recoverIntrusionStartupBeforeRestart(context.Background(), nil, intrusionBackendArm{}, nil, intrusionStartupBeforeRestartRecords{}, nil); err == nil {
		t.Fatal("missing boundary accepted")
	}
	if err := s.recoverIntrusionStartupBeforeRestart(context.Background(), nil, intrusionBackendArm{}, nil, intrusionStartupBeforeRestartRecords{}, func(context.Context) error { return stopped }); !errors.Is(err, stopped) {
		t.Fatal("queried runtime before failed observer boundary", err)
	}
}
