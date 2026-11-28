//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestIntrusionStartupTargetRecoveryKeepsLegacyRouting(t *testing.T) {
	for _, format := range []int{0, 1, 2, 3} {
		g := intrusionBackendGuard{}
		if format != 0 {
			g.Startup = &intrusionStartupPlan{Format: format}
		}
		owned, err := (&Service{}).recoverIntrusionStartupTarget(context.Background(), nil, intrusionBackendArm{Guard: g}, nil)
		if owned || err != nil {
			t.Fatal("legacy routing changed", format, owned, err)
		}
	}
}

func TestIntrusionStartupTargetRecoveryBeforeLeaseOnlyClosedAbsence(t *testing.T) {
	s, lock, _, guard, arm, _, factory := intrusionColdFactoryFixture(t)
	before, err := os.ReadFile(factory)
	if err != nil {
		t.Fatal(err)
	}
	s.Config.Run = func(context.Context, string, ...string) (string, error) {
		t.Fatal("early phase selection queried/dispatched runtime")
		return "", nil
	}
	s.Config.Inspect = s.Config.Run
	state := intrusionUpgradeInventory(t, s.Config.StateDir)
	security := intrusionUpgradeInventory(t, s.Config.SecurityDir)
	owned, err := s.recoverIntrusionStartupTarget(context.Background(), lock, arm, guard)
	if owned || err != nil {
		t.Fatal("original closed absence did not select before-lease", owned, err)
	}
	after, _ := os.ReadFile(factory)
	if !bytes.Equal(before, after) || !reflect.DeepEqual(state, intrusionUpgradeInventory(t, s.Config.StateDir)) || !reflect.DeepEqual(security, intrusionUpgradeInventory(t, s.Config.SecurityDir)) {
		t.Fatal("routing mutated factory or original records")
	}
}

func TestIntrusionStartupTargetRecoveryRejectsUnknownCustodyBeforeDispatch(t *testing.T) {
	for _, kind := range []string{"missing-plan", "wrong-arm-job", "wrong-arm-attempt", "wrong-arm-hash", "changed-guard", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, guard, arm, _, factory := intrusionColdFactoryFixture(t)
			ctx := context.Background()
			switch kind {
			case "missing-plan":
				file := filepath.Join(s.Config.StateDir, intrusionFactoryTransitionDirectory, g.ID+"-"+g.Attempt, "plan.json")
				if err := os.Rename(file, file+".retained"); err != nil {
					t.Fatal(err)
				}
			case "wrong-arm-job":
				arm.ID = g.Attempt
			case "wrong-arm-attempt":
				arm.Attempt = g.ID
			case "wrong-arm-hash":
				arm.GuardSHA256 = "unknown"
			case "changed-guard":
				guard = append(bytes.Clone(guard), '\n')
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			s.Config.Run = func(context.Context, string, ...string) (string, error) {
				t.Fatal("unknown custody queried/dispatched runtime")
				return "", nil
			}
			s.Config.Inspect = s.Config.Run
			state := intrusionUpgradeInventory(t, s.Config.StateDir)
			security := intrusionUpgradeInventory(t, s.Config.SecurityDir)
			before, _ := os.ReadFile(factory)
			owned, err := s.recoverIntrusionStartupTarget(ctx, lock, arm, guard)
			if !owned || err == nil {
				t.Fatal("unknown target custody fell through early/legacy cleanup", owned, err)
			}
			after, _ := os.ReadFile(factory)
			if !bytes.Equal(before, after) || !reflect.DeepEqual(state, intrusionUpgradeInventory(t, s.Config.StateDir)) || !reflect.DeepEqual(security, intrusionUpgradeInventory(t, s.Config.SecurityDir)) {
				t.Fatal("unknown recovery changed records or factory")
			}
		})
	}
}

func TestIntrusionStartupTargetRecoveryBoundaryCannotBeSkipped(t *testing.T) {
	_, g, guard, _, _, _, _, _, _ := intrusionStartupLoadedTargetFixture(t)
	arm := intrusionBackendArm{Guard: g}
	s := &Service{}
	if err := s.recoverIntrusionStartupLoadedTarget(context.Background(), nil, arm, guard, nil); err == nil {
		t.Fatal("target recovery accepted missing boundary")
	}
	stopped := errors.New("original private observer boundary stopped")
	if err := s.recoverIntrusionStartupLoadedTarget(context.Background(), nil, arm, guard, func(context.Context) error { return stopped }); !errors.Is(err, stopped) {
		t.Fatal("recovery read custody/native before failed observer boundary", err)
	}
}

func TestIntrusionStartupTargetRecoveryPartialStartupNeverSelectsEarly(t *testing.T) {
	for _, leaf := range []string{intrusionStartupGateDirectory, intrusionStartupProtectionDirectory, intrusionStartupFileDirectory} {
		for _, kind := range []string{"directory", "file", "symlink"} {
			t.Run(leaf+"/"+kind, func(t *testing.T) {
				s, lock, _, guard, arm, _, factory := intrusionColdFactoryFixture(t)
				path := filepath.Join(s.Config.SecurityDir, leaf)
				var err error
				switch kind {
				case "directory":
					err = os.Mkdir(path, 0700)
				case "file":
					err = os.WriteFile(path, []byte("partial original startup record\n"), 0600)
				case "symlink":
					err = os.Symlink("absent-original-retained", path)
				}
				if err != nil {
					t.Fatal(err)
				}
				s.Config.Run = func(context.Context, string, ...string) (string, error) {
					return "", errors.New("private runtime inspection refused")
				}
				s.Config.Inspect = s.Config.Run
				state := intrusionUpgradeInventory(t, s.Config.StateDir)
				before, _ := os.ReadFile(factory)
				entry, err := os.Lstat(path)
				if err != nil {
					t.Fatal(err)
				}
				owned, err := s.recoverIntrusionStartupTarget(context.Background(), lock, arm, guard)
				if !owned || err == nil {
					t.Fatal("partial/unsafe startup selected cold or legacy cleanup", owned, err)
				}
				after, _ := os.ReadFile(factory)
				end, statErr := os.Lstat(path)
				if statErr != nil || !os.SameFile(entry, end) || !bytes.Equal(before, after) || !reflect.DeepEqual(state, intrusionUpgradeInventory(t, s.Config.StateDir)) {
					t.Fatal("partial startup/factory/original transition records changed", statErr)
				}
			})
		}
	}
}
