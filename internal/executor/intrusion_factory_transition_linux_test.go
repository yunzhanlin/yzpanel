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

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

func intrusionFactoryTransitionFixture(t *testing.T) (*Service, *os.File, intrusionBackendGuard, []byte, string) {
	t.Helper()
	s, lock, g := intrusionBackendGuardFixture(t)
	raw, e := s.intrusionBackendGuardStore(lock, g)
	if e != nil {
		t.Fatal(e)
	}
	return s, lock, g, raw, s.systemPath("/etc/fail2ban/jail.d/" + intrusionFactoryBaseName)
}

func TestIntrusionFactoryTargetPersistsAndExplicitRestorePreservesOriginalGuard(t *testing.T) {
	s, lock, g, raw, path := intrusionFactoryTransitionFixture(t)
	plan, _, e := intrusionFactoryTransitionDerive(g, raw)
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
	boundary := func(context.Context, string, string) error { return nil }
	if e = s.transitionIntrusionFactory(ctx, lock, g, raw, "", boundary); e != nil {
		t.Fatal(e)
	}
	target, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(target, plan.Target.Data) {
		t.Fatal("target file not persisted", e)
	}
	status, e := s.inspectIntrusionFactoryTransition(g, raw)
	if e != nil || status.State != "target" || !status.ForwardObserved || !status.ForwardIntent || status.RecoveryObserved {
		t.Fatal(status, e)
	}
	before := intrusionUpgradeInventory(t, s.Config.StateDir)
	if e = s.transitionIntrusionFactory(ctx, lock, g, raw, "", boundary); e == nil {
		t.Fatal("forward replay accepted")
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.StateDir)) {
		t.Fatal("replay refreshed original records")
	}
	recovery := core.ID()
	rctx := context.WithValue(context.Background(), intrusionJobContextKey{}, recovery)
	if e = s.transitionIntrusionFactory(rctx, lock, g, raw, recovery, boundary); e != nil {
		t.Fatal(e)
	}
	status, e = s.inspectIntrusionFactoryTransition(g, raw)
	if e != nil || status.State != "before" || !status.RecoveryObserved || status.RecoveryJobID != recovery {
		t.Fatal(status, e)
	}
	current, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(current, plan.Before.Data) {
		t.Fatal("original file not restored", e)
	}
	before = intrusionUpgradeInventory(t, s.Config.StateDir)
	if e = s.transitionIntrusionFactory(rctx, lock, g, raw, recovery, boundary); e != nil {
		t.Fatal(e)
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.StateDir)) {
		t.Fatal("recovery observation refreshed original records")
	}
	_, pending, e := s.intrusionBackendGuardPending()
	if e != nil || !bytes.Equal(raw, pending) {
		t.Fatal("file operation closed or rewrote original backend guard", e)
	}
	if e = s.intrusionFactoryTransitionPending(); e == nil {
		t.Fatal("file observation incorrectly closed whole migration")
	}
}

func TestIntrusionFactoryPostRenameFailureIsObservedWithoutInventingACK(t *testing.T) {
	s, lock, g, raw, path := intrusionFactoryTransitionFixture(t)
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
	cause := errors.New("fixture interruption after rename before observation")
	boundary := func(_ context.Context, state, stage string) error {
		if state == "target" && stage == "" {
			return cause
		}
		return nil
	}
	if e := s.transitionIntrusionFactory(ctx, lock, g, raw, "", boundary); !errors.Is(e, cause) {
		t.Fatal(e)
	}
	status, e := s.inspectIntrusionFactoryTransition(g, raw)
	if e != nil || status.State != "target" || status.ForwardObserved {
		t.Fatal("lost confirmation promoted", status, e)
	}
	root, _, e := s.intrusionFactoryTransitionRoot(g, false)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	intent, pin, e := intrusionRejoinRead(root, "forward.intent.json", "forward.intent.json", 8192)
	if e != nil {
		t.Fatal(e)
	}
	recovery := core.ID()
	rctx := context.WithValue(context.Background(), intrusionJobContextKey{}, recovery)
	if e = s.transitionIntrusionFactory(rctx, lock, g, raw, recovery, func(context.Context, string, string) error { return nil }); e != nil {
		t.Fatal(e)
	}
	again, pinAgain, e := intrusionRejoinRead(root, "forward.intent.json", "forward.intent.json", 8192)
	if e != nil || !bytes.Equal(intent, again) || pin != pinAgain {
		t.Fatal("original failed intent changed", e)
	}
	if _, e = root.Lstat("forward.observed.json"); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("invented forward ACK", e)
	}
	plan, _, e := intrusionFactoryTransitionDerive(g, raw)
	if e != nil {
		t.Fatal(e)
	}
	data, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(data, plan.Before.Data) {
		t.Fatal(e)
	}
}

func TestIntrusionFactoryBoundaryRefusalAndForeignWriteRetainEvidence(t *testing.T) {
	for _, kind := range []string{"cancel", "foreign", "changed-guard", "nil-boundary", "wrong-job"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, raw, path := intrusionFactoryTransitionFixture(t)
			original, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			ctx, cancel := context.WithCancel(context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID))
			defer cancel()
			boundary := func(_ context.Context, _ string, stage string) error {
				if stage == "" {
					return nil
				}
				switch kind {
				case "cancel":
					cancel()
				case "foreign":
					if e := os.WriteFile(path, []byte("# administrator third state\n"), 0644); e != nil {
						t.Fatal(e)
					}
				case "changed-guard":
					if e := os.WriteFile(filepath.Join(s.Config.SecurityDir, intrusionPendingName), []byte("{"), 0600); e != nil {
						t.Fatal(e)
					}
				}
				return nil
			}
			if kind == "nil-boundary" {
				boundary = nil
			}
			if kind == "wrong-job" {
				ctx = context.WithValue(ctx, intrusionJobContextKey{}, core.ID())
			}
			if e = s.transitionIntrusionFactory(ctx, lock, g, raw, "", boundary); e == nil {
				t.Fatal("unverified factory write accepted")
			}
			got, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			want := original
			if kind == "foreign" {
				want = []byte("# administrator third state\n")
			}
			if !bytes.Equal(got, want) {
				t.Fatal("overwrote original or administrator data")
			}
			if kind == "cancel" || kind == "foreign" || kind == "changed-guard" {
				stage := filepath.Join(filepath.Dir(path), ".panel-factory-"+g.ID+"-"+g.Attempt+".tmp")
				if _, e = os.Lstat(stage); e != nil {
					t.Fatal("partial evidence not retained", e)
				}
			}
		})
	}
}

func TestIntrusionFactoryCorruptIntentCannotRestoreOrAdvance(t *testing.T) {
	s, lock, g, raw, path := intrusionFactoryTransitionFixture(t)
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
	if e := s.transitionIntrusionFactory(ctx, lock, g, raw, "", func(context.Context, string, string) error { return nil }); e != nil {
		t.Fatal(e)
	}
	root, _, e := s.intrusionFactoryTransitionRoot(g, false)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	if e = root.WriteFile("forward.intent.json", []byte("{"), 0600); e != nil {
		t.Fatal(e)
	}
	before, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	recovery := core.ID()
	rctx := context.WithValue(context.Background(), intrusionJobContextKey{}, recovery)
	if e = s.transitionIntrusionFactory(rctx, lock, g, raw, recovery, func(context.Context, string, string) error { return nil }); e == nil {
		t.Fatal("corrupt original intent accepted")
	}
	after, e := os.ReadFile(path)
	if e != nil || !bytes.Equal(before, after) {
		t.Fatal("corrupt evidence caused mutation", e)
	}
}

func TestIntrusionFactoryActiveNamespaceBlocksSharedMutationAndUpgrade(t *testing.T) {
	for _, kind := range []string{"directory", "file", "symlink", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			s, _, _ := intrusionRuntimeFixture(t)
			p := filepath.Join(s.Config.StateDir, intrusionFactoryTransitionDirectory)
			switch kind {
			case "directory":
				if e := os.Mkdir(p, 0700); e != nil {
					t.Fatal(e)
				}
			case "file":
				if e := os.WriteFile(p, []byte("{"), 0600); e != nil {
					t.Fatal(e)
				}
			case "symlink":
				if e := os.Symlink("absent-original", p); e != nil {
					t.Fatal(e)
				}
			case "fifo":
				if e := unix.Mkfifo(p, 0600); e != nil {
					t.Fatal(e)
				}
			}
			if s.intrusionPendingAdmission() == nil {
				t.Fatal("active or unsafe factory namespace ignored")
			}
		})
	}
}
