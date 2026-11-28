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
	"time"
)

// Private protocol fixture: real fixed source files, but service/native health
// is explicitly constructed. Never opens a native socket or host service.
func intrusionFixedArchiveFixtureHealth(ctx context.Context, v *intrusionStartupTargetArchiveSource) (intrusionStartupLoadedTargetSteadyHealth, error) {
	if d, ok := ctx.Deadline(); !ok || time.Until(d) > 30*time.Second {
		return intrusionStartupLoadedTargetSteadyHealth{}, errors.New("unbounded capture")
	}
	create, raw, err := readIntrusionStartupProtectionIntent(v.native, v.model)
	if err != nil {
		return intrusionStartupLoadedTargetSteadyHealth{}, err
	}
	intent, _, err := readIntrusionStartupTargetCleanupIntent(v.native, create, raw, v.g, v.guard, v.ledger, v.records)
	if err != nil {
		return intrusionStartupLoadedTargetSteadyHealth{}, err
	}
	coverage := intent.Coverage
	coverage.Generation++
	read := func(ctx context.Context) (out intrusionStartupLoadedTargetHealthSample, err error) {
		out.View.Files, err = v.control.loadedTargetSteadyFileState(v.definition, v.native, v.model, v.ledger, v.records)
		out.View.Runtime.Kind = "steady"
		out.Coverage = coverage
		return out, err
	}
	return v.s.observeIntrusionStartupLoadedTargetHealthWithFactory(ctx, v.g, v.guard, v.ledger, v.records, read)
}

// Fixed source admission additionally needs the original operation guard.
// This is test setup before any call, never repair performed by the reader.
func intrusionFixedArchiveFixture(t *testing.T, metadata ...int) (*intrusionStartupFileControl, *os.Root, func(context.Context) ([]byte, error)) {
	t.Helper()
	c, root, capture := intrusionTargetArchiveProtocolFixture(t, metadata...)
	operation, _, err := c.s.intrusionBackendOperationRoot(c.g, true)
	if err != nil {
		t.Fatal(err)
	}
	if err = intrusionBackendExclusiveWrite(operation, "guard.json", c.guard); err != nil {
		operation.Close()
		t.Fatal(err)
	}
	operation.Close()
	if err = c.s.intrusionStartupNoBackendDispatch(c.lock, c.g, c.guard); err != nil {
		t.Fatal("fixture lacks original zero-dispatch guard", err)
	}
	return c, root, capture
}

func TestIntrusionFixedTargetArchiveSourceAdmission(t *testing.T) {
	c, _, oldCapture := intrusionFixedArchiveFixture(t)
	expected, err := oldCapture(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	before := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
	calls := 0
	read := func(ctx context.Context, v *intrusionStartupTargetArchiveSource) (intrusionStartupLoadedTargetSteadyHealth, error) {
		calls++
		if err := v.check(ctx); err != nil {
			return intrusionStartupLoadedTargetSteadyHealth{}, err
		}
		return intrusionFixedArchiveFixtureHealth(ctx, v)
	}
	actual, err := c.s.captureIntrusionStartupTargetArchiveWithHealth(context.Background(), c.lock, c.g, c.guard, read)
	if err != nil || calls != 1 || !bytes.Equal(expected, actual) {
		t.Fatal("fixed original source refused", calls, err)
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("read-only capture changed guard or source")
	}
	// The normal fixed native reader refuses this constructed namespace/window.
	// This is a refusal test, not native qualification.
	if _, err = c.s.captureIntrusionStartupTargetArchiveWithHealth(context.Background(), c.lock, c.g, c.guard, c.s.readIntrusionStartupTargetArchiveHealth); err == nil {
		t.Fatal("normal native reader accepted constructed host identity")
	}
	if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
		t.Fatal("native refusal changed original files")
	}
}

func TestIntrusionFixedTargetArchiveSourceRejectsBeforeHealth(t *testing.T) {
	for _, kind := range []string{"no-lock", "observer", "capture", "native-ack", "backend-dispatch", "factory"} {
		t.Run(kind, func(t *testing.T) {
			c, _, _ := intrusionFixedArchiveFixture(t)
			base := c.s.Config.SecurityDir
			op := intrusionBackendOperationName(c.g)
			lock := c.lock
			var path string
			switch kind {
			case "no-lock":
				lock = nil
			case "observer":
				path = filepath.Join(base, intrusionBackendRecoveryDirectory, op, "observation.json")
			case "capture":
				path = filepath.Join(base, intrusionStartupGateDirectory, op, c.g.Protection.Control, "binding.json")
			case "native-ack":
				path = filepath.Join(base, intrusionStartupProtectionDirectory, op, c.g.Protection.Control, "native", intrusionStartupProtectionCleanupReceiptLeaf)
			case "backend-dispatch":
				root, _, err := c.s.intrusionBackendOperationRoot(c.g, false)
				if err != nil {
					t.Fatal(err)
				}
				path = filepath.Join(root.Name(), "unknown-dispatch.json")
				root.Close()
			case "factory":
				root, _, err := c.s.intrusionFactoryTransitionRoot(c.g, false)
				if err != nil {
					t.Fatal(err)
				}
				path = filepath.Join(root.Name(), "forward.observed.json")
				root.Close()
			}
			if path != "" {
				if err := os.WriteFile(path, []byte("{partial"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			before := intrusionUpgradeInventory(t, base)
			calls := 0
			read := func(context.Context, *intrusionStartupTargetArchiveSource) (intrusionStartupLoadedTargetSteadyHealth, error) {
				calls++
				return intrusionStartupLoadedTargetSteadyHealth{}, errors.New("must not read native")
			}
			if _, err := c.s.publishIntrusionStartupLoadedTargetArchiveWithHealth(context.Background(), lock, c.g, c.guard, read); err == nil || calls != 0 {
				t.Fatal("incomplete original reached health/publication", calls, err)
			}
			if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, base)) {
				t.Fatal("rejection changed original guard, evidence or created archive")
			}
		})
	}
}

func TestIntrusionFixedTargetArchivePublisherResumesAndChecksEveryBoundary(t *testing.T) {
	c, _, _ := intrusionFixedArchiveFixture(t)
	calls := 0
	read := func(ctx context.Context, v *intrusionStartupTargetArchiveSource) (intrusionStartupLoadedTargetSteadyHealth, error) {
		calls++
		return intrusionFixedArchiveFixtureHealth(ctx, v)
	}
	first, err := c.s.publishIntrusionStartupLoadedTargetArchiveWithHealth(context.Background(), c.lock, c.g, c.guard, read)
	if err != nil || !first.pin.Exists || calls < 4 {
		t.Fatal("fixed publication missed a current boundary", calls, err)
	}
	originalCalls := calls
	second, err := c.s.publishIntrusionStartupLoadedTargetArchiveWithHealth(context.Background(), c.lock, c.g, c.guard, read)
	if err != nil || first.pin != second.pin || calls-originalCalls < 4 {
		t.Fatal("explicit read continuation replaced original archive or reused health", calls-originalCalls, err)
	}
	guard, err := c.s.intrusionBackendGuardRawPending()
	if err != nil || !bytes.Equal(guard, c.guard) {
		t.Fatal("publication closed guard", err)
	}
}

func TestIntrusionFixedTargetArchivePublisherUnknownKeepsOriginalEvidence(t *testing.T) {
	for _, failureAt := range []int{1, 3, 4} {
		t.Run(string(rune('0'+failureAt)), func(t *testing.T) {
			c, _, _ := intrusionFixedArchiveFixture(t)
			calls := 0
			unknown := errors.New("constructed unknown current-health boundary")
			read := func(ctx context.Context, v *intrusionStartupTargetArchiveSource) (intrusionStartupLoadedTargetSteadyHealth, error) {
				calls++
				if calls == failureAt {
					return intrusionStartupLoadedTargetSteadyHealth{}, unknown
				}
				return intrusionFixedArchiveFixtureHealth(ctx, v)
			}
			if _, err := c.s.publishIntrusionStartupLoadedTargetArchiveWithHealth(context.Background(), c.lock, c.g, c.guard, read); !errors.Is(err, unknown) || calls != failureAt {
				t.Fatal("unknown boundary replayed or ignored", calls, err)
			}
			path := filepath.Join(c.s.Config.SecurityDir, intrusionStartupArchiveDirectory, intrusionBackendOperationName(c.g)+".json")
			info, err := os.Stat(path)
			if failureAt < 4 {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatal("pre-link unknown published archive", err)
				}
			} else if err != nil {
				t.Fatal("post-link unknown removed evidence", err)
			}
			// A later explicit, complete observation may retain the same published
			// inode. No success or native ACK is filled into the original failed call.
			next, err := c.s.publishIntrusionStartupLoadedTargetArchiveWithHealth(context.Background(), c.lock, c.g, c.guard, intrusionFixedArchiveFixtureHealth)
			if err != nil || !next.pin.Exists {
				t.Fatal("explicit verified continuation refused", err)
			}
			if failureAt == 4 {
				after, e := os.Stat(path)
				if e != nil || !os.SameFile(info, after) {
					t.Fatal("post-link evidence replaced", e)
				}
			}
			guard, e := c.s.intrusionBackendGuardRawPending()
			if e != nil || !bytes.Equal(guard, c.guard) {
				t.Fatal("unknown or continuation closed guard", e)
			}
		})
	}
}
