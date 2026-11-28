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

// Deliberate private record timestamps exercise refusal without changing any
// clock or original QA history. This is NOT a natural clock-jump observation.
func TestIntrusionFactoryWriteTimeAdmissionPreservesValidRecords(t *testing.T) {
	t.Run("intent-before-file-write", func(t *testing.T) {
		s, lock, g := intrusionBackendGuardFixture(t)
		g.StartedAt = "2099-01-01T00:00:00Z"
		raw, err := s.intrusionBackendGuardStore(lock, g)
		if err != nil {
			t.Fatal(err)
		}
		factory := s.systemPath("/etc/fail2ban/jail.d/" + intrusionFactoryBaseName)
		before, _ := os.ReadFile(factory)
		err = s.transitionIntrusionFactory(context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID), lock, g, raw, "", func(context.Context, string, string) error { return nil })
		var refusal *intrusionFactoryEvidenceError
		if !errors.As(err, &refusal) || refusal.Step != "forward-intent-prewrite" || refusal.Reason != "record-time-regression" {
			t.Fatal(err)
		}
		root, _, err := s.intrusionFactoryTransitionRoot(g, false)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		if _, err = root.Lstat("forward.intent.json"); !os.IsNotExist(err) {
			t.Fatal("backwards intent was written", err)
		}
		status, err := s.inspectIntrusionFactoryTransition(g, raw)
		after, _ := os.ReadFile(factory)
		if err != nil || status.State != "before" || status.ForwardIntent || !bytes.Equal(before, after) {
			t.Fatal("refusal damaged readable original reservation/file", status, err)
		}
	})
	t.Run("stage-receipt-before-write", func(t *testing.T) {
		s, _, g, guard, _, _, _ := intrusionColdFactoryFixture(t)
		root, _, err := s.intrusionFactoryTransitionRoot(g, false)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		plan, encoded, _ := intrusionFactoryTransitionDerive(g, guard)
		leaf := ".panel-factory-" + g.ID + "-" + g.Attempt + ".tmp"
		intent, _ := intrusionBackendGuardEncode(intrusionFactoryTransitionIntent{1, hardeningJournalDigest(encoded), "forward", "", leaf, "2099-01-01T00:00:00Z", ""})
		if err = intrusionBackendExclusiveWrite(root, "forward.intent.json", intent); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(s.systemPath("/etc/fail2ban/jail.d"), leaf)
		if err = os.WriteFile(path, plan.Target.Data, os.FileMode(plan.Target.Mode)); err != nil {
			t.Fatal(err)
		}
		if err = os.Chmod(path, os.FileMode(plan.Target.Mode)); err != nil {
			t.Fatal(err)
		}
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		before := intrusionUpgradeInventory(t, s.Config.StateDir)
		err = s.storeIntrusionFactoryStage(g, guard, leaf, plan.Target, info)
		var refusal *intrusionFactoryEvidenceError
		if !errors.As(err, &refusal) || refusal.Step != "forward-stage-prewrite" || !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.StateDir)) {
			t.Fatal("invalid stage receipt created or original records changed", err)
		}
		if _, err = root.Lstat("forward.stage.json"); !os.IsNotExist(err) {
			t.Fatal("backwards stage receipt was saved", err)
		}
	})
	t.Run("observation-before-write", func(t *testing.T) {
		s, lock, g, guard, _, _, _ := intrusionColdFactoryFixture(t)
		root, _, err := s.intrusionFactoryTransitionRoot(g, false)
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		advanced := false
		err = s.transitionIntrusionFactory(context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID), lock, g, guard, "", func(_ context.Context, state, leaf string) error {
			if state != "target" || leaf != "" {
				return nil
			}
			var receipt intrusionFactoryStageRecord
			if _, err := intrusionFactoryRecord(root, "forward.stage.json", &receipt); err != nil {
				return err
			}
			receipt.At = "2099-01-01T00:00:00Z"
			raw, err := intrusionBackendGuardEncode(receipt)
			if err != nil {
				return err
			}
			advanced = true
			return root.WriteFile("forward.stage.json", raw, 0600)
		})
		var refusal *intrusionFactoryEvidenceError
		if !advanced || !errors.As(err, &refusal) || refusal.Step != "forward-observation-prewrite" {
			t.Fatal(err)
		}
		if _, err = root.Lstat("forward.observed.json"); !os.IsNotExist(err) {
			t.Fatal("backwards observation saved or unknown forward blessed", err)
		}
		status, err := s.inspectIntrusionFactoryTransition(g, guard)
		if err != nil || status.State != "target" || status.ForwardObserved || !status.ForwardOwned {
			t.Fatal("unacknowledged target no longer readable", status, err)
		}
	})
}
