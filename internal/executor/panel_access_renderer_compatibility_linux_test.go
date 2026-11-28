//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"local/panel/internal/core"
	"os"
	"reflect"
	"testing"
)

func TestPanelAccessCompletedPreShareReceiptsSurviveRendererUpgradeWithoutWrites(t *testing.T) {
	for _, state := range []string{"committed", "rolled_back"} {
		t.Run(state, func(t *testing.T) {
			s, store, before, calls := rendererFixture(t)
			target := before
			target.Revision++
			target.HTTPPort++
			previous, _ := renderPanelAccessPreShare(before)
			candidate, _ := renderPanelAccessPreShare(target)
			op := panelAccessOperation{Format: 1, ID: core.ID(), State: state, Previous: before, Target: target, PreviousSHA: core.Hash(previous), CandidateSHA: core.Hash(candidate), CreatedAt: core.Now(), UpdatedAt: core.Now()}
			bytes, _ := json.Marshal(op)
			if err := os.WriteFile(s.panelAccessOperationPath(), bytes, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := s.readPanelAccessOperation(); err != nil {
				t.Fatal("known completed receipt was rejected", err)
			}
			if err := s.panelAccessPendingGuard(); err != nil {
				t.Fatal(err)
			}
			got, err := s.recoverPanelAccess(context.Background(), op.ID)
			actual, _ := os.ReadFile(s.panelAccessOperationPath())
			after, _ := store.PanelAccess()
			if err != nil || got != state || len(*calls) != 0 || !reflect.DeepEqual(before, after) || string(actual) != string(bytes) {
				t.Fatal("terminal historic receipt replay mutated state", got, err)
			}
		})
	}
}

func TestPanelAccessHistoricAndMixedRendererReceiptsRemainProtected(t *testing.T) {
	for _, fault := range []string{"pending-normal", "pending-legacy-renderer", "mixed-normal", "unknown-previous", "unknown-target"} {
		t.Run(fault, func(t *testing.T) {
			s, _, before, calls := rendererFixture(t)
			target := before
			target.Revision++
			previous, _ := renderPanelAccessPreShare(before)
			candidate, _ := renderPanelAccessPreShare(target)
			op := panelAccessOperation{Format: 1, ID: core.ID(), State: "committed", Previous: before, Target: target, PreviousSHA: core.Hash(previous), CandidateSHA: core.Hash(candidate), CreatedAt: core.Now(), UpdatedAt: core.Now()}
			switch fault {
			case "pending-normal":
				op.State = "prepared"
			case "pending-legacy-renderer":
				op.Format, op.Kind, op.State, op.Target = 2, "renderer", "prepared", before
				legacy, _ := renderPanelAccessLegacyHTTP(before)
				old, _ := renderPanelAccessPreShare(before)
				op.PreviousSHA, op.CandidateSHA = core.Hash(legacy), core.Hash(old)
			case "mixed-normal":
				current, _ := renderPanelAccess(target)
				op.CandidateSHA = core.Hash(current)
			case "unknown-previous":
				op.PreviousSHA = core.Hash(previous + "# operator\n")
			case "unknown-target":
				op.CandidateSHA = core.Hash(candidate + "# operator\n")
			}
			bytes, _ := json.Marshal(op)
			os.WriteFile(s.panelAccessOperationPath(), bytes, 0600)
			if _, err := s.readPanelAccessOperation(); err == nil {
				t.Fatal("unsafe historic/mixed receipt admitted", fault)
			}
			if err := s.panelAccessPendingGuard(); err == nil {
				t.Fatal("unsafe receipt released shared write protection", fault)
			}
			if _, err := s.recoverPanelAccess(context.Background(), op.ID); err == nil {
				t.Fatal("unsafe receipt recovery admitted", fault)
			}
			actual, _ := os.ReadFile(s.panelAccessOperationPath())
			if len(*calls) != 0 || string(actual) != string(bytes) {
				t.Fatal("rejection changed receipt or executed commands")
			}
		})
	}
}

func TestPreShareRendererNormalizationPreservesSettingsAndCompletesReceipt(t *testing.T) {
	s, store, before, calls := rendererFixture(t)
	preShare, _ := renderPanelAccessPreShare(before)
	if err := os.WriteFile(s.systemPath(panelAccessConfig), []byte(preShare), 0640); err != nil {
		t.Fatal(err)
	}
	if err := s.normalizePanelAccessRenderer(context.Background()); err != nil {
		t.Fatal(err)
	}
	op, err := s.readPanelAccessOperation()
	after, _ := store.PanelAccess()
	actual, _ := os.ReadFile(s.systemPath(panelAccessConfig))
	current, _ := renderPanelAccess(before)
	if err != nil || op.Format != 2 || op.State != "committed" || op.PreviousSHA != core.Hash(preShare) || op.CandidateSHA != core.Hash(current) || string(actual) != current || !reflect.DeepEqual(before, after) || len(*calls) == 0 {
		t.Fatal("pre-share renderer normalization failed", op, err)
	}
}

func TestPanelAccessCompletedLegacyRendererReceiptSurvivesSecondUpgrade(t *testing.T) {
	s, _, before, calls := rendererFixture(t)
	legacy, _ := renderPanelAccessLegacyHTTP(before)
	preShare, _ := renderPanelAccessPreShare(before)
	op := panelAccessOperation{Format: 2, Kind: "renderer", ID: core.ID(), State: "committed", Previous: before, Target: before, PreviousSHA: core.Hash(legacy), CandidateSHA: core.Hash(preShare), CreatedAt: core.Now(), UpdatedAt: core.Now()}
	bytes, _ := json.Marshal(op)
	os.WriteFile(s.panelAccessOperationPath(), bytes, 0600)
	if _, err := s.readPanelAccessOperation(); err != nil {
		t.Fatal(err)
	}
	if state, err := s.recoverPanelAccess(context.Background(), op.ID); err != nil || state != "committed" || len(*calls) != 0 {
		t.Fatal("terminal renderer replay changed state", state, err)
	}
}
