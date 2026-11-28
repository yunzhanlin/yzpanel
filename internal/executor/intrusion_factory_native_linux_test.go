//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestIntrusionFactoryStageReplacementDuringNativeBoundaryIsRefused(t *testing.T) {
	for _, kind := range []string{"same-image-new-inode", "modified-original-inode"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, raw, factory := intrusionFactoryTransitionFixture(t)
			before, err := os.ReadFile(factory)
			if err != nil {
				t.Fatal(err)
			}
			ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
			changed := false
			boundary := func(_ context.Context, _, stage string) error {
				if stage == "" {
					return nil
				}
				path := filepath.Join(filepath.Dir(factory), stage)
				if kind == "same-image-new-inode" {
					data, err := os.ReadFile(path)
					if err != nil {
						t.Fatal(err)
					}
					// Keep the original inode alive, preventing inode reuse.
					if err := os.Rename(path, path+".external"); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, data, 0644); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(path, []byte("# external replacement during full kernel read\n"), 0644); err != nil {
					t.Fatal(err)
				}
				changed = true
				return nil
			}
			if err := s.transitionIntrusionFactory(ctx, lock, g, raw, "", boundary); err == nil {
				t.Fatal("stage changed during native read was renamed over the original")
			}
			got, err := os.ReadFile(factory)
			if err != nil || !changed || !bytes.Equal(got, before) {
				t.Fatal("original factory overwritten", err)
			}
			stage := filepath.Join(filepath.Dir(factory), ".panel-factory-"+g.ID+"-"+g.Attempt+".tmp")
			if _, err := os.Lstat(stage); err != nil {
				t.Fatal("uncertain stage was removed", err)
			}
			status, err := s.inspectIntrusionFactoryTransition(g, raw)
			if err != nil || !status.ForwardIntent || status.ForwardObserved || status.State != "before" {
				t.Fatal(status, err)
			}
		})
	}
}

func intrusionFactoryNativeFixture(t *testing.T, phase string) (*Service, *os.File, intrusionBackendGuard, []byte, *intrusionPhaseFixtureState, string) {
	t.Helper()
	s, lock, g, raw, state := intrusionPhaseLiveFixture(t, phase)
	// Wire drift must not mutate the original in-memory guard through a slice
	// alias; otherwise a guard mismatch could conceal the intended wire check.
	state.Timing.Bans = append([]string(nil), state.Timing.Bans...)
	// Reuse the retained packaged declaration fixture for the post-write dump;
	// it is not synthesized from the production comparison's sorted output.
	_, _, _, _, projected := intrusionPhaseLiveFixture(t, "persisted")
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	factory := s.systemPath("/etc/fail2ban/jail.d/" + intrusionFactoryBaseName)
	oldDump := bytes.Clone(state.Dump)
	oldRun := s.Config.Run
	s.Config.Run = func(ctx context.Context, command string, args ...string) (string, error) {
		if command == "/usr/bin/python3" {
			actual, err := os.ReadFile(factory)
			if err != nil {
				return "", err
			}
			state.Dump = oldDump
			if bytes.Equal(actual, p.TargetFactoryFile.Data) {
				state.Dump = projected.Dump
			}
		}
		return oldRun(ctx, command, args...)
	}
	return s, lock, g, raw, state, factory
}

func TestIntrusionFactoryNativePersistenceRequiresOriginalTargetCoverage(t *testing.T) {
	for _, mode := range []string{"nonempty", "empty"} {
		t.Run(mode, func(t *testing.T) {
			s, lock, g, raw, st, factory := intrusionFactoryNativeFixture(t, "retired")
			if mode == "empty" {
				st.Timing.Bans = []string{}
				var doc map[string][]map[string]any
				if err := json.Unmarshal(st.Ruleset, &doc); err != nil {
					t.Fatal(err)
				}
				for _, object := range doc["nftables"] {
					if set, ok := object["set"].(map[string]any); ok {
						set["elem"] = []any{}
					}
				}
				var err error
				st.Ruleset, err = json.Marshal(doc)
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
			if err := s.persistIntrusionTargetFactory(ctx, lock, g, raw); err != nil {
				t.Fatal(err)
			}
			status, err := s.inspectIntrusionFactoryTransition(g, raw)
			if err != nil || !status.ForwardObserved || status.State != "target" || status.RecoveryObserved {
				t.Fatal(status, err)
			}
			data, err := os.ReadFile(factory)
			plan, _, pe := intrusionFactoryTransitionDerive(g, raw)
			if err != nil || pe != nil || !bytes.Equal(data, plan.Target.Data) || st.Snapshots != 6 {
				t.Fatal("not three paired live boundaries", st.Snapshots, err, pe)
			}
			_, pending, err := s.intrusionBackendGuardPending()
			if err != nil || !bytes.Equal(pending, raw) {
				t.Fatal("file segment committed backend", err)
			}
			before, calls := intrusionUpgradeInventory(t, s.Config.StateDir), st.Calls
			if err := s.persistIntrusionTargetFactory(ctx, lock, g, raw); err == nil {
				t.Fatal("replayed target persistence")
			}
			if calls != st.Calls || !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.StateDir)) {
				t.Fatal("replay refreshed original evidence or re-read runtime")
			}
		})
	}
}

func TestIntrusionFactoryNativePersistenceRejectsUnsafeBeforeAndStage(t *testing.T) {
	for _, kind := range []string{"old-still-active", "missing-target-address", "late-wire-time", "later-admin-neighbour", "later-stage-changed"} {
		t.Run(kind, func(t *testing.T) {
			phase := "retired"
			if kind == "old-still-active" {
				phase = "covered"
			}
			s, lock, g, raw, st, factory := intrusionFactoryNativeFixture(t, phase)
			before, err := os.ReadFile(factory)
			if err != nil {
				t.Fatal(err)
			}
			if kind == "missing-target-address" {
				st.Ruleset = bytes.ReplaceAll(st.Ruleset, []byte("2001:db8::3"), []byte("2001:db8::9"))
			}
			st.BeforeActions = func(n int) {
				if n != 3 {
					return
				}
				switch kind {
				case "late-wire-time":
					st.Timing.Bans[0] = strings.Replace(st.Timing.Bans[0], "06:00:00", "06:00:01", 1)
				case "later-admin-neighbour":
					if err := os.WriteFile(filepath.Join(filepath.Dir(factory), "admin-other.local"), []byte("# later administrator configuration\n"), 0644); err != nil {
						t.Fatal(err)
					}
				case "later-stage-changed":
					stage := filepath.Join(filepath.Dir(factory), ".panel-factory-"+g.ID+"-"+g.Attempt+".tmp")
					if err := os.WriteFile(stage, []byte("# external staged bytes\n"), 0644); err != nil {
						t.Fatal(err)
					}
				}
			}
			ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
			if err := s.persistIntrusionTargetFactory(ctx, lock, g, raw); err == nil {
				t.Fatal("unsafe coverage or changed configuration accepted")
			}
			after, err := os.ReadFile(factory)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("original was overwritten", err)
			}
			_, pending, err := s.intrusionBackendGuardPending()
			if err != nil || !bytes.Equal(raw, pending) {
				t.Fatal("original guard changed", err)
			}
			original, err := intrusionBackendGuardEncode(g)
			if err != nil || !bytes.Equal(original, raw) {
				t.Fatal("wire fixture altered original authority", err)
			}
		})
	}
}

func TestIntrusionFactoryStageExclusionCannotWeakenOrdinaryReader(t *testing.T) {
	s, lock, g, raw, _, factory := intrusionFactoryNativeFixture(t, "retired")
	plan, _, err := intrusionFactoryTransitionDerive(g, raw)
	if err != nil {
		t.Fatal(err)
	}
	leaf := ".panel-factory-" + g.ID + "-" + g.Attempt + ".tmp"
	if err := os.WriteFile(filepath.Join(filepath.Dir(factory), leaf), plan.Target.Data, 0644); err != nil {
		t.Fatal(err)
	}
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
	if _, err := s.readIntrusionBackendPhase(ctx, lock, g, raw, "retired"); err == nil {
		t.Fatal("ordinary phase reader ignored an extra file")
	}
	if _, err := s.readIntrusionBackendPhaseWithFactoryStage(ctx, lock, g, raw, "retired", leaf); err == nil {
		t.Fatal("unbound file name authorized stage exclusion")
	}
	if _, err := s.readIntrusionBackendPhaseWithFactoryStage(ctx, lock, g, raw, "covered", leaf); err == nil {
		t.Fatal("stage exclusion before old retirement")
	}
}
