//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strconv"
	"testing"
)

func TestIntrusionLoadedTargetSteadyPhaseCannotPromoteEarly(t *testing.T) {
	for position := 0; position <= 2; position++ {
		for _, loaded := range []bool{false, true} {
			for _, observed := range []bool{false, true} {
				for _, kind := range []string{"owned", "steady", "stock"} {
					for _, dirty := range []bool{false, true} {
						state := intrusionStartupLoadedTargetFileState{Position: position, Files: intrusionRejoinPin{Exists: true}}
						state.Load.pin.Exists, state.Load.observed.Exists = loaded, observed
						view := intrusionStartupDefinitionView{Kind: kind, Dirty: dirty}
						want := (!loaded || position == 2) && (!observed || kind == "steady") &&
							(kind == "owned" && (position == 2 || !dirty) || kind == "steady" && loaded && !dirty)
						if (qualifyIntrusionStartupLoadedTargetView(state, view) == nil) != want {
							t.Fatal(position, loaded, observed, view)
						}
					}
				}
			}
		}
	}
	// The old runtime API still cannot accept a caller-selected format4
	// promotion without reading its original permanent-file custody.
	c, _, _, _, ledger, _ := intrusionLoadedTargetSteadyFixture(t)
	s := &Service{}
	if _, err := s.readIntrusionStartupReplacementRuntime(context.Background(), c.g, ledger, true); err == nil {
		t.Fatal("generic promotion bypassed format4 admission")
	}
}

// Real private files and durable reload records, constructed runtime and
// reload replies. This is not real D-Bus or installed service qualification.
func TestIntrusionLoadedTargetSteadyFilesAndReloadOriginalAttempt(t *testing.T) {
	for _, scenario := range []string{"known", "lost-reply", "no-effect", "interrupted-before-reload", "native-changed-after-reload", "orphan-load", "early-permanent"} {
		t.Run(scenario, func(t *testing.T) {
			c, definition, native, model, ledger, records := intrusionLoadedTargetSteadyFixture(t)
			ctx := context.Background()
			loaded, interrupted := scenario == "early-permanent", false
			calls := 0
			if scenario == "orphan-load" {
				if err := definition.WriteFile(intrusionStartupSteadyLoadAckLeaf, []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			inspect := func(context.Context) (out intrusionStartupLoadedTargetView, err error) {
				out.Files, err = c.loadedTargetSteadyFileState(definition, native, model, ledger, records)
				if err != nil {
					return out, err
				}
				if scenario == "interrupted-before-reload" && out.Files.Load.pin.Exists && calls == 0 && !interrupted {
					interrupted = true
					return out, errors.New("private interruption after durable reload intent")
				}
				props := intrusionStartupPropertiesFixture()
				props["MainPID"], props["InvocationID"] = strconv.FormatUint(uint64(ledger.Claim.PID), 10), ledger.Claim.InvocationID
				props["DropInPaths"] = "/" + intrusionStartupDropIn
				props["ExecStart"] = intrusionStartupUnstartedCommand("/usr/bin/python3.11", "-I -B /"+intrusionStartupLauncher)
				props["Restart"], props["NeedDaemonReload"] = "no", "no"
				if out.Files.Position == 2 {
					props["NeedDaemonReload"] = "yes"
				}
				if loaded {
					props["Restart"], props["NeedDaemonReload"] = "on-failure", "no"
				}
				out.Runtime, err = decodeIntrusionStartupReplacementDefinition(intrusionStartupPropertiesRaw(props), c.g.Startup, ledger.Claim, out.Files.Position == 2)
				return out, err
			}
			reload := func(_ context.Context, owner string) error {
				calls++
				if owner != ledger.Restart.ManagerOwner {
					t.Fatal("different manager owner")
				}
				view, err := c.loadedTargetSteadyFileState(definition, native, model, ledger, records)
				if err != nil || view.Position != 2 || !view.Load.pin.Exists || view.Load.ack.Exists || view.Load.observed.Exists {
					t.Fatal("reload before exact files and durable intent", view, err)
				}
				if scenario != "no-effect" {
					loaded = true
				}
				if scenario == "native-changed-after-reload" {
					raw, err := native.ReadFile(intrusionStartupProtectionCleanupReceiptLeaf)
					if err != nil {
						t.Fatal(err)
					}
					if err = native.WriteFile("replacement", raw, 0600); err != nil {
						t.Fatal(err)
					}
					if err = native.Rename("replacement", intrusionStartupProtectionCleanupReceiptLeaf); err != nil {
						t.Fatal(err)
					}
				}
				if scenario == "lost-reply" || scenario == "no-effect" {
					return errors.New("private unknown reload reply")
				}
				return nil
			}
			do := func() error {
				return c.finishLoadedTargetSteady(ctx, definition, native, model, ledger, records, inspect, reload)
			}
			ok := scenario == "known" || scenario == "lost-reply"
			if err := do(); (err == nil) != ok {
				t.Fatal("initial phase result", err)
			}
			if calls > 1 || (scenario == "orphan-load" || scenario == "early-permanent" || scenario == "interrupted-before-reload") && calls != 0 {
				t.Fatal("unexpected reload dispatch", calls)
			}
			// Existing intent never gives another dispatch, even after no-effect
			// or after the first read lost its result. Original evidence stays.
			before := intrusionUpgradeInventory(t, definition.Name())
			count := calls
			if err := do(); (err == nil) != ok || calls != count {
				t.Fatal("original attempt repeated reload", calls, err)
			}
			if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, definition.Name())) {
				t.Fatal("read replay refreshed original reload records")
			}
			if ok {
				state, err := c.loadedTargetSteadyFileState(definition, native, model, ledger, records)
				if err != nil || !state.Load.observed.Exists || state.Load.ack.Exists != (scenario == "known") {
					t.Fatal("lost reply invented ACK or missing observed permanent definition", err)
				}
			}
			if scenario == "lost-reply" {
				if _, err := definition.Lstat(intrusionStartupSteadyLoadAckLeaf); !os.IsNotExist(err) {
					t.Fatal("lost reply acquired historical ACK", err)
				}
			}
		})
	}
}
