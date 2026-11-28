//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"testing"

	"local/panel/internal/core"
)

// Original private factory transaction actually ran in the fixture's SystemRoot
// and StateDir; claim and loaded receipt are constructed, not a daemon journey.
func intrusionTargetFactoryOriginalsFixture(t *testing.T) (*intrusionStartupFileControl, intrusionStartupRestartLedger, intrusionStartupTargetConsumptionRecords) {
	t.Helper()
	c, _, _, target, ledger, loaded := intrusionFirstLoadedFixture(t)
	body, err := intrusionStartupTargetCanonical(loaded)
	if err != nil || target.WriteFile(intrusionStartupTargetLoadedLeaf, body, 0600) != nil {
		t.Fatal("construct loaded receipt", err)
	}
	records, err := c.s.readIntrusionStartupTargetConsumptionRecords(c.g, c.guard, ledger)
	if err != nil {
		t.Fatal(err)
	}
	c.s.Config.Inspect = func(context.Context, string, ...string) (string, error) {
		t.Fatal("factory originals issued service or native query")
		return "", nil
	}
	c.s.Config.Run = c.s.Config.Inspect
	return c, ledger, records
}

func TestIntrusionTargetFactoryOriginalsCaptureAndReadOnlyIdentity(t *testing.T) {
	c, ledger, records := intrusionTargetFactoryOriginalsFixture(t)
	before := intrusionUpgradeInventory(t, c.s.Config.StateDir)
	first, err := c.s.readIntrusionStartupTargetFactoryOriginals(context.Background(), c.g, c.guard, ledger, records)
	if err != nil || len(first.Raw[0]) == 0 || first.Pins[3].Label != "forward.stage.json" {
		t.Fatal("factory original read", err)
	}
	second, err := c.s.readIntrusionStartupTargetFactoryOriginals(context.Background(), c.g, c.guard, ledger, records)
	if err != nil || !reflect.DeepEqual(first, second) || !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.StateDir)) {
		t.Fatal("read refreshed original timestamps, bytes or custody", err)
	}
	for _, kind := range []string{"format", "guard", "directory", "missing-record", "partial-record", "same-inode", "label", "mode", "other-bytes", "target-inode", "missing-stage"} {
		t.Run(kind, func(t *testing.T) {
			x := first
			switch kind {
			case "format":
				x.Format++
			case "guard":
				x.GuardSHA = core.Hash("other guard")
			case "directory":
				x.Directory.Mode = 0755
			case "missing-record":
				x.Pins[2].Exists = false
			case "partial-record":
				x.Raw[1] = []byte("{")
			case "same-inode":
				x.Pins[3] = x.Pins[0]
			case "label":
				x.Pins[3].Label = "restore.stage.json"
			case "mode":
				x.Pins[0].Mode = 0644
			case "other-bytes":
				x.Raw[1] = append(append([]byte(nil), x.Raw[1]...), '\n')
				x.Pins[1].Size++
				x.Pins[1].SHA256 = hardeningJournalDigest(x.Raw[1])
			case "target-inode":
				x.File.Inode++
			case "missing-stage":
				x.Raw[3] = nil
			}
			if qualifyIntrusionStartupTargetFactoryOriginals(c.g, c.guard, ledger, records, x) == nil {
				t.Fatal("detached original archive image accepted", kind)
			}
		})
	}
}

func TestIntrusionTargetFactoryOriginalsRefuseChangedOrRecoveredState(t *testing.T) {
	for _, kind := range []string{"unknown", "missing-stage", "partial-observed", "unsafe-plan", "same-byte-target", "restore-intent", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			c, ledger, records := intrusionTargetFactoryOriginalsFixture(t)
			root, _, err := c.s.intrusionFactoryTransitionRoot(c.g, false)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			ctx := context.Background()
			switch kind {
			case "unknown":
				err = root.WriteFile("unknown.json", []byte("{}\n"), 0600)
			case "missing-stage":
				err = root.Remove("forward.stage.json")
			case "partial-observed":
				err = root.WriteFile("forward.observed.json", []byte("{"), 0600)
			case "unsafe-plan":
				if err = root.Remove("plan.json"); err == nil {
					err = root.Symlink("/dev/null", "plan.json")
				}
			case "same-byte-target":
				name := c.s.systemPath("/etc/fail2ban/jail.d/" + intrusionFactoryBaseName)
				body, e := os.ReadFile(name)
				if e != nil {
					t.Fatal(e)
				}
				copy := filepath.Join(filepath.Dir(name), "private-replacement")
				if err = os.WriteFile(copy, body, 0644); err == nil {
					err = os.Chmod(copy, 0644)
				}
				if err == nil {
					err = os.Rename(copy, name)
				}
			case "restore-intent":
				err = root.WriteFile("restore.intent.json", []byte("{}\n"), 0600)
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if err != nil {
				t.Fatal(err)
			}
			before := intrusionUpgradeInventory(t, c.s.Config.StateDir)
			if _, err = c.s.readIntrusionStartupTargetFactoryOriginals(ctx, c.g, c.guard, ledger, records); err == nil {
				t.Fatal("changed factory state accepted", kind)
			}
			if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.StateDir)) {
				t.Fatal("original evidence repaired or changed")
			}
		})
	}
}

func TestIntrusionTargetFactoryOriginalsJoinSameCurrentHealth(t *testing.T) {
	c, ledger, records := intrusionTargetFactoryOriginalsFixture(t)
	factory, err := c.s.readIntrusionStartupTargetFactoryOriginals(context.Background(), c.g, c.guard, ledger, records)
	if err != nil {
		t.Fatal(err)
	}
	// The current-health sample is constructed here. Real private factory
	// originals alone cannot certify live target coverage or a closed archive.
	sample := intrusionStartupLoadedTargetHealthSample{}
	sample.View.Runtime.Kind = "steady"
	f := &sample.View.Files
	f.Position, f.Files.Exists, f.Load.pin.Exists, f.Load.observed.Exists = len(intrusionStartupSteadyNames), true, true, true
	f.Custody.Target = records.Pins
	for i := range f.Custody.Native {
		f.Custody.Native[i] = intrusionRejoinPin{Exists: true, Mode: 0600, Inode: uint64(i + 1), SHA256: core.Hash("constructed native original")}
	}
	var d intrusionStartupTargetDecision
	if decodeIntrusionV2JSON(records.Raw[0], &d) != nil {
		t.Fatal("fixture decision")
	}
	sample.Coverage = intrusionStartupTargetCoverage{Format: 1, State: "current_loaded_target_observed", GuardSHA256: hardeningJournalDigest(c.guard), ClaimSHA256: ledger.ClaimPin.SHA256,
		DecisionSHA256: records.Pins[0].SHA256, AcceptedSHA256: records.Pins[1].SHA256, LoadedSHA256: records.Pins[2].SHA256,
		FactorySHA256: d.FactoryRecordsSHA, Generation: c.g.Protection.BeforeGeneration + 3, PID: strconv.FormatUint(uint64(ledger.Claim.PID), 10), Start: strconv.FormatUint(ledger.Claim.Start, 10),
		ActiveAddresses: []string{}, RulesetSHA256: core.Hash("constructed empty target"), DirectorySHA256: core.Hash("constructed empty directory")}
	for _, fail := range []string{"none", "unknown", "changed-factory"} {
		t.Run(fail, func(t *testing.T) {
			calls := 0
			out, err := c.s.observeIntrusionStartupLoadedTargetHealthWithFactory(context.Background(), c.g, c.guard, ledger, records,
				func(context.Context) (intrusionStartupLoadedTargetHealthSample, error) {
					calls++
					if fail == "unknown" {
						return sample, errors.New("constructed unknown health reply")
					}
					if fail == "changed-factory" && calls == 2 {
						root, _, e := c.s.intrusionFactoryTransitionRoot(c.g, false)
						if e != nil {
							t.Fatal(e)
						}
						defer root.Close()
						if e = root.WriteFile("unexpected.json", []byte("{}\n"), 0600); e != nil {
							t.Fatal(e)
						}
					}
					return sample, nil
				})
			if fail == "none" {
				if err != nil || calls != 2 || !reflect.DeepEqual(out.factory, factory) {
					t.Fatal("health lost original complete factory evidence", calls, err)
				}
			} else if err == nil || calls != map[string]int{"unknown": 1, "changed-factory": 2}[fail] {
				t.Fatal("unknown or changed health retried/accepted", calls, err)
			}
		})
	}
}
