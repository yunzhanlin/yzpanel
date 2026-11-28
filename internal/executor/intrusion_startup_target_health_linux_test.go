//go:build linux

package executor

import (
	"context"
	"errors"
	"reflect"
	"strconv"
	"testing"
	"time"

	"local/panel/internal/core"
)

// Actual private file exchange/reload receipts; runtime, kernel and service
// replies remain constructed. No host daemon, native rule or API is changed.
func intrusionTargetHealthFixture(t *testing.T, lostReply bool) (*intrusionStartupFileControl, intrusionStartupRestartLedger, intrusionStartupTargetConsumptionRecords,
	func(context.Context) (intrusionStartupLoadedTargetHealthSample, error),
) {
	t.Helper()
	c, definition, native, model, ledger, records := intrusionLoadedTargetSteadyFixture(t)
	loaded := false
	view := func(context.Context) (out intrusionStartupLoadedTargetView, err error) {
		out.Files, err = c.loadedTargetSteadyFileState(definition, native, model, ledger, records)
		if err != nil {
			return out, err
		}
		props := intrusionStartupPropertiesFixture()
		props["MainPID"], props["InvocationID"] = strconv.FormatUint(uint64(ledger.Claim.PID), 10), ledger.Claim.InvocationID
		props["DropInPaths"] = "/" + intrusionStartupDropIn
		props["ExecStart"] = intrusionStartupUnstartedCommand("/usr/bin/python3.11", "-I -B /"+intrusionStartupLauncher)
		props["Restart"], props["NeedDaemonReload"] = "no", "no"
		if out.Files.Position == len(intrusionStartupSteadyNames) {
			props["NeedDaemonReload"] = "yes"
		}
		if loaded {
			props["Restart"], props["NeedDaemonReload"] = "on-failure", "no"
		}
		out.Runtime, err = decodeIntrusionStartupReplacementDefinition(intrusionStartupPropertiesRaw(props), c.g.Startup, ledger.Claim, out.Files.Position == len(intrusionStartupSteadyNames))
		return out, err
	}
	reload := func(context.Context, string) error {
		loaded = true
		if lostReply {
			return errors.New("constructed lost reload reply")
		}
		return nil
	}
	if err := c.finishLoadedTargetSteady(context.Background(), definition, native, model, ledger, records, view, reload); err != nil {
		t.Fatal(err)
	}
	create, raw, err := readIntrusionStartupProtectionIntent(native, model)
	if err != nil {
		t.Fatal(err)
	}
	intent, _, err := readIntrusionStartupTargetCleanupIntent(native, create, raw, c.g, c.guard, ledger, records)
	if err != nil {
		t.Fatal(err)
	}
	coverage := intent.Coverage // Constructed full coverage, not a native sample.
	coverage.Generation++
	read := func(ctx context.Context) (out intrusionStartupLoadedTargetHealthSample, err error) {
		out.View, err = view(ctx)
		out.Coverage = coverage
		return out, err
	}
	return c, ledger, records, read
}

func TestIntrusionTargetSteadyHealthBindsPermanentFilesWithoutClosing(t *testing.T) {
	for _, lost := range []bool{false, true} {
		t.Run(strconv.FormatBool(lost), func(t *testing.T) {
			c, ledger, records, read := intrusionTargetHealthFixture(t, lost)
			before := intrusionUpgradeInventory(t, c.s.Config.SecurityDir)
			calls := 0
			bounded := func(ctx context.Context) (intrusionStartupLoadedTargetHealthSample, error) {
				calls++
				if d, ok := ctx.Deadline(); !ok || time.Until(d) > 30*time.Second {
					t.Fatal("unbounded current-health reader")
				}
				return read(ctx)
			}
			out, err := observeIntrusionStartupLoadedTargetSteadyHealth(context.Background(), c.g, c.guard, ledger, records, bounded)
			if err != nil || calls != 2 || out.files.Load.ack.Exists == lost || !out.files.Load.observed.Exists ||
				out.coverage.LoadedSHA256 != records.Pins[2].SHA256 || out.coverage.MutationAuthorized {
				t.Fatal(out, calls, err)
			}
			if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, c.s.Config.SecurityDir)) {
				t.Fatal("current health changed guard, receipt or file history")
			}
		})
	}
}

func TestIntrusionTargetSteadyHealthRejectsIncompleteOrMixedProtection(t *testing.T) {
	c, ledger, records, read := intrusionTargetHealthFixture(t, false)
	original, err := read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"file-intent", "partial-files", "load-intent", "unobserved", "owned", "dirty", "native", "target-inode", "old-coverage", "other-process", "mutation", "factory", "wrong-guard"} {
		t.Run(kind, func(t *testing.T) {
			x := original
			guard := c.guard
			switch kind {
			case "file-intent":
				x.View.Files.Files.Exists = false
			case "partial-files":
				x.View.Files.Position--
			case "load-intent":
				x.View.Files.Load.pin.Exists = false
			case "unobserved":
				x.View.Files.Load.observed.Exists = false
			case "owned":
				x.View.Runtime.Kind = "owned"
			case "dirty":
				x.View.Runtime.Dirty = true
			case "native":
				x.View.Files.Custody.Native[3].Exists = false
			case "target-inode":
				x.View.Files.Custody.Target[2].Inode++
			case "old-coverage":
				x.Coverage.State = "current_target_observed"
			case "other-process":
				x.Coverage.PID = strconv.FormatUint(uint64(ledger.Claim.PID)+1, 10)
			case "mutation":
				x.Coverage.MutationAuthorized = true
			case "factory":
				x.Coverage.FactorySHA256 = core.Hash("other factory")
			case "wrong-guard":
				guard = append(append([]byte(nil), guard...), '\n')
			}
			calls := 0
			if _, err := observeIntrusionStartupLoadedTargetSteadyHealth(context.Background(), c.g, guard, ledger, records,
				func(context.Context) (intrusionStartupLoadedTargetHealthSample, error) { calls++; return x, nil }); err == nil || calls != 1 {
				t.Fatal("incomplete health admitted or retried", calls, err)
			}
		})
	}
	for _, kind := range []string{"generation", "load-inode", "native-inode", "runtime-raw", "addresses", "first-unknown", "second-unknown", "cancelled"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			calls := 0
			_, err := observeIntrusionStartupLoadedTargetSteadyHealth(ctx, c.g, c.guard, ledger, records, func(context.Context) (intrusionStartupLoadedTargetHealthSample, error) {
				calls++
				x := original
				if kind == "first-unknown" || kind == "second-unknown" && calls == 2 {
					return x, errors.New("constructed unknown current health")
				}
				if calls == 2 {
					switch kind {
					case "generation":
						x.Coverage.Generation++
					case "load-inode":
						x.View.Files.Load.observed.Inode++
					case "native-inode":
						x.View.Files.Custody.Native[0].Inode++
					case "runtime-raw":
						x.View.Runtime.Raw += "# changed"
					case "addresses":
						x.Coverage.ActiveAddresses = []string{"127.0.0.4"}
					case "cancelled":
						cancel()
					}
				}
				return x, nil
			})
			wantCalls := 2
			if kind == "first-unknown" {
				wantCalls = 1
			}
			if err == nil || calls != wantCalls {
				t.Fatal("mixed observation accepted or retried", calls, err)
			}
		})
	}
}
