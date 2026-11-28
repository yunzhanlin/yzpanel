//go:build linux

package executor

import (
	"bytes"
	"context"
	"os"
	"testing"

	"local/panel/internal/core"
)

// Constructed protocol records and complete phase fixtures. These do NOT
// represent credential delivery, a running Jail, native migration or API proof.
func intrusionStartupLoadedTargetFixture(t *testing.T) (*Service, intrusionBackendGuard, []byte, intrusionStartupRestartLedger, intrusionStartupTargetConsumptionRecords, intrusionStartupReplacementProof, intrusionStartupReplacementProof, intrusionBackendPhaseLive, intrusionBackendKernelObservation) {
	_, s, g, guard, ledger, records, a, b, live, kernel := intrusionStartupLoadedTargetControlFixture(t)
	return s, g, guard, ledger, records, a, b, live, kernel
}

func intrusionStartupLoadedTargetControlFixture(t *testing.T, metadata ...int) (*intrusionStartupFileControl, *Service, intrusionBackendGuard, []byte, intrusionStartupRestartLedger, intrusionStartupTargetConsumptionRecords, intrusionStartupReplacementProof, intrusionStartupReplacementProof, intrusionBackendPhaseLive, intrusionBackendKernelObservation) {
	t.Helper()
	c, s, g, guard, ledger, a, b, live, kernel := intrusionStartupTargetControlFixture(t, 4, metadata...)
	spec, err := intrusionStartupTargetSpecFor(g)
	if err != nil {
		t.Fatal(err)
	}
	f := intrusionStartupTargetFile{ChangedNS: 1, Device: 1, GID: spec.FactoryGID, Inode: 2, Mode: spec.FactoryMode, ModifiedNS: 1, SHA256: spec.FactorySHA, Size: spec.FactorySize, UID: spec.FactoryUID}
	at := g.Protection.IssuedBoottimeNS + 1
	d := intrusionStartupTargetDecision{1, "load-original-nftables-target-v1", g.ID, g.Attempt, hardeningJournalDigest(guard), spec.PreparationSHA, core.Hash("constructed factory records"), f, spec.PolicySHA, spec.RecipeSHA, g.Startup.BootID, g.Protection.NetNS, at, g.Protection.RecoveryDeadlineBoottimeNS}
	var r intrusionStartupTargetConsumptionRecords
	dir := t.TempDir()
	if err = os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	put := func(i int, value any) {
		t.Helper()
		raw, e := intrusionStartupTargetCanonical(value)
		if e != nil {
			t.Fatal(e)
		}
		name := intrusionStartupTargetRecordNames[i]
		if e = root.WriteFile(name, raw, 0600); e != nil {
			t.Fatal(e)
		}
		r.Raw[i], r.Pins[i], e = intrusionRejoinRead(root, name, name, 32<<10)
		if e != nil {
			t.Fatal(e)
		}
	}
	put(0, d)
	accepted := intrusionStartupTargetAcceptance{1, "accepted", r.Pins[0].SHA256, ledger.ClaimPin.SHA256, ledger.Claim, at + 1, a.WallNS - 100}
	put(1, accepted)
	loaded := intrusionStartupTargetLoaded{accepted, r.Pins[1].SHA256, f, spec.RecipeSHA}
	loaded.State, loaded.Boottime, loaded.WallNS = "loaded", at+2, a.WallNS-50
	put(2, loaded)
	return c, s, g, guard, ledger, r, a, b, live, kernel
}

func TestIntrusionStartupLoadedTargetJoinsOriginalReceiptAndCoverage(t *testing.T) {
	_, g, guard, ledger, r, a, b, live, kernel := intrusionStartupLoadedTargetFixture(t)
	out, err := qualifyIntrusionStartupLoadedTargetPair(g, guard, ledger, r, a, b, live, live, kernel, kernel, 42)
	if err != nil || out.State != "current_loaded_target_observed" || out.DecisionSHA256 != r.Pins[0].SHA256 || out.AcceptedSHA256 != r.Pins[1].SHA256 || out.LoadedSHA256 != r.Pins[2].SHA256 || out.MutationAuthorized || len(out.ActiveAddresses) != 2 {
		t.Fatal(out, err)
	}
	if _, err = qualifyIntrusionStartupTargetPair(g, guard, ledger, a, b, live, live, kernel, kernel, 42); err == nil {
		t.Fatal("format4 bypassed target load evidence through legacy observation")
	}
}

func TestIntrusionStartupLoadedTargetRejectsDetachedEvidence(t *testing.T) {
	for _, kind := range []string{"missing-decision", "missing-loaded", "partial-accepted", "noncanonical", "wrong-pin", "shared-inode", "other-claim", "other-scope", "different-decision", "load-before-accept", "load-wall-before-accept", "proof-before-load", "old-action", "old-kernel", "lost-v6", "file-changed", "foreign-directory", "old-generation"} {
		t.Run(kind, func(t *testing.T) {
			_, g, guard, ledger, r, a, b, live, kernel := intrusionStartupLoadedTargetFixture(t)
			generation := uint32(42)
			rewrite := func(i int, value any) {
				var err error
				r.Raw[i], err = intrusionStartupTargetCanonical(value)
				if err != nil {
					t.Fatal(err)
				}
				r.Pins[i].SHA256, r.Pins[i].Size = hardeningJournalDigest(r.Raw[i]), int64(len(r.Raw[i]))
			}
			switch kind {
			case "missing-decision":
				r.Raw[0] = nil
			case "missing-loaded":
				r.Pins[2].Exists = false
			case "partial-accepted":
				r.Raw[1] = []byte("{")
			case "noncanonical":
				r.Raw[1] = append(r.Raw[1], '\n')
				r.Pins[1].SHA256, r.Pins[1].Size = hardeningJournalDigest(r.Raw[1]), int64(len(r.Raw[1]))
			case "wrong-pin":
				r.Pins[0].Mode = 0644
			case "shared-inode":
				r.Pins[2].Inode = r.Pins[0].Inode
			case "other-claim":
				ledger.Claim.PID++
			case "other-scope":
				ledger.Scope.ModelSHA = core.Hash("foreign model")
			case "different-decision", "load-before-accept", "load-wall-before-accept", "proof-before-load":
				var loaded intrusionStartupTargetLoaded
				if decodeIntrusionV2JSON(r.Raw[2], &loaded) != nil {
					t.Fatal("fixture load decode")
				}
				switch kind {
				case "different-decision":
					loaded.DecisionSHA = core.Hash("other decision")
				case "load-before-accept":
					loaded.Boottime = g.Protection.IssuedBoottimeNS
				case "load-wall-before-accept":
					loaded.WallNS = a.WallNS - 101
				case "proof-before-load":
					loaded.Boottime = a.Boottime + 1
				}
				rewrite(2, loaded)
			case "old-action":
				live.Actions.Actions = []string{intrusionLegacyAction}
			case "old-kernel":
				kernel = g.Kernel
			case "lost-v6":
				kernel.NftRuleset = bytes.ReplaceAll(kernel.NftRuleset, []byte("2001:db8::3"), []byte("2001:db8::9"))
			case "file-changed":
				live.Factory.Data = []byte("# changed\n")
			case "foreign-directory":
				kernel.NftTables = bytes.ReplaceAll(kernel.NftTables, []byte(`"name":"f2b-table"`), []byte(`"name":"foreign"`))
			case "old-generation":
				generation = g.Protection.BeforeGeneration
			}
			if _, err := qualifyIntrusionStartupLoadedTargetPair(g, guard, ledger, r, a, b, live, live, kernel, kernel, generation); err == nil {
				t.Fatal("detached load/coverage accepted", kind)
			}
		})
	}
}

func TestIntrusionStartupLoadedTargetBoundaryMissingCustodyDoesNotQuery(t *testing.T) {
	s, g, guard, ledger, _, _, _, _, _ := intrusionStartupLoadedTargetFixture(t)
	s.Config.Inspect = func(context.Context, string, ...string) (string, error) {
		t.Fatal("missing custody read native/runtime command")
		return "", nil
	}
	if _, err := s.observeIntrusionStartupLoadedTargetCoverage(context.Background(), nil, g, guard, nil, ledger, nil); err == nil {
		t.Fatal("missing custody accepted")
	}
}
