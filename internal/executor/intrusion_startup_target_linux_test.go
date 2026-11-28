//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

func intrusionStartupTargetFixture(t *testing.T) (*Service, intrusionBackendGuard, []byte, intrusionStartupRestartLedger, intrusionStartupReplacementProof, intrusionStartupReplacementProof, intrusionBackendPhaseLive, intrusionBackendKernelObservation) {
	_, s, g, guard, ledger, first, second, live, kernel := intrusionStartupTargetControlFixture(t, 3)
	return s, g, guard, ledger, first, second, live, kernel
}

func intrusionStartupTargetControlFixture(t *testing.T, format int, metadata ...int) (*intrusionStartupFileControl, *Service, intrusionBackendGuard, []byte, intrusionStartupRestartLedger, intrusionStartupReplacementProof, intrusionStartupReplacementProof, intrusionBackendPhaseLive, intrusionBackendKernelObservation) {
	t.Helper()
	c, s, g, guard := intrusionStartupFilesFixtureWithFormat(t, true, format, metadata...)
	_, _, _, _, st := intrusionPhaseUseFixture(t, s, c.lock, g, guard, "persisted")
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	scope := intrusionStartupHandoffIdentity(g, guard, core.Hash("target model fixture"), core.Hash("target origin fixture"))
	ledger := intrusionStartupRestartLedger{Scope: scope,
		CapsulePin: intrusionRejoinPin{Exists: true, SHA256: core.Hash("target capsule fixture")}}
	ledger.Capsule = intrusionStartupHandoffCapsule{Format: 1, Scope: scope}
	ledger.Restart = intrusionStartupRestartIntent{1 + scope.IssuedBoottime, ledger.CapsulePin.SHA256, 1, ":1.7"}
	seal := func(v any) string {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return hardeningJournalDigest(append(raw, '\n'))
	}
	ledger.RestartPin = intrusionRejoinPin{Exists: true, SHA256: seal(ledger.Restart)}
	ledger.Claim = intrusionStartupRestartClaim{BootID: scope.BootID, CapsuleSHA: ledger.CapsulePin.SHA256, Format: 1,
		InvocationID: core.ID(), NetNS: scope.NetNS, PID: scope.OldPID + 1, Start: scope.OldStart + 1, RestartSHA: ledger.RestartPin.SHA256}
	ledger.ClaimPin = intrusionRejoinPin{Exists: true, SHA256: seal(ledger.Claim)}
	pid, start := strconv.FormatUint(uint64(ledger.Claim.PID), 10), strconv.FormatUint(ledger.Claim.Start, 10)
	st.Actions.PID, st.Actions.ProcessStart = pid, start
	st.Timing.PID, st.Timing.ProcessStart = pid, start
	oldRun, oldInspect := s.Config.Run, s.Config.Inspect
	s.Config.Run = func(ctx context.Context, command string, args ...string) (string, error) {
		if command == "/usr/bin/systemctl" {
			return "MainPID=" + pid + "\nActiveState=active\n", nil
		}
		if command == "/usr/bin/fail2ban-client" && len(args) == 3 && args[2] == "process-start" {
			return start + "\n", nil
		}
		return oldRun(ctx, command, args...)
	}
	s.Config.Inspect = func(ctx context.Context, command string, args ...string) (string, error) {
		if command == "/usr/bin/python3" && len(args) == 6 && args[4] == pid {
			args = append([]string(nil), args...)
			args[4] = p.Observation.Legacy.PID
		}
		return oldInspect(ctx, command, args...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	live, err := s.observeIntrusionBackendPhaseForProcess(ctx, p, "persisted", nil, pid, start)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.observeIntrusionBackendPhase(ctx, p, "persisted"); err == nil {
		t.Fatal("original reader accepted replacement PID")
	}
	const now = 1794414000
	first := intrusionStartupReplacementProof{Format: 1, ClaimSHA: ledger.ClaimPin.SHA256, Nonce: core.ID(), Rows: []intrusionStartupReplacementTicket{},
		WallNS: now * int64(time.Second), Boottime: scope.IssuedBoottime + int64(time.Second), PID: ledger.Claim.PID, Start: ledger.Claim.Start,
		Invocation: ledger.Claim.InvocationID, Boot: scope.BootID, NetNS: scope.NetNS}
	for _, address := range []string{"127.0.0.3", "2001:db8::3"} {
		row := intrusionStartupHandoffRow{IP: address, Start: now - 0.875, End: now + 599.125, Duration: 600, Count: 3}
		ledger.Capsule.Rows = append(ledger.Capsule.Rows, intrusionStartupBoundHandoffRow{intrusionStartupHandoffRow: row, DataSHA: core.Hash("fixture ticket data")})
		first.Rows = append(first.Rows, intrusionStartupReplacementTicket{row, true, true})
	}
	second := first
	second.Rows = append([]intrusionStartupReplacementTicket(nil), first.Rows...)
	second.Nonce = core.ID()
	second.WallNS += 1000
	second.Boottime += 1000
	kernel := intrusionBackendKernelObservation{SaveIPv4: st.Save4, SaveIPv6: st.Save6, NftRuleset: st.Ruleset, NftTables: st.Directory}
	return c, s, g, guard, ledger, first, second, live, kernel
}

func TestIntrusionStartupTargetPairAcceptsQualifiedReplacement(t *testing.T) {
	for _, mode := range []string{"nonempty", "mixed-order", "empty-table", "empty-no-table"} {
		t.Run(mode, func(t *testing.T) {
			_, g, guard, ledger, a, b, live, kernel := intrusionStartupTargetFixture(t)
			if mode == "mixed-order" {
				a.Rows[0].IP = "91.2.3.4"
				ledger.Capsule.Rows[0].IP = "91.2.3.4"
				slices.SortFunc(a.Rows, func(a, b intrusionStartupReplacementTicket) int { return strings.Compare(a.IP, b.IP) })
				slices.SortFunc(ledger.Capsule.Rows, func(a, b intrusionStartupBoundHandoffRow) int { return strings.Compare(a.IP, b.IP) })
				b.Rows = slices.Clone(a.Rows)
				live.Timing.Bans = slices.Clone(live.Timing.Bans)
				live.Timing.Bans[0] = strings.Replace(live.Timing.Bans[0], "127.0.0.3", "91.2.3.4", 1)
				kernel.NftRuleset = bytes.ReplaceAll(kernel.NftRuleset, []byte("127.0.0.3"), []byte("91.2.3.4"))
			} else if mode != "nonempty" {
				a.Rows, b.Rows, ledger.Capsule.Rows = []intrusionStartupReplacementTicket{}, []intrusionStartupReplacementTicket{}, []intrusionStartupBoundHandoffRow{}
				live.Timing.Bans = []string{}
				if mode == "empty-no-table" {
					p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
					if err != nil {
						t.Fatal(err)
					}
					var err1, err2 error
					kernel.NftRuleset, _, _, err1 = intrusionBackendSplitNft(kernel.NftRuleset, p.TargetPolicy.Table, false)
					kernel.NftTables, _, _, err2 = intrusionBackendSplitNft(kernel.NftTables, p.TargetPolicy.Table, true)
					if err1 != nil || err2 != nil {
						t.Fatal(err1, err2)
					}
				} else {
					var doc map[string][]map[string]any
					if err := json.Unmarshal(kernel.NftRuleset, &doc); err != nil {
						t.Fatal(err)
					}
					for _, object := range doc["nftables"] {
						if set, ok := object["set"].(map[string]any); ok {
							set["elem"] = []any{}
						}
					}
					var err error
					kernel.NftRuleset, err = json.Marshal(doc)
					if err != nil {
						t.Fatal(err)
					}
				}
			}
			out, err := qualifyIntrusionStartupTargetPair(g, guard, ledger, a, b, live, live, kernel, kernel, 42)
			wantCount := 2
			if mode == "empty-table" || mode == "empty-no-table" {
				wantCount = 0
			}
			if err != nil || out.State != "current_target_observed" || out.TargetPresent != (mode != "empty-no-table") || len(out.ActiveAddresses) != wantCount || out.MutationAuthorized || out.PID == g.Startup.Manager.PID {
				t.Fatal(out, err)
			}
			if out.GuardSHA256 != hardeningJournalDigest(guard) || out.ClaimSHA256 != ledger.ClaimPin.SHA256 || out.RulesetSHA256 == "" || out.DirectorySHA256 == "" {
				t.Fatal("missing original binding", out)
			}
		})
	}
}

func TestIntrusionStartupTargetPairRejectsFalseCutover(t *testing.T) {
	for _, kind := range []string{"old-action", "old-kernel", "missing-target-v6", "foreign-kernel", "target-handle-drift", "directory-conflict", "same-nonce", "claim-forged", "retimed-original", "not-restored", "not-banned", "wire-other-process", "wire-missing", "wrong-factory", "extra-config", "wrong-dump", "guard-bytes", "late", "overflow", "old-generation", "capsule-format", "zero-invocation"} {
		t.Run(kind, func(t *testing.T) {
			_, g, guard, ledger, a, b, live, kernel := intrusionStartupTargetFixture(t)
			secondKernel := kernel
			secondKernel.NftRuleset = bytes.Clone(kernel.NftRuleset)
			secondKernel.NftTables = bytes.Clone(kernel.NftTables)
			generation := uint32(42)
			switch kind {
			case "old-action":
				live.Actions.Actions = []string{intrusionLegacyAction}
			case "old-kernel":
				kernel = g.Kernel
				secondKernel = kernel
			case "missing-target-v6":
				kernel.NftRuleset = bytes.ReplaceAll(kernel.NftRuleset, []byte("2001:db8::3"), []byte("2001:db8::9"))
				secondKernel = kernel
			case "foreign-kernel":
				kernel.NftRuleset = bytes.ReplaceAll(kernel.NftRuleset, []byte(`"name":"filter"`), []byte(`"name":"foreign"`))
				secondKernel = kernel
			case "target-handle-drift":
				secondKernel.NftRuleset = bytes.Replace(secondKernel.NftRuleset, []byte(`"handle":4`), []byte(`"handle":104`), 1)
			case "directory-conflict":
				kernel.NftTables = bytes.ReplaceAll(kernel.NftTables, []byte(`"handle":1,"name":"f2b-table"`), []byte(`"handle":99,"name":"f2b-table"`))
				secondKernel = kernel
			case "same-nonce":
				b.Nonce = a.Nonce
			case "claim-forged":
				ledger.Claim.PID++
			case "retimed-original":
				a.Rows[0].Start += 0.25
				a.Rows[0].End += 0.25
				b.Rows[0] = a.Rows[0]
			case "not-restored":
				a.Rows[0].Restored = false
				b.Rows[0] = a.Rows[0]
			case "not-banned":
				a.Rows[0].Banned = false
				b.Rows[0] = a.Rows[0]
			case "wire-other-process":
				live.Timing.PID = g.Startup.Manager.PID
			case "wire-missing":
				live.Timing.Bans = live.Timing.Bans[:1]
			case "wrong-factory":
				live.Factory.Data = []byte("# administrator third state\n")
			case "extra-config":
				live.Configuration.Bytes++
			case "wrong-dump":
				live.Dump = []byte(`{"format":1,"commands":[]}`)
			case "guard-bytes":
				guard = append(guard, ' ')
			case "late":
				b.Boottime = ledger.Scope.Deadline
			case "overflow":
				generation = ^uint32(0)
			case "old-generation":
				generation = g.Protection.BeforeGeneration
			case "capsule-format":
				ledger.Capsule.Format++
			case "zero-invocation":
				ledger.Claim.InvocationID = "00000000000000000000000000000000"
			}
			if _, err := qualifyIntrusionStartupTargetPair(g, guard, ledger, a, b, live, live, kernel, secondKernel, generation); err == nil {
				t.Fatal("false cutover accepted", kind)
			}
		})
	}
}

func TestIntrusionStartupTargetBoundaryRejectsMissingCustodyBeforeReads(t *testing.T) {
	s, g, guard, ledger, _, _, _, _ := intrusionStartupTargetFixture(t)
	s.Config.Run = func(context.Context, string, ...string) (string, error) {
		t.Fatal("missing custody dispatched")
		return "", nil
	}
	s.Config.Inspect = s.Config.Run
	if _, err := s.observeIntrusionStartupTargetCoverage(context.Background(), nil, g, guard, nil, ledger, nil); err == nil {
		t.Fatal("missing native custody accepted")
	}
}
