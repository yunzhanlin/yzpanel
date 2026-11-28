//go:build linux

package executor

import (
	"encoding/json"
	"testing"
	"time"

	"local/panel/internal/core"
)

func TestIntrusionStartupReplacementProofChecksLiveOriginals(t *testing.T) {
	const now = 1794414000
	original := intrusionStartupHandoffRow{IP: "127.0.0.7", Start: now - 0.875, End: now + 599.125, Duration: 600, Count: 3}
	ledger := intrusionStartupRestartLedger{
		Scope:    intrusionStartupHandoffScope{Deadline: int64(90 * time.Second)},
		ClaimPin: intrusionRejoinPin{Exists: true, SHA256: core.Hash("claim")},
		Claim:    intrusionStartupRestartClaim{PID: 43, Start: 1000, InvocationID: core.ID(), BootID: "boot", NetNS: 42},
		Restart:  intrusionStartupRestartIntent{ArmedBoottime: int64(time.Second)},
		Capsule:  intrusionStartupHandoffCapsule{Rows: []intrusionStartupBoundHandoffRow{{intrusionStartupHandoffRow: original}}},
	}
	nonce := core.ID()
	valid := intrusionStartupReplacementProof{Format: 1, ClaimSHA: ledger.ClaimPin.SHA256, Nonce: nonce,
		Rows: []intrusionStartupReplacementTicket{{original, true, true}}, WallNS: now * int64(time.Second),
		Boottime: int64(2 * time.Second), PID: ledger.Claim.PID, Start: ledger.Claim.Start, Invocation: ledger.Claim.InvocationID,
		Boot: ledger.Claim.BootID, NetNS: ledger.Claim.NetNS}
	for name, change := range map[string]func(*intrusionStartupReplacementProof){
		"complete":       func(*intrusionStartupReplacementProof) {},
		"stale-nonce":    func(v *intrusionStartupReplacementProof) { v.Nonce = core.ID() },
		"foreign-pid":    func(v *intrusionStartupReplacementProof) { v.PID++ },
		"late":           func(v *intrusionStartupReplacementProof) { v.Boottime = ledger.Scope.Deadline },
		"count-drift":    func(v *intrusionStartupReplacementProof) { v.Rows[0].Count++ },
		"deadline-drift": func(v *intrusionStartupReplacementProof) { v.Rows[0].End += .125 },
		"pending-action": func(v *intrusionStartupReplacementProof) { v.Rows[0].Banned = false },
		"fresh-instead":  func(v *intrusionStartupReplacementProof) { v.Rows[0].Restored = false },
		"missing-live":   func(v *intrusionStartupReplacementProof) { v.Rows = v.Rows[:0] },
		"expired": func(v *intrusionStartupReplacementProof) {
			v.WallNS = (now + 600) * int64(time.Second)
			v.Rows = v.Rows[:0]
		},
	} {
		t.Run(name, func(t *testing.T) {
			proof := valid
			proof.Rows = append([]intrusionStartupReplacementTicket{}, valid.Rows...)
			change(&proof)
			raw, err := json.Marshal(proof)
			if err != nil {
				t.Fatal(err)
			}
			_, err = intrusionStartupReplacementProofDecode(raw, ledger, nonce)
			if (err == nil) != (name == "complete" || name == "expired") {
				t.Fatal(err)
			}
		})
	}
}

func TestIntrusionStartupReplacementPlanDoesNotRewriteV2(t *testing.T) {
	_, _, g, v := intrusionStartupFixture(t)
	g.Startup = &v
	g = intrusionStartupProtectedFixtureGuard(t, g)
	v.HandoffRoot, v.Format = "/etc/panel/security-apps", 2
	original, dropin, err := intrusionStartupHandoffRender(g, v)
	if err != nil {
		t.Fatal(err)
	}
	v.Format = 3
	newLauncher, newDropin, err := intrusionStartupHandoffRender(g, v)
	if err != nil || original == newLauncher || dropin != newDropin {
		t.Fatal("unexpected new startup image", err)
	}
	v.Format = 2
	again, _, err := intrusionStartupHandoffRender(g, v)
	if err != nil || again != original {
		t.Fatal("old handoff rendering changed", err)
	}
}
