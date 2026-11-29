//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func TestIntrusionStartupSteadyReloadOnce(t *testing.T) {
	for _, scenario := range []string{"known", "lost-reply", "no-effect", "interrupted-before-reload"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			dir, err := os.OpenRoot(privateFixtureDir(t))
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			claim := intrusionStartupRestartClaim{PID: 4567, InvocationID: core.ID()}
			ledger := intrusionStartupRestartLedger{Claim: claim, ClaimPin: intrusionRejoinPin{Exists: true, SHA256: core.Hash("original claim")},
				Restart: intrusionStartupRestartIntent{ManagerOwner: ":1.4"}}
			plan := intrusionStartupPlan{Format: 3, Properties: intrusionStartupPropertiesFixture()}
			current := intrusionStartupPropertiesFixture()
			current["MainPID"], current["InvocationID"] = "4567", claim.InvocationID
			current["DropInPaths"] = "/" + intrusionStartupDropIn
			current["ExecStart"] = intrusionStartupUnstartedCommand("/usr/bin/python3.11", "-I -B /"+intrusionStartupLauncher)
			current["Restart"] = "on-failure"
			steady := intrusionStartupDefinitionProperties(current)
			current["Restart"], current["NeedDaemonReload"] = "no", "yes"
			transient := intrusionStartupDefinitionProperties(current)
			if _, err := decodeIntrusionStartupReplacementDefinition(transient, &plan, claim, false); err == nil {
				t.Fatal("ordinary recovery accepted a dirty definition")
			}
			if _, err := decodeIntrusionStartupReplacementDefinition(steady, &plan, claim, false); err == nil {
				t.Fatal("ordinary recovery accepted the permanent definition")
			}
			for _, bad := range []string{
				strings.Replace(steady, "MainPID=4567", "MainPID=4568", 1),
				strings.Replace(steady, "NeedDaemonReload=no", "NeedDaemonReload=yes", 1),
				strings.Replace(steady, "Restart=on-failure", "Restart=always", 1),
				strings.Replace(steady, "DropInPaths=", "DropInPaths=/etc/foreign ", 1),
			} {
				if _, err := decodeIntrusionStartupReplacementDefinition(bad, &plan, claim, true); err == nil {
					t.Fatal("accepted foreign or unapplied permanent definition")
				}
			}
			files := intrusionRejoinPin{Exists: true, SHA256: core.Hash("fixed two files")}
			now := transient
			reads, calls := 0, 0
			inspect := func(context.Context) (intrusionStartupDefinitionView, error) {
				reads++
				if scenario == "interrupted-before-reload" && reads == 2 {
					return intrusionStartupDefinitionView{}, errors.New("process interrupted")
				}
				return decodeIntrusionStartupReplacementDefinition(now, &plan, claim, true)
			}
			reload := func(_ context.Context, owner string) error {
				calls++
				if owner != ledger.Restart.ManagerOwner {
					t.Fatal("original manager owner not bound")
				}
				records, err := readIntrusionStartupSteadyLoad(dir, files, &plan, ledger)
				if err != nil || !records.pin.Exists || records.ack.Exists || records.observed.Exists {
					t.Fatal("reload must follow durable intent", err)
				}
				if scenario != "no-effect" {
					now = steady
				}
				if scenario != "known" {
					return errors.New("unavailable reply")
				}
				return nil
			}
			do := func() error {
				return loadIntrusionStartupSteadyDefinition(ctx, dir, files, &plan, ledger, inspect, reload)
			}
			ok := scenario == "known" || scenario == "lost-reply"
			if err := do(); (err == nil) != ok {
				t.Fatal("first dispatch outcome", err)
			}
			records, err := readIntrusionStartupSteadyLoad(dir, files, &plan, ledger)
			if err != nil || !records.pin.Exists || records.ack.Exists != (scenario == "known") || records.observed.Exists != ok {
				t.Fatal("wrong evidence after first dispatch", err)
			}
			count := calls
			if err := do(); (err == nil) != ok || calls != count || calls > 1 || scenario == "interrupted-before-reload" && calls != 0 {
				t.Fatal("durable intent replayed or changed disposition", calls, err)
			}
			if again, err := readIntrusionStartupSteadyLoad(dir, files, &plan, ledger); err != nil || again != records {
				t.Fatal("original reload records changed", err)
			}
			if _, err := readIntrusionStartupSteadyLoad(dir, intrusionRejoinPin{Exists: true, SHA256: core.Hash("other")}, &plan, ledger); err == nil {
				t.Fatal("accepted a different file transaction")
			}
		})
	}
}

func TestIntrusionStartupSteadyRecoveryKeepsKnownDeletionAcrossGenerationChanges(t *testing.T) {
	intent := intrusionStartupReplacementCleanupIntent{
		CreateIntentSHA256: core.Hash("original creation"),
		Coverage:           intrusionStartupReplacementKernel{Generation: 100, ClaimSHA256: core.Hash("original claim")},
	}
	for _, tc := range []struct {
		name         string
		generation   uint32
		acknowledged bool
		change       func(*intrusionStartupReplacementKernel, *intrusionStartupProtectionTableProof)
		ok           bool
	}{
		{"unknown-adjacent", 101, false, nil, true},
		{"unknown-later", 102, false, nil, false},
		{"acknowledged-later", 102, true, nil, true},
		{"acknowledged-earlier", 100, true, nil, false},
		{"recreated-table", 102, true, func(_ *intrusionStartupReplacementKernel, table *intrusionStartupProtectionTableProof) {
			table.Present = true
		}, false},
		{"different-claim", 102, true, func(c *intrusionStartupReplacementKernel, _ *intrusionStartupProtectionTableProof) {
			c.ClaimSHA256 = core.Hash("other claim")
		}, false},
		{"changed-sample", 102, true, func(_ *intrusionStartupReplacementKernel, table *intrusionStartupProtectionTableProof) {
			table.Generation++
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			coverage := intrusionStartupReplacementKernel{ClaimSHA256: intent.Coverage.ClaimSHA256, Generation: tc.generation}
			table := intrusionStartupProtectionTableProof{IntentSHA256: intent.CreateIntentSHA256,
				AbsenceConfirmed: true, Generation: tc.generation}
			if tc.change != nil {
				tc.change(&coverage, &table)
			}
			err := verifyIntrusionStartupReplacementAbsence(intent, coverage, intrusionStartupProtectionOriginSnapshot{Table: table}, tc.acknowledged)
			if (err == nil) != tc.ok {
				t.Fatal("wrong recovery disposition", err)
			}
		})
	}
}
