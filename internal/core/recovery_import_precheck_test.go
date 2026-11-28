package core

import "testing"

func TestRecoveryImportPrecheckRejectsForgedReadiness(t *testing.T) {
	v := RecoveryImportPrecheck{ID: ID(), State: "complete", UpdatedAt: Now(), CollectionID: ID(), SnapshotSHA256: Hash("snapshot"), SourceSchema: 55, SourceArchitecture: "amd64", TargetArchitecture: "amd64", TargetOS: "Debian 12", Checks: []RecoveryImportCheck{{Code: "target_empty", Status: "blocked", Detail: "目标已有业务"}}, Phases: []string{"预检"}, TargetCheckedAt: Now()}
	if !ValidRecoveryImportPrecheck(v) {
		t.Fatal("valid precheck rejected")
	}
	for _, kind := range []string{"applied", "ready", "state", "time", "code", "status", "component", "runtime"} {
		bad := v
		switch kind {
		case "applied":
			bad.DestinationApplied = true
		case "ready":
			bad.ReadyToApply = true
		case "state":
			bad.State = "restored"
		case "time":
			bad.TargetCheckedAt = "yesterday"
		case "code":
			bad.Checks = append(append([]RecoveryImportCheck{}, v.Checks...), v.Checks[0])
		case "status":
			bad.Checks = []RecoveryImportCheck{{Code: "x", Status: "ready", Detail: "bad"}}
		case "component":
			bad.Components = []RecoveryComponent{{Kind: "site", TargetID: ID(), Status: "restored"}}
		case "runtime":
			bad.Runtimes = []RecoveryRuntime{{ID: ""}}
		}
		if ValidRecoveryImportPrecheck(bad) {
			t.Fatal(kind)
		}
	}
	pending := RecoveryImportPrecheck{ID: ID(), State: "running", UpdatedAt: Now(), Checks: v.Checks}
	if ValidRecoveryImportPrecheck(pending) {
		t.Fatal("pending leaked old success")
	}
}
