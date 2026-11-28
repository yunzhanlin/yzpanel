//go:build linux

package executor

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestIntrusionTargetCASCleanupPostAllowsOnlyOriginalTargetRemoval(t *testing.T) {
	for _, kind := range []string{"valid-removal", "other-table", "current-tickets", "rules", "legacy-policy", "target-still-present", "missing-directory"} {
		t.Run(kind, func(t *testing.T) {
			before := intrusionBackendPhaseObservation{DirectorySHA256: "full including target", OtherDirectorySHA256: strings.Repeat("a", 64), RulesetSHA256: "legacy full"}
			before.Kernel.TargetPresent = true
			before.Kernel.OldUnownedSHA256 = "other full"
			before.Kernel.OldIPv4.PolicySHA256 = "old4"
			before.Kernel.OldIPv6.PolicySHA256 = "old6"
			after := before
			after.Kernel.TargetPresent = false
			after.DirectorySHA256 = "full without target"
			switch kind {
			case "other-table":
				after.OtherDirectorySHA256 = strings.Repeat("b", 64)
			case "current-tickets":
				after.Live.Timing.Bans = []string{"changed current"}
			case "rules":
				after.RulesetSHA256 = "changed"
			case "legacy-policy":
				after.Kernel.OldIPv6.PolicySHA256 = "changed"
			case "target-still-present":
				after.Kernel.TargetPresent = true
			case "missing-directory":
				after.OtherDirectorySHA256 = ""
			}
			e := intrusionTargetCleanupPost(before, after)
			if (e == nil) != (kind == "valid-removal") {
				t.Fatal(kind, e)
			}
		})
	}
}
func TestIntrusionTargetCASDirectoryExcludesOnlyExactOwnedTarget(t *testing.T) {
	rows := []map[string]any{{"table": map[string]any{"family": "ip", "name": "filter", "handle": 1}}, {"table": map[string]any{"family": "inet", "name": "f2b-table", "handle": 3}}, {"table": map[string]any{"family": "inet", "name": "administrator", "handle": 4}}}
	before, _ := json.Marshal(map[string]any{"nftables": rows})
	remaining, _, _, e := intrusionBackendSplitNft(before, "f2b-table", true)
	if e != nil {
		t.Fatal(e)
	}
	identity, e := intrusionDirectoryIdentity(remaining, "f2b-table")
	if e != nil {
		t.Fatal(e)
	}
	expected, _ := json.Marshal(map[string]any{"nftables": []any{rows[0], rows[2]}})
	want, e := intrusionDirectoryIdentity(expected, "f2b-table")
	if e != nil || want != identity {
		t.Fatal("removed foreign table", e)
	}
	rows[2]["table"].(map[string]any)["handle"] = 5
	changed, _ := json.Marshal(map[string]any{"nftables": rows})
	rest, _, _, e := intrusionBackendSplitNft(changed, "f2b-table", true)
	if e != nil {
		t.Fatal(e)
	}
	now, e := intrusionDirectoryIdentity(rest, "f2b-table")
	if e != nil || now == identity {
		t.Fatal("administrator replacement ignored", e)
	}
}
