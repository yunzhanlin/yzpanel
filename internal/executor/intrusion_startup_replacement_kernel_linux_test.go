//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestIntrusionStartupReplacementKernelRejectsMissingCoverage(t *testing.T) {
	raw := intrusionLegacyRulesetFixture(t)
	var rules struct {
		Objects []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(raw, &rules); err != nil {
		t.Fatal(err)
	}
	tables := make([]map[string]json.RawMessage, 0, 3)
	for _, object := range rules.Objects {
		if object["table"] != nil || object["metainfo"] != nil {
			tables = append(tables, object)
		}
	}
	dir, err := json.Marshal(map[string]any{"nftables": tables})
	if err != nil {
		t.Fatal(err)
	}
	sample := intrusionBackendKernelObservation{SaveIPv4: intrusionLegacySave4, SaveIPv6: intrusionLegacySave6, NftRuleset: raw, NftTables: dir}
	got, err := qualifyIntrusionStartupReplacementKernel(sample, []int{2882}, intrusionLegacyKernelBans(), "f2b-table")
	if err != nil || len(got.ActiveAddresses) != 2 || got.RulesetSHA256 == "" || got.DirectorySHA256 == "" {
		t.Fatal(got, err)
	}
	for name, change := range map[string]func(*intrusionBackendKernelObservation){
		"wrong-port": func(sample *intrusionBackendKernelObservation) {
			sample.SaveIPv4 = bytes.ReplaceAll(sample.SaveIPv4, []byte("--dports 2882"), []byte("--dports 22"))
		},
		"address-mismatch": func(sample *intrusionBackendKernelObservation) {
			sample.SaveIPv6 = bytes.ReplaceAll(sample.SaveIPv6, []byte("2001:db8::3/128"), []byte("2001:db8::9/128"))
		},
		"empty-native": func(sample *intrusionBackendKernelObservation) {
			sample.NftRuleset = []byte(`{"nftables":[]}`)
		},
		"unknown-directory": func(sample *intrusionBackendKernelObservation) {
			sample.NftTables = []byte(`{"nftables":[{"opaque":{}}]}`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			bad := sample
			change(&bad)
			if _, err := qualifyIntrusionStartupReplacementKernel(bad, []int{2882}, intrusionLegacyKernelBans(), "f2b-table"); err == nil {
				t.Fatal("incomplete replacement coverage accepted")
			}
		})
	}
}
