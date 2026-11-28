//go:build linux

package executor

import (
	"strings"
	"testing"
)

func TestIntrusionNativeJSONRetainsCompleteInventoryBudgets(t *testing.T) {
	allowed := map[string]bool{"nftables": true}
	var out map[string]any
	if err := decodeIntrusionNativeJSON([]byte(`{"nftables":[{"set":{"name":"owned"}}]}`), &out, allowed, 8); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]string{
		"escaped-duplicate": `{"nftables":[],"\u006eftables":[]}`,
		"nested-duplicate":  `{"nftables":[{"set":{"name":"a","NAME":"b"}}]}`,
		"unknown-root":      `{"nftables":[],"foreign":[]}`,
		"trailing":          `{"nftables":[]} {}`,
		"scalar":            `null`, "array": `[]`,
		"node-budget": `{"nftables":[1,2,3,4,5,6,7,8,9]}`,
		"depth":       `{"nftables":` + strings.Repeat("[", 17) + `0` + strings.Repeat("]", 17) + `}`,
	} {
		t.Run(name, func(t *testing.T) {
			if err := decodeIntrusionNativeJSON([]byte(raw), &out, allowed, 8); err == nil {
				t.Fatal("partial or ambiguous inventory accepted")
			}
		})
	}
}
