//go:build linux

package executor

import (
	"bytes"
	"embed"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// Exact private normal-service read-only observations. This does not confer
// mutation permission or prove native orphan retirement is implemented.
//
//go:embed testdata/intrusion-current-orphans/*
var intrusionCurrentOrphanFixtures embed.FS

func TestIntrusionRejoinReportsCurrentConflictWithoutLosingKnownEmpty(t *testing.T) {
	read := func(name string) []byte {
		b, e := intrusionCurrentOrphanFixtures.ReadFile("testdata/intrusion-current-orphans/" + name)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	var current intrusionBackendObservation
	if json.Unmarshal(read("current.json"), &current) != nil {
		t.Fatal("actual selected current observation")
	}
	k := intrusionBackendKernelObservation{SaveIPv4: read("ipv4.save"), SaveIPv6: read("ipv6.save"), NftRuleset: read("ruleset.json"), NftTables: read("tables.json")}
	image := intrusionRejoinImageOf(k)
	t.Run("known-empty-with-original-rejects", func(t *testing.T) {
		before, _ := json.Marshal(image)
		_, op, e := intrusionRejoinModel(image, current, "f2b-table")
		after, _ := json.Marshal(image)
		if e == nil || !errors.Is(e, errIntrusionRejoinCurrentKernel) || !strings.Contains(e.Error(), "IPv4") || op != "" || !bytes.Equal(before, after) {
			t.Fatal("known-empty conflict masked as missing ticket or changed raw policy", e)
		}
	})
	t.Run("unknown-wire-remains-unknown", func(t *testing.T) {
		missing := current
		missing.Timing.Bans = nil
		_, op, e := intrusionRejoinModel(image, missing, "f2b-table")
		if e == nil || errors.Is(e, errIntrusionRejoinCurrentKernel) || op != "" {
			t.Fatal("nil unknown became complete current policy", e)
		}
	})
	t.Run("constructed-empty-unique-comparison-no-native-cleanup-claim", func(t *testing.T) {
		// Pure fixture-only comparison to prove empty complete current state is
		// already supported once no untracked rejects exist. Never run this image.
		project := func(raw []byte) []byte {
			lines := []string{}
			inFilter := false
			for _, line := range strings.Split(string(raw), "\n") {
				if strings.HasPrefix(line, "*") {
					inFilter = line == "*filter"
				}
				if inFilter && strings.HasPrefix(line, "-A f2b-sshd -s ") {
					continue
				}
				lines = append(lines, line)
				if line == "COMMIT" {
					inFilter = false
				}
			}
			return []byte(strings.Join(lines, "\n"))
		}
		clean := image
		clean.Save4, clean.Save6 = project(image.Save4), project(image.Save6)
		var doc map[string][]map[string]json.RawMessage
		if json.Unmarshal(image.Nft, &doc) != nil {
			t.Fatal("actual NFT document")
		}
		out := []map[string]json.RawMessage{}
		for _, item := range doc["nftables"] {
			if r := item["rule"]; r != nil {
				var rule struct {
					Table, Chain string
					Expr         []json.RawMessage
				}
				if json.Unmarshal(r, &rule) != nil {
					t.Fatal("rule")
				}
				if rule.Table == "filter" && rule.Chain == "f2b-sshd" && len(rule.Expr) == 3 {
					continue
				}
			}
			out = append(out, item)
		}
		doc["nftables"] = out
		clean.Nft, _ = json.Marshal(doc)
		model, op, e := intrusionRejoinModel(clean, current, "f2b-table")
		if e != nil || op != "acknowledge-current-unique" || len(model.Removals) != 0 {
			t.Fatal("complete empty wire mistaken for unknown", e, op)
		}
	})
}
