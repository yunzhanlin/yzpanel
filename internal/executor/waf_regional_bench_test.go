package executor

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"

	"local/panel/internal/core"
	"local/panel/internal/wafgeo"
)

func regionalRenderFixtures(t testing.TB) map[string]*core.WAFOperations {
	t.Helper()
	catalogue, err := wafgeo.Catalogue()
	if err != nil {
		t.Fatal(err)
	}
	fixtures := map[string]*core.WAFOperations{}
	for _, scenario := range []struct{ name, province, city string }{
		{"yangquan", "山西", "Yangquan"},
		{"shenzhen", "广东", "Shenzhen"},
		{"beijing-province", "北京", ""},
	} {
		for _, region := range catalogue {
			if region.Province == scenario.province && region.City == scenario.city {
				fixtures[scenario.name] = &core.WAFOperations{
					RegionRelease: wafgeo.Release,
					Regions: []core.WAFRegionalRule{{
						ID: strings.Repeat("a", 32), SiteID: strings.Repeat("b", 32),
						Areas: []string{region.ID}, Action: "block", Enabled: true,
					}},
				}
				break
			}
		}
		if fixtures[scenario.name] == nil {
			t.Fatalf("cannot find %s in the release catalogue", scenario.name)
		}
	}
	return fixtures
}

func TestRegionalWAFRenderWitness(t *testing.T) {
	for name, operations := range regionalRenderFixtures(t) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var rendered strings.Builder
			block, observe, err := renderWAFRegional(&rendered, operations, "$block", "$observe")
			if err != nil || block != "$pw_region_0_reason" || observe != "$observe" {
				t.Fatalf("unexpected render outcome: %q, %q, %v", block, observe, err)
			}
			prefixes, err := wafgeo.Prefixes(operations.Regions[0].Areas, wafRegionalPrefixLimit)
			if err != nil {
				t.Fatal(err)
			}
			var canonical strings.Builder
			canonical.WriteString("geo $remote_addr $pw_region_0 {\n  default 0;\n")
			for _, prefix := range prefixes {
				fmt.Fprintf(&canonical, "  %s 1;\n", prefix)
			}
			canonical.WriteString("}\n")
			if !strings.HasPrefix(rendered.String(), canonical.String()) {
				t.Fatal("regional Nginx directives differ from canonical CIDR formatting")
			}
			t.Logf("WAF-RENDER %s %d %x", name, rendered.Len(), sha256.Sum256([]byte(rendered.String())))
		})
	}
}

func TestRegionalWAFRenderBudgetIsShared(t *testing.T) {
	operations := regionalRenderFixtures(t)["beijing-province"]
	rule := operations.Regions[0]
	for i := 1; i < 7; i++ {
		rule.ID = fmt.Sprintf("%032x", i)
		operations.Regions = append(operations.Regions, rule)
	}
	cfg := core.DefaultWAFConfig()
	cfg.Operations = operations
	if _, err := core.DecodeWAFConfig(core.WAFSettings(cfg)); err != nil {
		t.Fatalf("the rule schema itself should admit the selected regions: %v", err)
	}
	withinBudget := *operations
	withinBudget.Regions = operations.Regions[:6]
	var rendered strings.Builder
	if _, _, err := renderWAFRegional(&rendered, &withinBudget, "$block", "$observe"); err != nil {
		t.Fatalf("six individually valid rules should fit: %v", err)
	}
	rendered.Reset()
	if _, _, err := renderWAFRegional(&rendered, operations, "$block", "$observe"); err == nil {
		t.Fatal("each rule is valid, but the complete selection exceeded the shared prefix budget")
	}
}

func BenchmarkRegionalWAFRender(b *testing.B) {
	for name, operations := range regionalRenderFixtures(b) {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				var rendered strings.Builder
				if _, _, err := renderWAFRegional(&rendered, operations, "$block", "$observe"); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
