package wafgeo

import (
	"slices"
	"testing"
)

func BenchmarkRegionalPrefixes(b *testing.B) {
	catalogue, err := Catalogue()
	if err != nil {
		b.Fatal(err)
	}
	for _, scenario := range []struct {
		name  string
		areas [][2]string
	}{
		{"yangquan", [][2]string{{"山西", "Yangquan"}}},
		{"shenzhen", [][2]string{{"广东", "Shenzhen"}}},
		{"beijing-province", [][2]string{{"北京", ""}}},
		{"three-cities", [][2]string{{"山西", "Yangquan"}, {"广东", "Shenzhen"}, {"浙江", "Ningbo"}}},
		{"parent-and-city", [][2]string{{"广东", ""}, {"广东", "Shenzhen"}}},
	} {
		b.Run(scenario.name, func(b *testing.B) {
			var ids []string
			for _, area := range scenario.areas {
				for _, region := range catalogue {
					if region.Province == area[0] && region.City == area[1] {
						ids = append(ids, region.ID)
					}
				}
			}
			if len(ids) != len(scenario.areas) {
				b.Fatalf("expected %d areas, loaded %d", len(scenario.areas), len(ids))
			}
			slices.Sort(ids)
			prefixes, err := Prefixes(ids, 100_000)
			if err != nil || len(prefixes) == 0 {
				b.Fatalf("fixture prefixes: %d, %v", len(prefixes), err)
			}
			b.ReportAllocs()
			expected := len(prefixes)
			for b.Loop() {
				prefixes, err := Prefixes(ids, 100_000)
				if err != nil || len(prefixes) != expected {
					b.Fatalf("prefixes: %d, %v", len(prefixes), err)
				}
			}
			b.ReportMetric(float64(expected), "prefixes/op")
		})
	}
}
