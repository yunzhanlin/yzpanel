package core

import (
	"encoding/json"
	"testing"
	"time"
)

func TestKEV(t *testing.T) {
	s := testStore(t)
	u := accessUser(t, s, "kevadmin", "admin", nil)
	v := accessUser(t, s, "kevview", "viewer", []string{"overview"})
	c := kevCatalog{"2026.12.16", time.Now().UTC().Add(-time.Hour), 1, []kevItem{{"CVE-2024-12345", "vendor", "product", "2026-12-16", "patch"}}}
	raw, _ := json.Marshal(c)
	if _, e := parseKEV(raw, time.Now()); e != nil {
		t.Fatal(e)
	}
	if s.storeKEV(v.ID, c) == nil {
		t.Fatal("viewer")
	}
	for range 2 {
		if e := s.storeKEV(u.ID, c); e != nil {
			t.Fatal(e)
		}
	}
	c.Items[0].Product = "changed"
	if s.storeKEV(u.ID, c) == nil {
		t.Fatal("conflict")
	}
	c.Released = c.Released.Add(-time.Hour)
	if s.storeKEV(u.ID, c) == nil {
		t.Fatal("rollback")
	}
	m := s.kevMatches([]idsRuleSummary{{References: []string{"CVE-2024-12345"}}})
	if m["matches"].(map[string]kevItem)["CVE-2024-12345"].Product != "product" {
		t.Fatal(m)
	}
	c.Items = append(c.Items, c.Items[0])
	c.Count++
	raw, _ = json.Marshal(c)
	if _, e := parseKEV(raw, time.Now()); e == nil {
		t.Fatal("duplicate")
	}
}
