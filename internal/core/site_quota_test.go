package core

import "testing"

func TestQuotaRequiresExplicitLimitAndPreviousValue(t *testing.T) {
	var zero uint64
	large := uint64(104857601)
	if !(SiteQuotaChange{1, &zero, &zero}).Valid() {
		t.Fatal("explicit removal rejected")
	}
	for _, q := range []SiteQuotaChange{{0, &zero, &zero}, {1, nil, &zero}, {1, &zero, nil}, {1, &zero, &large}} {
		if q.Valid() {
			t.Fatal("invalid quota accepted")
		}
	}
}
