package core

import (
	"encoding/json"
	"testing"
)

// JSON construction also compiles against the prior request type, allowing the
// old Store's missing domain-intent contract to be reproduced before the fix.
func requestWithACMEDomains(t *testing.T, in ACMERequest, domains any) ACMERequest {
	t.Helper()
	raw, e := json.Marshal(in)
	if e != nil {
		t.Fatal(e)
	}
	var fields map[string]any
	if e = json.Unmarshal(raw, &fields); e != nil {
		t.Fatal(e)
	}
	fields["expected_domains"] = domains
	raw, e = json.Marshal(fields)
	if e != nil {
		t.Fatal(e)
	}
	var out ACMERequest
	if e = json.Unmarshal(raw, &out); e != nil {
		t.Fatal(e)
	}
	return out
}
func TestACMENewOrderRequiresObservedDomains(t *testing.T) {
	for _, mode := range []string{"missing", "empty", "changed-before-registration", "duplicate", "invalid"} {
		t.Run(mode, func(t *testing.T) {
			s, site, in, p := acmeFixture(t)
			switch mode {
			case "missing":
				in = requestWithACMEDomains(t, in, nil)
			case "empty":
				in = requestWithACMEDomains(t, in, []string{})
			case "changed-before-registration":
				in = requestWithACMEDomains(t, in, []string{site.Domain})
				if _, e := s.DB.Exec(`UPDATE sites SET domain='later.example.test' WHERE id=?`, site.ID); e != nil {
					t.Fatal(e)
				}
			case "duplicate":
				in = requestWithACMEDomains(t, in, []string{site.Domain, site.Domain})
			case "invalid":
				in = requestWithACMEDomains(t, in, []string{"../etc"})
			}
			before := acmeCreationSnapshot(t, s)
			if id, e := s.QueueACME(in, p, ID(), "admin"); e == nil {
				t.Fatalf("unbound or changed domain request registered %q", id)
			}
			if acmeCreationSnapshot(t, s) != before {
				t.Fatal("rejected intent wrote account/order or site metadata")
			}
		})
	}
}

func TestACMEKnownDomainReceiptKeepsOriginalAndLegacyRead(t *testing.T) {
	s, site, in, p := acmeFixture(t)
	originalDomains := append([]string{site.Domain}, site.Settings.Domains...)
	in = requestWithACMEDomains(t, in, originalDomains)
	key := ID()
	id, e := s.QueueACME(in, p, key, "admin")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.DB.Exec(`UPDATE sites SET domain='later.example.test' WHERE id=?`, site.ID); e != nil {
		t.Fatal(e)
	}
	before := acmeCreationSnapshot(t, s)
	if got, e := s.QueueACME(in, ACMEProvider{}, key, "admin"); e != nil || got != id {
		t.Fatal("original order read depends on current domain/provider", got, e)
	}
	changed := requestWithACMEDomains(t, in, []string{"later.example.test"})
	if _, e = s.QueueACME(changed, p, key, "admin"); e == nil {
		t.Fatal("same key accepted different requested domains")
	}
	legacy := requestWithACMEDomains(t, in, nil)
	if got, e := s.QueueACME(legacy, ACMEProvider{}, key, "admin"); e != nil || got != id {
		t.Fatal("legacy original observation lost", got, e)
	}
	if _, e = s.QueueACME(legacy, p, ID(), "admin"); e == nil {
		t.Fatal("legacy missing intent created new order")
	}
	if acmeCreationSnapshot(t, s) != before {
		t.Fatal("observing/rejecting changed original business rows")
	}
}
func TestACMEDomainIntentUsesTransactionCurrentRow(t *testing.T) {
	s, site, in, p := acmeFixture(t)
	in = requestWithACMEDomains(t, in, []string{site.Domain})
	if _, _, e := checkedACMENewSite(s.DB, in, p); e != nil {
		t.Fatal(e)
	}
	before := acmeCreationSnapshot(t, s)
	tx, e := s.DB.Begin()
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if _, e = tx.Exec(`UPDATE sites SET domain='new-in-transaction.example.test' WHERE id=?`, site.ID); e != nil {
		t.Fatal(e)
	}
	if _, _, e = checkedACMENewSite(tx, in, p); e == nil {
		t.Fatal("transaction admission used an earlier site snapshot")
	}
	if e = tx.Rollback(); e != nil {
		t.Fatal(e)
	}
	if acmeCreationSnapshot(t, s) != before {
		t.Fatal("isolated transaction probe changed source rows")
	}
}
