package core

import (
	"context"
	"encoding/json"
	"golang.org/x/crypto/bcrypt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func acmeCreationSnapshot(t *testing.T, s *Store) string {
	t.Helper()
	var all []any
	for _, name := range []string{"sites", "site_domains", "jobs", "acme_accounts", "acme_orders", "acme_challenges", "acme_renewals", "certificates", "audit_logs"} {
		rows, e := s.DB.Query(`SELECT * FROM ` + name + ` ORDER BY rowid`)
		if e != nil {
			t.Fatal(e)
		}
		cols, e := rows.Columns()
		if e != nil {
			t.Fatal(e)
		}
		var records [][]any
		for rows.Next() {
			v := make([]any, len(cols))
			refs := make([]any, len(cols))
			for i := range v {
				refs[i] = &v[i]
			}
			if e = rows.Scan(refs...); e != nil {
				t.Fatal(e)
			}
			records = append(records, v)
		}
		if e = rows.Err(); e != nil {
			t.Fatal(e)
		}
		rows.Close()
		all = append(all, []any{name, cols, records})
	}
	raw, e := json.Marshal(all)
	if e != nil {
		t.Fatal(e)
	}
	return string(raw)
}
func TestACMEOriginalReceiptBeforeCurrentAdmission(t *testing.T) {
	for _, mode := range []string{"later-terms", "site-stopped", "provider-no-longer-available"} {
		t.Run(mode, func(t *testing.T) {
			s, site, in, p := acmeFixture(t)
			key := ID()
			id, e := s.QueueACME(in, p, key, "admin")
			if e != nil {
				t.Fatal(e)
			}
			switch mode {
			case "later-terms":
				p.Terms = "data:text/plain,new-test-terms"
			case "site-stopped":
				_, e = s.DB.Exec(`UPDATE sites SET status='stopped' WHERE id=?`, site.ID)
				if e != nil {
					t.Fatal(e)
				}
			case "provider-no-longer-available":
				p = ACMEProvider{}
			}
			before := acmeCreationSnapshot(t, s)
			same, e := s.QueueACME(in, p, key, "admin")
			if e != nil || same != id {
				t.Fatalf("original receipt gated on later admission: got=%q err=%v", same, e)
			}
			if acmeCreationSnapshot(t, s) != before {
				t.Fatal("read refreshed account terms, order, site or audit")
			}
			if _, e = s.QueueACME(in, p, ID(), "admin"); e == nil {
				t.Fatal("fresh order bypassed current admission")
			}
			if acmeCreationSnapshot(t, s) != before {
				t.Fatal("rejected fresh order changed business rows")
			}
		})
	}
}
func TestACMEOriginalReceiptHTTPBeforeCancelledDirectory(t *testing.T) {
	s, site, in, p := acmeFixture(t)
	hash, e := bcrypt.GenerateFromPassword([]byte("private-acme-fixture-password"), bcrypt.MinCost)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.DB.Exec(`INSERT INTO users VALUES(?,?,?,?)`, ID(), "admin", hash, Now()); e != nil {
		t.Fatal(e)
	}
	a, e := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing-private-test"})
	if e != nil {
		t.Fatal(e)
	}
	request := func(path string, body any, key, csrf string, cookie *http.Cookie, cancelled bool) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest("POST", "http://127.0.0.1:19100"+path, strings.NewReader(string(raw)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "http://127.0.0.1:19100")
		r.Header.Set("Idempotency-Key", key)
		r.Header.Set("X-CSRF-Token", csrf)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		if cancelled {
			ctx, cancel := context.WithCancel(r.Context())
			cancel()
			r = r.WithContext(ctx)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	login := request("/api/login", map[string]string{"username": "admin", "password": "private-acme-fixture-password"}, "", "", nil, false)
	if login.Code != 200 {
		t.Fatal(login.Code, login.Body.String())
	}
	cookie := login.Result().Cookies()[0]
	var session accountSession
	if e = json.Unmarshal(login.Body.Bytes(), &session); e != nil {
		t.Fatal(e)
	}
	// Construct a prior publicly eligible queue record without contacting any CA.
	site.Domain = "receipt.example.org"
	site.Settings.PublicIngress = true
	if _, e = s.DB.Exec(`UPDATE sites SET domain=?,settings_json=? WHERE id=?`, site.Domain, marshalString(site.Settings), site.ID); e != nil {
		t.Fatal(e)
	}
	in.ExpectedDomains = []string{site.Domain}
	in.Provider = "letsencrypt-staging"
	in.Terms = "https://terms.example.test/original"
	p.ID = in.Provider
	p.Terms = in.Terms
	key := ID()
	id, e := s.QueueACME(in, p, key, "admin")
	if e != nil {
		t.Fatal(e)
	}
	before := acmeCreationSnapshot(t, s)
	got := request("/api/acme/orders", in, key, session.CSRF, cookie, true)
	var receipt map[string]string
	_ = json.Unmarshal(got.Body.Bytes(), &receipt)
	if got.Code != 202 || receipt["job_id"] != id {
		t.Fatalf("original receipt still depends on a live discovery context: %d %s", got.Code, got.Body.String())
	}
	if acmeCreationSnapshot(t, s) != before {
		t.Fatal("original HTTP read changed business rows")
	}
	for _, tc := range []struct {
		name, csrf string
		cookie     *http.Cookie
		want       int
	}{{"no-session", session.CSRF, nil, 401}, {"bad-csrf", "wrong", cookie, 403}} {
		t.Run(tc.name, func(t *testing.T) {
			w := request("/api/acme/orders", in, key, tc.csrf, tc.cookie, true)
			if w.Code != tc.want {
				t.Fatal("auth gate bypassed", w.Code, w.Body.String())
			}
		})
	}
	changed := in
	changed.Redirect = !in.Redirect
	if got = request("/api/acme/orders", changed, key, session.CSRF, cookie, true); got.Code != 409 {
		t.Fatal("changed original request was not rejected before discovery", got.Code)
	}
	// Cancellation is the test's directory-unavailable condition, not a real CA
	// outage. A fresh key must still try current discovery and fail with 503.
	if got = request("/api/acme/orders", in, ID(), session.CSRF, cookie, true); got.Code != 503 {
		t.Fatal("fresh order bypassed directory admission", got.Code)
	}
	if acmeCreationSnapshot(t, s) != before {
		t.Fatal("denied/new requests changed business rows")
	}
}

func TestACMEOriginalReceiptRejectsChangedConsentAndMalformedHistory(t *testing.T) {
	s, _, in, p := acmeFixture(t)
	key := ID()
	id, e := s.QueueACME(in, p, key, "admin")
	if e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"site", "provider", "email", "terms", "consent", "auto-renew", "redirect"} {
		t.Run(name, func(t *testing.T) {
			changed := in
			switch name {
			case "site":
				changed.SiteID = ID()
			case "provider":
				changed.Provider = "other"
			case "email":
				changed.Email = "different@example.test"
			case "terms":
				changed.Terms = "data:text/plain,different"
			case "consent":
				changed.AcceptTerms = false
			case "auto-renew":
				changed.AutoRenew = !in.AutoRenew
			case "redirect":
				changed.Redirect = !in.Redirect
			}
			before := acmeCreationSnapshot(t, s)
			if _, e = s.QueueACME(changed, p, key, "admin"); e == nil {
				t.Fatal("original key accepted changed request")
			}
			if acmeCreationSnapshot(t, s) != before {
				t.Fatal("rejection rewrote original history")
			}
		})
	}
	for _, state := range []string{"queued", "running", "failed", "succeeded"} {
		t.Run(state, func(t *testing.T) {
			if _, e = s.DB.Exec(`UPDATE acme_orders SET state=? WHERE id=?`, state, id); e != nil {
				t.Fatal(e)
			}
			before := acmeCreationSnapshot(t, s)
			if got, e := s.QueueACME(in, p, key, "admin"); e != nil || got != id {
				t.Fatal("original state not observed", got, e)
			}
			if acmeCreationSnapshot(t, s) != before {
				t.Fatal("receipt retried or refreshed original state")
			}
		})
	}
	t.Run("damaged-id", func(t *testing.T) {
		if _, e = s.DB.Exec(`UPDATE acme_orders SET id='damaged-id' WHERE id=?`, id); e != nil {
			t.Fatal(e)
		}
		before := acmeCreationSnapshot(t, s)
		if _, e = s.QueueACME(in, p, key, "admin"); e == nil {
			t.Fatal("damaged original receipt accepted")
		}
		if acmeCreationSnapshot(t, s) != before {
			t.Fatal("damaged original receipt changed")
		}
	})
}
