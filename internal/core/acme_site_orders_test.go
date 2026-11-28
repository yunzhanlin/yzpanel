package core

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestSiteACMEOrdersBoundedIsolatedReadOnly(t *testing.T) {
	s, site, in, p := acmeFixture(t)
	other := settingsSite(t, s, "orders-other")
	for i := 0; i < 12; i++ {
		id, err := s.QueueACME(in, p, fmt.Sprint("original-order-", i), "admin")
		if err != nil {
			t.Fatal(err)
		}
		s.failACME(id, fmt.Errorf("original failure %d", i))
	}
	before := acmeCreationSnapshot(t, s)
	orders, err := s.SiteACMEOrders(site.ID)
	if err != nil || len(orders) != 10 {
		t.Fatal(len(orders), err)
	}
	if !strings.Contains(orders[0].Error, "11") || !strings.Contains(orders[9].Error, "2") {
		t.Fatal("original ordering not retained")
	}
	for _, o := range orders {
		if o.SiteID != site.ID || o.State != "failed" {
			t.Fatal("wrong site or state", o.ID)
		}
	}
	empty, err := s.SiteACMEOrders(other.ID)
	if err != nil || len(empty) != 0 {
		t.Fatal(err)
	}
	for _, id := range []string{"", "../etc", ID()} {
		if _, err = s.SiteACMEOrders(id); err == nil {
			t.Fatal("unknown site accepted")
		}
	}
	if before != acmeCreationSnapshot(t, s) {
		t.Fatal("observation rewrote original order")
	}
	raw, _ := json.Marshal(orders)
	for _, secret := range []string{"key_cipher", "account_url", "private_key", "baseline_tls", "idempotency_key"} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("private field exposed", secret)
		}
	}
}

func TestWebsiteACMEReadAuthAndInvalidDomainAdmissionBeforeNetwork(t *testing.T) {
	s, site, in, _ := acmeFixture(t)
	hash, _ := bcrypt.GenerateFromPassword([]byte("private-test-only"), bcrypt.MinCost)
	s.DB.Exec(`INSERT INTO users VALUES(?,?,?,?)`, ID(), "admin", hash, Now())
	a, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing-test"})
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body, csrf string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1:19100"+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "http://127.0.0.1:19100")
		r.Header.Set("X-CSRF-Token", csrf)
		r.Header.Set("Idempotency-Key", ID())
		if cookie != nil {
			r.AddCookie(cookie)
		}
		// A cancelled context proves that invalid admission did not depend on
		// reaching any remote directory; it must still report the local domain.
		if path == "/api/acme/orders" && method == "POST" {
			ctx, cancel := context.WithCancel(r.Context())
			cancel()
			r = r.WithContext(ctx)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	if got := request("GET", "/api/acme/orders?site_id="+site.ID, "", "", nil); got.Code != 401 {
		t.Fatal("orders exposed without authentication", got.Code)
	}
	login := request("POST", "/api/login", `{"username":"admin","password":"private-test-only"}`, "", nil)
	if login.Code != 200 {
		t.Fatal(login.Code)
	}
	cookie := login.Result().Cookies()[0]
	var session accountSession
	json.Unmarshal(login.Body.Bytes(), &session)
	if got := request("GET", "/api/acme/orders?site_id="+site.ID, "", session.CSRF, cookie); got.Code != 200 || strings.TrimSpace(got.Body.String()) != "[]" {
		t.Fatal(got.Code, got.Body.String())
	}
	in.Provider = "letsencrypt"
	in.Terms = "https://terms.example.test/confirmed"
	raw, _ := json.Marshal(in)
	before := acmeCreationSnapshot(t, s)
	got := request("POST", "/api/acme/orders", string(raw), session.CSRF, cookie)
	if got.Code != 409 || !strings.Contains(got.Body.String(), "正式域名") {
		t.Fatal("invalid domain reached directory", got.Code, got.Body.String())
	}
	if before != acmeCreationSnapshot(t, s) {
		t.Fatal("invalid request created an account or order")
	}
}
