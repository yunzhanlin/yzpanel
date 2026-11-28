package core

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/bcrypt"
)

func eabFixtureCredential() acmeEABCredential {
	return acmeEABCredential{KeyID: "local-test-key-id", HMACKey: base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))}
}

func TestACMEProductionProvidersAreDistinctAndZeroSSLEABRequired(t *testing.T) {
	count := 0
	seen := map[string]bool{}
	for _, p := range acmeProviders() {
		if !p.Test {
			count++
			if seen[p.Directory] {
				t.Fatal("duplicate production CA")
			}
			seen[p.Directory] = true
		}
	}
	p, e := findACMEProvider("zerossl")
	if e != nil || p.Test || !p.EABRequired || p.Directory != "https://acme.zerossl.com/v2/DV90" || count < 2 {
		t.Fatal("second real issuer missing")
	}
}

func TestACMEEABEncryptedIdempotentCASAndOrderBinding(t *testing.T) {
	s, site, in, _ := acmeFixture(t)
	p, _ := findACMEProvider("zerossl")
	p.Terms = "https://terms.example.org/current"
	site.Settings.PublicIngress = true
	in.Provider = p.ID
	in.Terms = p.Terms
	in.ExpectedDomains = []string{"www.example.org"}
	if _, e := s.DB.Exec(`UPDATE sites SET domain='www.example.org',settings_json=? WHERE id=?`, marshalString(site.Settings), site.ID); e != nil {
		t.Fatal(e)
	}
	if _, e := s.QueueACME(in, p, "missing-binding", "admin"); e == nil || !strings.Contains(e.Error(), "EAB") {
		t.Fatal("unbound order queued")
	}
	var accounts int
	s.DB.QueryRow(`SELECT count(*)FROM acme_accounts`).Scan(&accounts)
	if accounts != 0 {
		t.Fatal("rejected order created account")
	}
	credential := eabFixtureCredential()
	state, e := s.saveACMEEAB(p.ID, "", credential, "admin")
	if e != nil || !state.Configured || state.Registered || state.Revision == "" {
		t.Fatal("binding not saved", e)
	}
	var cipher []byte
	var at string
	s.DB.QueryRow(`SELECT credential_cipher,updated_at FROM acme_external_bindings WHERE provider=?`, p.ID).Scan(&cipher, &at)
	if strings.Contains(string(cipher), credential.KeyID) || strings.Contains(string(cipher), credential.HMACKey) {
		t.Fatal("plaintext credential persisted")
	}
	same, e := s.saveACMEEAB(p.ID, "", credential, "admin")
	if e != nil || same != state {
		t.Fatal("unknown response retry changed binding")
	}
	var raw []byte
	s.DB.QueryRow(`SELECT credential_cipher FROM acme_external_bindings WHERE provider=?`, p.ID).Scan(&raw)
	if string(raw) != string(cipher) {
		t.Fatal("same save rewrote ciphertext")
	}
	changed := credential
	changed.KeyID = "changed-key"
	if _, e = s.saveACMEEAB(p.ID, "", changed, "admin"); e == nil {
		t.Fatal("stale update accepted")
	}
	if _, e = decryptCredential(s.encryptionKey, "panel-acme-eab:other", cipher); e == nil {
		t.Fatal("cross-provider key decrypted")
	}
	id, e := s.QueueACME(in, p, "original-request", "admin")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.saveACMEEAB(p.ID, state.Revision, changed, "admin"); e == nil {
		t.Fatal("active account binding changed")
	}
	order, _ := s.ACMEOrder(id)
	s.DB.Exec(`UPDATE acme_accounts SET account_url='https://acme.zerossl.com/v2/DV90/account/test' WHERE id=?`, order.AccountID)
	s.failACME(id, fmt.Errorf("local-test failure"))
	if _, e = s.saveACMEEAB(p.ID, state.Revision, changed, "admin"); e == nil {
		t.Fatal("registered account binding changed")
	}
	// Registered accounts renew with their original account key and provider;
	// the bootstrap EAB secret is no longer needed to recover their identity.
	s.DB.Exec(`DELETE FROM acme_external_bindings WHERE provider=?`, p.ID)
	if b, e := s.acmeRegistrationBinding(s.DB, p); e != nil || b != nil {
		t.Fatal("registered identity requires new EAB", e)
	}
	if sameID, e := s.QueueACME(in, p, "original-request", "admin"); e != nil || sameID != id {
		t.Fatal("original order not recovered")
	}
	next, e := s.QueueACME(in, p, "renewal-request", "scheduler")
	if e != nil {
		t.Fatal(e)
	}
	nextOrder, _ := s.ACMEOrder(next)
	if nextOrder.AccountID != order.AccountID {
		t.Fatal("renewal changed account")
	}
	jobs, e := s.Jobs()
	if e != nil {
		t.Fatal(e)
	}
	encoded, _ := json.Marshal(jobs)
	if strings.Contains(string(encoded), credential.HMACKey) || strings.Contains(string(encoded), credential.KeyID) {
		t.Fatal("EAB leaked into jobs")
	}
}

func TestACMEEABValidationAndMigrationReadOnly(t *testing.T) {
	s := testStore(t)
	before := monthlySQLRows(t, s.DB, `SELECT * FROM schema_migrations ORDER BY version`)
	if e := s.migrateACMEEAB(); e != nil {
		t.Fatal(e)
	}
	if before != monthlySQLRows(t, s.DB, `SELECT * FROM schema_migrations ORDER BY version`) {
		t.Fatal("migration rewritten")
	}
	good := eabFixtureCredential()
	if _, e := decodeACMEEAB(good); e != nil {
		t.Fatal(e)
	}
	for _, v := range []acmeEABCredential{{KeyID: "", HMACKey: good.HMACKey}, {KeyID: "line\nbreak", HMACKey: good.HMACKey}, {KeyID: good.KeyID, HMACKey: "bad key"}, {KeyID: good.KeyID, HMACKey: base64.RawURLEncoding.EncodeToString([]byte("short"))}, {KeyID: good.KeyID, HMACKey: strings.Repeat("a", 173)}} {
		if _, e := decodeACMEEAB(v); e == nil {
			t.Fatal("invalid binding accepted")
		}
	}
	if _, e := s.saveACMEEAB("letsencrypt", "", good, "admin"); e == nil {
		t.Fatal("binding stored for wrong provider")
	}
}

func TestACMEEABActualJWSRegistrationAndExistingAccountLookup(t *testing.T) {
	binding, e := decodeACMEEAB(eabFixtureCredential())
	if e != nil {
		t.Fatal(e)
	}
	var server *httptest.Server
	registrations, lookups := 0, 0
	decode := func(v string) []byte {
		b, e := base64.RawURLEncoding.DecodeString(v)
		if e != nil {
			t.Error("invalid JWS encoding")
		}
		return b
	}
	type jws struct {
		Protected string `json:"protected"`
		Payload   string `json:"payload"`
		Signature string `json:"signature"`
	}
	server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Replay-Nonce", "local-jws-nonce")
		if r.URL.Path == "/directory" {
			fmt.Fprintf(w, `{"newNonce":%q,"newAccount":%q,"newOrder":%q,"meta":{"termsOfService":%q,"externalAccountRequired":true}}`, server.URL+"/nonce", server.URL+"/account", server.URL+"/orders", server.URL+"/terms")
			return
		}
		if r.URL.Path == "/nonce" {
			return
		}
		if r.URL.Path != "/account" {
			t.Error("unexpected endpoint")
			w.WriteHeader(404)
			return
		}
		raw, _ := io.ReadAll(io.LimitReader(r.Body, 16385))
		var outer jws
		if json.Unmarshal(raw, &outer) != nil {
			t.Error("invalid account JWS")
			w.WriteHeader(400)
			return
		}
		var body struct {
			Existing bool `json:"onlyReturnExisting"`
			EAB      *jws `json:"externalAccountBinding"`
			Agreed   bool `json:"termsOfServiceAgreed"`
		}
		if json.Unmarshal(decode(outer.Payload), &body) != nil {
			t.Error("invalid account payload")
			w.WriteHeader(400)
			return
		}
		if body.Existing {
			lookups++
			if body.EAB != nil {
				t.Error("existing account re-bound")
			}
		} else {
			registrations++
			if body.EAB == nil || !body.Agreed {
				t.Error("missing EAB or consent")
				w.WriteHeader(400)
				return
			}
			var protected struct{ Alg, Kid, URL string }
			json.Unmarshal(decode(body.EAB.Protected), &protected)
			if protected.Alg != "HS256" || protected.Kid != binding.KID || protected.URL != server.URL+"/account" {
				t.Error("EAB not bound to exact issuer")
			}
			mac := hmac.New(sha256.New, binding.Key)
			mac.Write([]byte(body.EAB.Protected + "." + body.EAB.Payload))
			if !hmac.Equal(mac.Sum(nil), decode(body.EAB.Signature)) {
				t.Error("EAB HMAC mismatch")
			}
			var header struct {
				JWK json.RawMessage `json:"jwk"`
			}
			json.Unmarshal(decode(outer.Protected), &header)
			if string(header.JWK) != string(decode(body.EAB.Payload)) {
				t.Error("EAB covers different ACME account key")
			}
		}
		w.Header().Set("Location", server.URL+"/account/owned")
		if !body.Existing {
			w.WriteHeader(201)
		}
		fmt.Fprint(w, `{"status":"valid"}`)
	}))
	defer server.Close()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := &acme.Client{Key: key, DirectoryURL: server.URL + "/directory", HTTPClient: server.Client()}
	account, e := registerACMEAccount(ctx, client, "local@example.org", server.URL+"/terms", binding, false)
	if e != nil || account.URI != server.URL+"/account/owned" {
		t.Fatal("registration failed", e)
	}
	// A fresh worker reconstructs its client using the same persisted key.
	next := &acme.Client{Key: key, DirectoryURL: client.DirectoryURL, HTTPClient: server.Client()}
	if _, e = registerACMEAccount(ctx, next, "local@example.org", server.URL+"/terms", nil, true); e != nil {
		t.Fatal(e)
	}
	if registrations != 1 || lookups != 1 {
		t.Fatal("unexpected account mutation count")
	}
}

func TestACMEEABHTTPAuthenticationCSRFAndSecretRedaction(t *testing.T) {
	s := testStore(t)
	hash, _ := bcrypt.GenerateFromPassword([]byte("local-eab-test-login"), bcrypt.MinCost)
	s.DB.Exec(`INSERT INTO users VALUES(?,?,?,?)`, ID(), "admin", hash, Now())
	a, e := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing-test"})
	if e != nil {
		t.Fatal(e)
	}
	request := func(method, path, body, csrf string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1:19100"+path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "http://127.0.0.1:19100")
		r.Header.Set("X-CSRF-Token", csrf)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	path := "/api/acme/providers/zerossl/eab"
	if got := request("GET", path, "", "", nil); got.Code != 401 {
		t.Fatal("anonymous read accepted")
	}
	login := request("POST", "/api/login", `{"username":"admin","password":"local-eab-test-login"}`, "", nil)
	if login.Code != 200 {
		t.Fatal(login.Code)
	}
	cookie := login.Result().Cookies()[0]
	var session accountSession
	json.Unmarshal(login.Body.Bytes(), &session)
	credential := eabFixtureCredential()
	raw := marshalString(map[string]string{"key_id": credential.KeyID, "hmac_key": credential.HMACKey, "expected_revision": ""})
	if got := request("POST", path, raw, "wrong", cookie); got.Code != 403 {
		t.Fatal("CSRF bypass")
	}
	if got := request("POST", path, raw, session.CSRF, cookie); got.Code != 200 {
		t.Fatal("binding save failed", got.Code)
	}
	get := request("GET", path, "", session.CSRF, cookie)
	if get.Code != 200 {
		t.Fatal(get.Code)
	}
	var state acmeEABState
	json.Unmarshal(get.Body.Bytes(), &state)
	if !state.Configured || state.Registered || state.Revision == "" {
		t.Fatal("read state incorrect")
	}
	if strings.Contains(get.Body.String(), credential.KeyID) || strings.Contains(get.Body.String(), credential.HMACKey) || strings.Contains(get.Body.String(), "cipher") {
		t.Fatal("secret disclosed")
	}
	if _, e := s.DB.Exec(`ALTER TABLE acme_external_bindings ADD COLUMN unexpected TEXT`); e != nil {
		t.Fatal(e)
	}
	if e := s.migrateACMEEAB(); e == nil {
		t.Fatal("unexpected migration structure accepted")
	}
}
