package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestLoginAdmissionIsBoundedAndRejectsWithoutDatabaseWrites(t *testing.T) {
	s := testStore(t)
	a, err := NewServer(s, Config{DataDir: t.TempDir(), Origin: "http://127.0.0.1:19100"})
	if err != nil {
		t.Fatal(err)
	}
	post := func(address string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:19100/api/login", strings.NewReader("{}"))
		r.RemoteAddr = address
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	for range cap(a.loginProofs) {
		a.loginProofs <- struct{}{}
	}
	for n := 0; n < 8; n++ {
		w := post("198.51.100.1:5555")
		if w.Code != 429 || w.Header().Get("Retry-After") != "1" {
			t.Fatalf("login work limit: %d %v", w.Code, w.Header())
		}
	}
	if w := post("198.51.100.1:6666"); w.Code != 429 || w.Header().Get("Retry-After") != "60" {
		t.Fatalf("per-source limit: %d %v", w.Code, w.Header())
	}
	for n := 2; n <= 113; n++ {
		if w := post(fmt.Sprintf("198.51.100.%d:5555", n)); w.Code != 429 || w.Header().Get("Retry-After") != "1" {
			t.Fatalf("admission %d: %d %v", n, w.Code, w.Header())
		}
	}
	for range cap(a.loginProofs) {
		<-a.loginProofs
	}
	if w := post("198.51.100.114:5555"); w.Code != 429 || w.Header().Get("Retry-After") != "60" {
		t.Fatalf("global limit: %d %v", w.Code, w.Header())
	}
	var events, audits int
	if err := s.DB.QueryRow(`SELECT (SELECT count(*) FROM login_events), (SELECT count(*) FROM audit_logs WHERE action='auth.login')`).Scan(&events, &audits); err != nil || events != 0 || audits != 0 {
		t.Fatalf("rate limited requests wrote events=%d audits=%d err=%v", events, audits, err)
	}
}

func TestLogoutCookieExpiresOnlyAfterRevocation(t *testing.T) {
	s := testStore(t)
	hash, err := bcrypt.GenerateFromPassword([]byte("fixture-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`INSERT INTO users(id,username,password_hash,created_at) VALUES(?,?,?,?)`, ID(), "admin", hash, Now()); err != nil {
		t.Fatal(err)
	}
	a, err := NewServer(s, Config{DataDir: t.TempDir(), Origin: "https://panel.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body, csrf string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://panel.example.test"+path, strings.NewReader(body))
		r.Header.Set("Origin", "https://panel.example.test")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", csrf)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	login := request(http.MethodPost, "/api/login", `{"username":"admin","password":"fixture-password"}`, "", nil)
	var session accountSession
	cookies := login.Result().Cookies()
	if login.Code != 200 || json.Unmarshal(login.Body.Bytes(), &session) != nil || len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly {
		t.Fatalf("HTTPS login: %d %v %s", login.Code, login.Header(), login.Body.String())
	}
	cookie := cookies[0]
	if _, err := s.DB.Exec(`CREATE TRIGGER logout_unavailable BEFORE DELETE ON sessions BEGIN SELECT RAISE(ABORT, 'storage unavailable'); END;`); err != nil {
		t.Fatal(err)
	}
	unavailable := request(http.MethodPost, "/api/logout", "{}", session.CSRF, &http.Cookie{Name: "panel_session", Value: cookie.Value})
	if unavailable.Code != 503 || unavailable.Header().Get("Set-Cookie") != "" {
		t.Fatalf("failed logout: %d %v", unavailable.Code, unavailable.Header())
	}
	if w := request(http.MethodGet, "/api/me", "", "", cookie); w.Code != 200 {
		t.Fatalf("session disappeared after failed revocation: %d", w.Code)
	}
	if _, err := s.DB.Exec(`DROP TRIGGER logout_unavailable`); err != nil {
		t.Fatal(err)
	}
	logout := request(http.MethodPost, "/api/logout", "{}", session.CSRF, cookie)
	expired := logout.Result().Cookies()
	if logout.Code != 200 || len(expired) != 1 || expired[0].MaxAge != -1 {
		t.Fatalf("successful logout: %d %v", logout.Code, logout.Header())
	}
	if w := request(http.MethodGet, "/api/me", "", "", cookie); w.Code != 401 {
		t.Fatalf("revoked session returned %d", w.Code)
	}
}

func TestVerifiedPasswordCannotSurviveAccountCredentialChange(t *testing.T) {
	s := testStore(t)
	password := "fixture-password"
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	id := ID()
	if _, err := s.DB.Exec(`INSERT INTO users(id,username,password_hash,created_at) VALUES(?,?,?,?)`, id, "admin", hash, Now()); err != nil {
		t.Fatal(err)
	}
	checked, err := s.authenticatePassword("admin", password)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`UPDATE users SET password_hash=? WHERE id=?`, []byte("replaced"), id); err != nil {
		t.Fatal(err)
	}
	tx, err := s.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := currentAccountProof(tx, checked); !errors.Is(err, errCredentials) {
		t.Fatalf("stale proof accepted: %v", err)
	}
}
