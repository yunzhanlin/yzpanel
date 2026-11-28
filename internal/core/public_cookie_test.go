package core

import (
	"encoding/json"
	"golang.org/x/crypto/bcrypt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestPublicEntrySessionsDoNotReplaceOtherPanelsOnSameHost(t *testing.T) {
	jar, _ := cookiejar.New(nil)
	for _, entry := range []string{"First12345", "Other12345"} {
		s := testStore(t)
		access, err := s.PanelAccess()
		if err != nil {
			t.Fatal(err)
		}
		access.HTTPEnabled, access.HTTPIP, access.HTTPPort, access.HTTPEntry = true, "127.0.0.1", 27727, entry
		if _, err = s.CommitPanelAccess(access, "admin"); err != nil {
			t.Fatal(err)
		}
		a := &Server{Store: s}
		r := httptest.NewRequest("POST", "http://127.0.0.1:27727/api/login", nil)
		r.Header.Set("X-Panel-Connection", "public-http")
		w := httptest.NewRecorder()
		a.cookie(w, r, entry, 43200)
		cookies := w.Result().Cookies()
		if len(cookies) != 1 || cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
			t.Fatal("public session flags changed")
		}
		u, _ := url.Parse("http://127.0.0.1:27727/" + entry + "/api/login")
		jar.SetCookies(u, cookies)
	}
	for _, entry := range []string{"First12345", "Other12345"} {
		u, _ := url.Parse("http://127.0.0.1:28888/" + entry + "/api/me")
		cookies := jar.Cookies(u)
		if len(cookies) != 1 || cookies[0].Value != entry || cookies[0].Name != "panel_session_"+entry {
			t.Fatal("another panel replaced the session", entry)
		}
	}
	u, _ := url.Parse("http://127.0.0.1:27727/api/me")
	if len(jar.Cookies(u)) != 0 {
		t.Fatal("public cookie leaked to the bare API")
	}
}

func TestPublicLogoutCannotFallBackToALegacyRootCookie(t *testing.T) {
	s := testStore(t)
	access, _ := s.PanelAccess()
	access.HTTPEnabled, access.HTTPIP, access.HTTPPort, access.HTTPEntry = true, "127.0.0.1", 27727, "Logout1234"
	if _, err := s.CommitPanelAccess(access, "admin"); err != nil {
		t.Fatal(err)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte("test-password-long"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec(`INSERT INTO users VALUES(?,?,?,?)`, ID(), "admin", hash, Now()); err != nil {
		t.Fatal(err)
	}
	a, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:27727", Socket: "/missing.sock"})
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body, csrf string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://127.0.0.1:27727"+path, strings.NewReader(body))
		r.Header.Set("Origin", "http://127.0.0.1:27727")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Panel-Connection", "public-http")
		r.Header.Set("X-CSRF-Token", csrf)
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	login := request("POST", "/api/login", `{"username":"admin","password":"test-password-long"}`, "")
	if login.Code != 200 {
		t.Fatal(login.Code, login.Body.String())
	}
	cookie := login.Result().Cookies()[0]
	var session accountSession
	if err = json.Unmarshal(login.Body.Bytes(), &session); err != nil {
		t.Fatal(err)
	}
	legacy := &http.Cookie{Name: "panel_session", Value: cookie.Value}
	if got := request("GET", "/api/me", "", "", legacy); got.Code != 401 {
		t.Fatal("legacy root cookie admitted public authentication")
	}
	if got := request("GET", "/api/me", "", "", legacy, cookie); got.Code != 200 {
		t.Fatal("public cookie was confused with legacy cookie")
	}
	if got := request("POST", "/api/logout", `{}`, session.CSRF, legacy, cookie); got.Code != 200 {
		t.Fatal(got.Code, got.Body.String())
	}
	if got := request("GET", "/api/me", "", "", legacy, cookie); got.Code != 401 {
		t.Fatal("logout did not revoke the public token")
	}
}

func TestPublicLogoutExpiresOnlyItsOwnEntryCookie(t *testing.T) {
	s := testStore(t)
	access, _ := s.PanelAccess()
	access.HTTPEnabled, access.HTTPIP, access.HTTPPort, access.HTTPEntry = true, "127.0.0.1", 27727, "Logout1234"
	if _, err := s.CommitPanelAccess(access, "admin"); err != nil {
		t.Fatal(err)
	}
	a := &Server{Store: s}
	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:27727/api/logout", nil)
	r.Header.Set("X-Panel-Connection", "public-http")
	w := httptest.NewRecorder()
	a.cookie(w, r, "", -1)
	if value := w.Header().Get("Set-Cookie"); !strings.Contains(value, "Path=/Logout1234/") || !strings.Contains(value, "Max-Age=0") {
		t.Fatal("logout did not expire the scoped session")
	}
	r.Header.Del("X-Panel-Connection")
	w = httptest.NewRecorder()
	a.cookie(w, r, "local", 60)
	if w.Result().Cookies()[0].Path != "/" {
		t.Fatal("loopback session scope changed")
	}
}
