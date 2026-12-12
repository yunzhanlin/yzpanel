package core

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPublicHTTPLoginUsesOnlyTheConfiguredEntry(t *testing.T) {
	const (
		origin      = "http://192.0.2.10:27727"
		tlsOrigin   = "https://panel.example.test"
		entry       = "AbCd987654"
		credentials = `{"username":"http-admin","password":"access-test-password-long"}`
	)
	web := t.TempDir()
	if err := os.WriteFile(filepath.Join(web, "index.html"), []byte("<html>panel-spa</html>"), 0600); err != nil {
		t.Fatal(err)
	}
	store := testStore(t)
	accessUser(t, store, "http-admin", "admin", nil)
	settings, err := store.PanelAccess()
	if err != nil {
		t.Fatal(err)
	}
	settings.HTTPEnabled, settings.HTTPIP, settings.HTTPPort, settings.HTTPEntry = true, "192.0.2.10", 27727, entry
	settings, err = store.CommitPanelAccess(settings, "admin")
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewServer(store, Config{DataDir: t.TempDir(), WebDir: web, Origin: tlsOrigin, Socket: "/missing.sock"})
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, base, path, body, requestOrigin, csrf string, public, gatewayPeer bool, cookie *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, base+path, strings.NewReader(body))
		if gatewayPeer {
			r.RemoteAddr = "127.0.0.1:40000"
		}
		if public {
			r.Header.Set("X-Panel-Connection", "public-http")
			r.Header.Set("X-Forwarded-Proto", "http")
		}
		if requestOrigin != "" {
			r.Header.Set("Origin", requestOrigin)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", csrf)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	require := func(w *httptest.ResponseRecorder, status int) {
		t.Helper()
		if w.Code != status {
			t.Fatalf("HTTP %d, want %d: %s", w.Code, status, w.Body)
		}
	}
	front := call(http.MethodGet, origin, "/", "", "", "", true, true, nil)
	require(front, http.StatusOK)
	if !strings.Contains(front.Body.String(), "panel-spa") {
		t.Fatal("configured HTTP route did not serve the panel")
	}
	require(call(http.MethodGet, origin, "/api/bootstrap", "", "", "", true, true, nil), http.StatusOK)
	require(call(http.MethodGet, origin, "/api/me", "", "", "", true, true, nil), http.StatusUnauthorized)
	require(call(http.MethodGet, origin, "/api/health", "", "", "", true, false, nil), http.StatusForbidden)
	require(call(http.MethodGet, "http://192.0.2.10:27728", "/", "", "", "", true, true, nil), http.StatusForbidden)
	require(call(http.MethodPost, origin, "/api/bootstrap", "{}", origin, "", true, true, nil), http.StatusForbidden)
	require(call(http.MethodPost, origin, "/api/login", credentials, "", "", true, true, nil), http.StatusForbidden)
	require(call(http.MethodPost, origin, "/api/login", credentials, tlsOrigin, "", true, true, nil), http.StatusForbidden)
	login := call(http.MethodPost, origin, "/api/login", credentials, origin, "", true, true, nil)
	require(login, http.StatusOK)
	cookies := login.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Path != "/"+entry+"/" || cookies[0].Secure || !cookies[0].HttpOnly ||
		cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].Name == a.sessionCookieName() {
		t.Fatal("unexpected HTTP session cookie attributes")
	}
	cookie := cookies[0]
	var session accountSession
	if err := json.Unmarshal(login.Body.Bytes(), &session); err != nil || session.CSRF == "" {
		t.Fatal("login did not return CSRF token")
	}
	require(call(http.MethodGet, origin, "/api/me", "", "", "", true, true, cookie), http.StatusOK)

	renamed := *cookie
	renamed.Name = a.sessionCookieName()
	require(call(http.MethodGet, tlsOrigin, "/api/me", "", "", "", false, true, &renamed), http.StatusUnauthorized)
	tlsLogin := call(http.MethodPost, tlsOrigin, "/api/login", credentials, tlsOrigin, "", false, true, nil)
	require(tlsLogin, http.StatusOK)
	protected := tlsLogin.Result().Cookies()
	if len(protected) != 1 || !protected[0].Secure || protected[0].Name == cookie.Name {
		t.Fatal("HTTPS sessions must retain a distinct Secure cookie")
	}
	renamedProtected := *protected[0]
	renamedProtected.Name = cookie.Name
	require(call(http.MethodGet, origin, "/api/me", "", "", "", true, true, &renamedProtected), http.StatusUnauthorized)
	require(call(http.MethodPost, origin, "/api/logout", "{}", origin, "", true, true, cookie), http.StatusForbidden)
	logout := call(http.MethodPost, origin, "/api/logout", "{}", origin, session.CSRF, true, true, cookie)
	require(logout, http.StatusOK)
	cleared := logout.Result().Cookies()
	if len(cleared) != 1 || cleared[0].Name != cookie.Name || cleared[0].Path != cookie.Path || cleared[0].MaxAge != -1 {
		t.Fatal("logout must clear exactly the HTTP session cookie")
	}
	require(call(http.MethodGet, origin, "/api/me", "", "", "", true, true, cookie), http.StatusUnauthorized)
	require(call(http.MethodGet, tlsOrigin, "/api/me", "", "", "", false, true, protected[0]), http.StatusOK)
	settings.HTTPEnabled = false
	if _, err := store.CommitPanelAccess(settings, "admin"); err != nil {
		t.Fatal(err)
	}
	require(call(http.MethodGet, origin, "/", "", "", "", true, true, nil), http.StatusForbidden)
}
