package core

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHardeningChecksHTTPPreservesNullZeroAndReadAuthorization(t *testing.T) {
	s := testStore(t)
	accessUser(t, s, "allowed", "admin", []string{"runtimes"})
	accessUser(t, s, "denied", "admin", []string{"files"})
	a, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing.sock"})
	if err != nil {
		t.Fatal(err)
	}
	calls, legacy := 0, false
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "GET" || r.URL.Path != "/v1/software" {
			t.Fatal("read request became a root mutation", r.Method, r.URL.Path)
		}
		body := `[{"id":"system-hardening","installed":true,"healthy":false,"hardening_checks":{"profile":"baseline","checked_at":"2026-10-20T00:00:00Z","items":[{"key":"net.ipv4.conf.all.accept_redirects","expected":"0","actual":"0","state":"match"},{"key":"kernel.kptr_restrict","expected":"2","actual":null,"state":"read_error"}]}}]`
		if legacy {
			body = `[{"id":"system-hardening","installed":true,"healthy":true}]`
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})}}
	read := func(cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/api/software", nil)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	login := func(user string) *http.Cookie {
		r := httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"username":"`+user+`","password":"access-test-password-long"}`))
		r.Header.Set("Origin", a.Config.Origin)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal("fixture login failed", w.Code)
		}
		return w.Result().Cookies()[0]
	}
	if w := read(nil); w.Code != 401 || calls != 0 {
		t.Fatal("anonymous read reached executor", w.Code, calls)
	}
	if w := read(login("denied")); w.Code != 403 || calls != 0 {
		t.Fatal("unauthorized menu read reached executor", w.Code, calls)
	}
	cookie := login("allowed")
	w := read(cookie)
	var page SoftwareAppsPage
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Status) != 1 || page.Status[0].HardeningChecks == nil {
		t.Fatal("readonly contract missing", w.Code, w.Body.String())
	}
	checks := page.Status[0].HardeningChecks
	if checks.Profile != "baseline" || checks.CheckedAt == "" || len(checks.Items) != 2 || checks.Items[0].Actual == nil || *checks.Items[0].Actual != "0" || checks.Items[1].Actual != nil || !strings.Contains(w.Body.String(), `"actual":null`) {
		t.Fatal("missing reading became zero or disappeared", w.Body.String())
	}
	legacy = true
	w = read(cookie)
	page = SoftwareAppsPage{}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Status) != 1 || page.Status[0].HardeningChecks != nil || strings.Contains(w.Body.String(), "hardening_checks") {
		t.Fatal("legacy status invented individual observations", w.Code, w.Body.String())
	}
}
