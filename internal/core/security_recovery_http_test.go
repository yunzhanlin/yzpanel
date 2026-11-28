package core

import (
	"encoding/json"
	"golang.org/x/crypto/bcrypt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSecurityRecoveryHTTPAuthorizedReadOnlyAndOpaque(t *testing.T) {
	s := testStore(t)
	hash, _ := bcrypt.GenerateFromPassword([]byte("test-password-long"), bcrypt.MinCost)
	for _, role := range []string{"admin", "viewer"} {
		if _, err := s.DB.Exec(`INSERT INTO users VALUES(?,?,?,?)`, role, role, hash, Now()); err != nil {
			t.Fatal(err)
		}
	}
	_, _ = s.DB.Exec(`INSERT INTO app_user_roles VALUES('viewer','viewer','[]')`)
	a, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing.sock"})
	if err != nil {
		t.Fatal(err)
	}
	reads, rootCode := 0, 200
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.Path != "/v1/software/security-recovery" {
			t.Fatal("observer performed unexpected root action", r.Method, r.URL.Path)
		}
		reads++
		body := `{"state":"pending","blocked":true,"detail":"等待独立恢复","current":{"id":"0123456789abcdef0123456789abcdef","app":"system-hardening","action":"configure","phase":"prepared","updated_at":"2026-10-11T00:00:00Z","before":"CORE-SECRET"},"records":[],"kernel_before":"CORE-SECRET"}`
		if rootCode != 200 {
			body = `{"error":"PRIVATE-EXECUTOR-ERROR"}`
		}
		return &http.Response{StatusCode: rootCode, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}}
	request := func(cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/api/software/security-recovery", nil)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	login := func(role string) *http.Cookie {
		r := httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"username":"`+role+`","password":"test-password-long"}`))
		r.Header.Set("Origin", "http://127.0.0.1:19100")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		return w.Result().Cookies()[0]
	}
	if w := request(nil); w.Code != 401 || reads != 0 {
		t.Fatal("anonymous recovery access", w.Code, reads)
	}
	if w := request(login("viewer")); w.Code != 403 || reads != 0 {
		t.Fatal("site viewer recovery access", w.Code, reads)
	}
	cookie := login("admin")
	w := request(cookie)
	if w.Code != 200 || reads != 1 || strings.Contains(w.Body.String(), "CORE-SECRET") {
		t.Fatal("private images exposed", w.Code, w.Body.String())
	}
	var page SecurityRecoveryPage
	if err = json.Unmarshal(w.Body.Bytes(), &page); err != nil || !page.Blocked || page.Current == nil || page.Current.Action != "configure" {
		t.Fatal(page, err)
	}
	rootCode = 503
	w = request(cookie)
	if w.Code != 503 || strings.Contains(w.Body.String(), "PRIVATE-EXECUTOR-ERROR") {
		t.Fatal("private root error exposed", w.Code, w.Body.String())
	}
	var jobs int
	_ = s.DB.QueryRow("SELECT count(*) FROM runtime_jobs").Scan(&jobs)
	if jobs != 0 {
		t.Fatal("observer queued a mutation", jobs)
	}
}
