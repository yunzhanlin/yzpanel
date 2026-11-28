package core

import (
	"encoding/json"
	"golang.org/x/crypto/bcrypt"
	"io"
	"local/panel/internal/sshconfig"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSSHPreviewRequiresSecurityAdministratorAndCSRF(t *testing.T) {
	s := testStore(t)
	hash, _ := bcrypt.GenerateFromPassword([]byte("test-password-long"), bcrypt.MinCost)
	for _, role := range []string{"admin", "viewer", "operator", "limited"} {
		if _, err := s.DB.Exec(`INSERT INTO users VALUES(?,?,?,?)`, role, role, hash, Now()); err != nil {
			t.Fatal(err)
		}
		if role != "admin" {
			actual := role
			if role == "limited" {
				actual = "admin"
			}
			if _, err := s.DB.Exec(`INSERT INTO app_user_roles VALUES(?,?, '[]')`, role, actual); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := s.DB.Exec(`INSERT INTO app_user_menus VALUES('limited','["overview"]',1)`); err != nil {
		t.Fatal(err)
	}
	a, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing.sock"})
	if err != nil {
		t.Fatal(err)
	}
	calls, rootCode := 0, 200
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != "POST" || r.URL.Path != "/v1/security/ssh/preview" {
			t.Fatal("preview attempted a live write", r.Method, r.URL.Path)
		}
		calls++
		var in SSHConfigurationPreviewRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Settings.PermitRootLogin != "prohibit-password" || in.Settings.Ports[0] != 2222 {
			t.Fatal("unnormalized settings reached root", err, in)
		}
		body := `{"status":"validated_preview","source_revision":"revision","settings":{"ports":[2222],"password_authentication":"no","permit_root_login":"prohibit-password","pubkey_authentication":"yes","max_auth_tries":5},"files":["/etc/ssh/sshd_config"],"warnings":["preview only"],"checked_at":"2026-10-22T00:00:00Z","private_source":"PRIVATE-ROOT-SOURCE"}`
		if rootCode != 200 {
			body = `{"error":"PRIVATE-ROOT-ERROR"}`
		}
		return &http.Response{StatusCode: rootCode, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}}
	login := func(role string) (*http.Cookie, string) {
		r := httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"username":"`+role+`","password":"test-password-long"}`))
		r.Header.Set("Origin", "http://127.0.0.1:19100")
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		var session accountSession
		if err := json.Unmarshal(w.Body.Bytes(), &session); err != nil || w.Code != 200 {
			t.Fatal("login failed", err, w.Code)
		}
		return w.Result().Cookies()[0], session.CSRF
	}
	input := SSHConfigurationPreviewRequest{Settings: sshconfig.Settings{Ports: []int{2222}, PasswordAuthentication: "no", PermitRootLogin: "without-password", PubkeyAuthentication: "yes", MaxAuthTries: 5}}
	request := func(cookie *http.Cookie, csrf string, in SSHConfigurationPreviewRequest) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(in)
		r := httptest.NewRequest("POST", "/api/security/ssh/preview", strings.NewReader(string(raw)))
		r.Header.Set("Origin", "http://127.0.0.1:19100")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", csrf)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	if w := request(nil, "", input); w.Code != 401 || calls != 0 {
		t.Fatal("anonymous preview reached executor", w.Code, calls)
	}
	for _, role := range []string{"viewer", "operator", "limited"} {
		cookie, csrf := login(role)
		if w := request(cookie, csrf, input); w.Code != 403 || calls != 0 {
			t.Fatal("unauthorized preview reached executor", role, w.Code, calls)
		}
	}
	cookie, csrf := login("admin")
	if w := request(cookie, "bad-csrf", input); w.Code != 403 || calls != 0 {
		t.Fatal("invalid CSRF reached executor", w.Code, calls)
	}
	bad := input
	bad.Settings.Ports = []int{0}
	if w := request(cookie, csrf, bad); w.Code != 400 || calls != 0 {
		t.Fatal("invalid settings reached executor", w.Code, calls)
	}
	if w := request(cookie, csrf, input); w.Code != 200 || calls != 1 || strings.Contains(w.Body.String(), "PRIVATE-ROOT-SOURCE") {
		t.Fatal("preview failed or private root fields leaked", w.Code, calls, w.Body.String())
	}
	rootCode = 409
	if w := request(cookie, csrf, input); w.Code != 409 || calls != 2 || strings.Contains(w.Body.String(), "PRIVATE-ROOT-ERROR") {
		t.Fatal("root diagnostics leaked", w.Code, calls, w.Body.String())
	}
	owner := "admin"
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.Path != "/v1/security/ssh/change" {
			t.Fatal("status read performed mutation", r.Method, r.URL.Path)
		}
		body := `{"id":"change","phase":"pending_login","pending":true,"owner":"` + owner + `","confirmation_command":"sudo fixed-command","private_source":"PRIVATE-SOURCE"}`
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}}
	for _, owned := range []bool{true, false} {
		if !owned {
			owner = "other"
		}
		r := httptest.NewRequest("GET", "/api/security/ssh/change", nil)
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		var status SSHChangeStatus
		if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil || w.Code != 200 || status.Owned != owned || status.Owner != "" || strings.Contains(w.Body.String(), "PRIVATE-SOURCE") || !owned && status.ConfirmationCommand != "" {
			t.Fatal("status exposes private state or another owner's command", w.Code, status, err)
		}
	}
}
