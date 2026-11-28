package core

import (
	"encoding/json"
	"golang.org/x/crypto/bcrypt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type panelUpdateRoundTrip func(*http.Request) (*http.Response, error)

func (f panelUpdateRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPanelUpdateHTTPAuthCSRFMenuAndFixedExecutor(t *testing.T) {
	store := testStore(t)
	id := ID()
	hash, _ := bcrypt.GenerateFromPassword([]byte("panel-test-only"), bcrypt.MinCost)
	store.DB.Exec(`INSERT INTO users VALUES(?,?,?,?)`, id, "admin", hash, Now())
	a, err := NewServer(store, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100"})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	root := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if !strings.HasPrefix(r.URL.Path, "/v1/panel-update") {
			t.Fatal(r.URL.Path)
		}
		send(w, 200, PanelUpdateStatus{Current: "0.1.0-dev.717-m750"})
	}))
	defer root.Close()
	a.Executor.Client = root.Client()
	a.Executor.Client.Transport = panelUpdateRoundTrip(func(r *http.Request) (*http.Response, error) {
		r.URL.Scheme = "http"
		r.URL.Host = strings.TrimPrefix(root.URL, "http://")
		return http.DefaultTransport.RoundTrip(r)
	})
	req := func(method, path, body, csrf string, cookie *http.Cookie) *httptest.ResponseRecorder {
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
	if w := req("GET", "/api/panel-update/status", "", "", nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	login := req("POST", "/api/login", `{"username":"admin","password":"panel-test-only"}`, "", nil)
	if login.Code != 200 {
		t.Fatal(login.Body.String())
	}
	cookie := login.Result().Cookies()[0]
	var session map[string]string
	json.Unmarshal(login.Body.Bytes(), &session)
	body := `{"request_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","version":"0.1.0-dev.718-m751","current":"0.1.0-dev.717-m750"}`
	if w := req("POST", "/api/panel-update", body, "wrong", cookie); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := req("GET", "/api/panel-update/status", "", "", cookie); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := req("POST", "/api/panel-update", body, session["csrf"], cookie); w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	before := calls
	if _, err := store.DB.Exec(`INSERT INTO app_user_roles(user_id,role,site_ids)VALUES(?,'viewer','[]')`, id); err != nil {
		t.Fatal(err)
	}
	if w := req("GET", "/api/panel-update/status", "", "", cookie); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if calls != before {
		t.Fatal("viewer reached root")
	}
}
