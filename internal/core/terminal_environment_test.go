package core

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestTerminalEnvironmentHTTPRequiresMatchingSessionOwnerAndGrant(t *testing.T) {
	s := testStore(t)
	hash, err := bcrypt.GenerateFromPassword([]byte("test-password-long"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"first", "second"} {
		if _, err := s.DB.Exec(`INSERT INTO users VALUES(?,?,?,?)`, name, name, hash, Now()); err != nil {
			t.Fatal(err)
		}
	}
	a, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing.sock"})
	if err != nil {
		t.Fatal(err)
	}
	id := ID()
	reads := 0
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		reads++
		if r.URL.Path != "/v1/terminal/sessions" && r.URL.Path != "/v1/terminal/sessions/"+id {
			t.Fatalf("unexpected executor path %q", r.URL.Path)
		}
		v := terminalSnapshot{ID: id, User: "panel-task", CWD: "/var/lib/panel-tasks/work/目录 with space", Type: "xterm-256color", Running: true}
		raw, _ := json.Marshal(v)
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})}}
	request := func(method, path, body, csrf, grant string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", "http://127.0.0.1:19100")
		r.Header.Set("X-CSRF-Token", csrf)
		r.Header.Set("X-Terminal-Token", grant)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	login := func(name string) (string, string, *http.Cookie) {
		w := request("POST", "/api/login", `{"username":"`+name+`","password":"test-password-long"}`, "", "", nil)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		var auth map[string]string
		_ = json.Unmarshal(w.Body.Bytes(), &auth)
		cookie := w.Result().Cookies()[0]
		w = request("POST", "/api/terminal/grant", `{"password":"test-password-long"}`, auth["csrf"], "", cookie)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		var grant map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &grant)
		return auth["csrf"], grant["token"].(string), cookie
	}
	csrf, grant, cookie := login("first")
	w := request("POST", "/api/terminal/sessions", `{"cols":100,"rows":30}`, csrf, grant, cookie)
	if w.Code != 201 {
		t.Fatal(w.Code, w.Body.String())
	}
	w = request("GET", "/api/terminal/sessions/"+id, "", csrf, grant, cookie)
	var out terminalSnapshot
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.CWD != "/var/lib/panel-tasks/work/目录 with space" || out.Type != "xterm-256color" {
		t.Fatal("actual executor environment dropped", w.Code, w.Body.String())
	}
	before := reads
	if w := request("GET", "/api/terminal/sessions/"+id, "", csrf, "", cookie); w.Code != 403 {
		t.Fatal("ordinary login leaked terminal environment", w.Code)
	}
	if w := request("GET", "/api/terminal/root/sessions/"+id, "", csrf, grant, cookie); w.Code != 403 {
		t.Fatal("restricted grant entered root endpoint", w.Code)
	}
	otherCSRF, otherGrant, otherCookie := login("second")
	if w := request("GET", "/api/terminal/sessions/"+id, "", otherCSRF, otherGrant, otherCookie); w.Code != 404 {
		t.Fatal("another owner read terminal environment", w.Code)
	}
	if w := request("GET", "/api/terminal/sessions/"+id, "", "", "", nil); w.Code != 401 {
		t.Fatal("anonymous environment read admitted", w.Code)
	}
	if reads != before {
		t.Fatal("denied environment reads reached executor")
	}
}
