package core

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFileMonitorHistoryDetailHTTPAuthorizationAndReadOnlyProxy(t *testing.T) {
	store := testStore(t)
	for _, u := range []struct {
		name, role string
		menus      []string
	}{{"full", "admin", nil}, {"security", "admin", []string{"security"}}, {"site-admin", "admin", []string{"sites"}}, {"reader", "viewer", []string{"sites"}}, {"operator", "operator", []string{"sites", "files"}}} {
		accessUser(t, store, u.name, u.role, u.menus)
	}
	server, err := NewServer(store, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing"})
	if err != nil {
		t.Fatal(err)
	}
	event := ID()
	calls := 0
	server.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "GET" || r.URL.Path != "/v1/app-modules/file-monitor/history/"+event || r.URL.RawQuery != "" {
			t.Fatal("unexpected proxy request", r.Method, r.URL.Path, r.URL.RawQuery)
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"state":"legacy","read_only":true,"detail":null}`))}, nil
	})}}
	login := func(name string) *http.Cookie {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"username":"`+name+`","password":"access-test-password-long"}`))
		r.Header.Set("Origin", server.Config.Origin)
		r.Header.Set("Content-Type", "application/json")
		server.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		return w.Result().Cookies()[0]
	}
	path := "/api/app-modules/file-monitor/history/" + event
	for _, name := range []string{"full", "security", "site-admin", "reader", "operator"} {
		cookie := login(name)
		before := calls
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", path, nil)
		r.AddCookie(cookie)
		server.ServeHTTP(w, r)
		allowed := name == "full" || name == "security"
		if allowed {
			if w.Code != 200 || calls != before+1 {
				t.Fatal(name, w.Code, calls)
			}
		} else if w.Code != 403 || calls != before {
			t.Fatal("role ceiling expanded", name, w.Code, calls)
		}
	}
	cookie := login("security")
	for _, suffix := range []string{"invalid", event + "?site_id=" + ID()} {
		before := calls
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/api/app-modules/file-monitor/history/"+suffix, nil)
		r.AddCookie(cookie)
		server.ServeHTTP(w, r)
		if w.Code != 400 || calls != before {
			t.Fatal("bad observer input reached executor", w.Code, calls)
		}
	}
}
