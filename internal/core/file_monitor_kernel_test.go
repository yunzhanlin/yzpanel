package core

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFileMonitorKernelHTTPReadOnlyRouteAndMenuCeiling(t *testing.T) {
	store := testStore(t)
	accessUser(t, store, "kernel-reader", "admin", []string{"security"})
	accessUser(t, store, "site-reader", "viewer", []string{"sites"})
	a, err := NewServer(store, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing"})
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "GET" || r.URL.Path != "/v1/app-modules/file-monitor/events" || r.URL.RawQuery != "limit=20&offset=0" {
			t.Fatal("wrong event proxy", r.Method, r.URL.Path, r.URL.RawQuery)
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"source":"linux-inotify","read_only":true,"available":false,"batches":[],"total":0,"offset":0,"requested_limit":20,"next_offset":0,"has_more":false}`))}, nil
	})}}
	login := func(name string) *http.Cookie {
		r := httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"username":"`+name+`","password":"access-test-password-long"}`))
		r.Header.Set("Origin", a.Config.Origin)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		return w.Result().Cookies()[0]
	}
	get := func(query string, cookie *http.Cookie) int {
		r := httptest.NewRequest("GET", "/api/app-modules/file-monitor/events?"+query, nil)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w.Code
	}
	if status := get("limit=20&offset=0", nil); status != 401 || calls != 0 {
		t.Fatal(status, calls)
	}
	if status := get("limit=20&offset=0", login("site-reader")); status != 403 || calls != 0 {
		t.Fatal(status, calls)
	}
	cookie := login("kernel-reader")
	if status := get("limit=20&offset=0", cookie); status != 200 || calls != 1 {
		t.Fatal(status, calls)
	}
	for _, q := range []string{"site_id=../outside", "limit=20&limit=20", "offset=-1", "resource_id=not-supported", "unknown=1"} {
		if status := get(q, cookie); status != 400 || calls != 1 {
			t.Fatal("invalid observer query reached executor", q, status, calls)
		}
	}
}
