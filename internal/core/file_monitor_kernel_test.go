package core

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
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
		if r.Method != "GET" || r.URL.Path != "/v1/app-modules/file-monitor/events" {
			t.Fatal("wrong event proxy", r.Method, r.URL.Path, r.URL.RawQuery)
		}
		if r.URL.Query().Get("snapshot") == "33.20."+strings.Repeat("a", 64) {
			return &http.Response{StatusCode: 409, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"error":"internal detail","code":"file_monitor_snapshot_expired","operation_id":""}`))}, nil
		}
		if r.URL.RawQuery != "limit=20&offset=0" {
			t.Fatal("wrong legacy event query", r.URL.RawQuery)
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
	for _, q := range []string{"site_id=../outside", "limit=20&limit=20", "offset=-1", "snapshot=new&offset=1", "snapshot=new&snapshot=new", "snapshot=0.2." + strings.Repeat("a", 64), "resource_id=not-supported", "unknown=1"} {
		if status := get(q, cookie); status != 400 || calls != 1 {
			t.Fatal("invalid observer query reached executor", q, status, calls)
		}
	}

	request := httptest.NewRequest("GET", "/api/app-modules/file-monitor/events?limit=20&offset=1&snapshot=33.20."+strings.Repeat("a", 64), nil)
	request.AddCookie(cookie)
	response := httptest.NewRecorder()
	a.ServeHTTP(response, request)
	if response.Code != 409 || !strings.Contains(response.Body.String(), "请返回最新事件重新查询") || strings.Contains(response.Body.String(), "internal detail") || calls != 2 {
		t.Fatal("read-only snapshot expiry did not reach the user safely", response.Code, response.Body.String(), calls)
	}
}

func TestFileMonitorSnapshotQueryKeepsLegacyFilterAndCanonicalPosition(t *testing.T) {
	token := "33.2." + strings.Repeat("a", 64)
	values := url.Values{"snapshot": {token}, "limit": {"1"}, "offset": {"1"}, "search": {"hello"}}
	input, snapshot, err := ParseFileMonitorEventQuery(values)
	if err != nil || input.Limit != 1 || input.Offset != 1 || input.Search != "hello" ||
		!snapshot.Requested || !snapshot.Bound || snapshot.Sequence != 33 || snapshot.Count != 2 || values.Get("snapshot") != token {
		t.Fatal(input, snapshot, err)
	}
	for _, malformed := range []string{"33.02." + strings.Repeat("a", 64), "33.8193." + strings.Repeat("a", 64), "0.2." + strings.Repeat("a", 64), "-33.2." + strings.Repeat("a", 64), "33.2." + strings.Repeat("A", 64)} {
		values.Set("snapshot", malformed)
		if _, _, err := ParseFileMonitorEventQuery(values); err == nil {
			t.Fatal("non-canonical snapshot accepted", malformed)
		}
	}
}
