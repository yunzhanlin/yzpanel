package core

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestFileMonitorPoliciesReadOnlyRouteAndScope(t *testing.T) {
	store := testStore(t)
	accessUser(t, store, "monitor-admin", "admin", []string{"security"})
	accessUser(t, store, "site-reader", "viewer", []string{"sites"})
	server, request, login := diskHostHTTPServer(t, store)
	calls := 0
	server.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != http.MethodGet || r.URL.Path != "/v1/app-modules/file-monitor/policies" || r.URL.RawQuery != "limit=50&offset=100" {
			t.Fatalf("unexpected policy proxy request: %s %s", r.Method, r.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"read_only":true}`))}, nil
	})}}
	const route = "/api/app-modules/file-monitor/policies?"
	if result := request(http.MethodGet, route+"offset=100&limit=50", "", nil, ""); result.Code != 401 {
		t.Fatalf("unauthenticated request returned %d", result.Code)
	}
	reader, _ := login("site-reader")
	if result := request(http.MethodGet, route+"offset=100&limit=50", "", reader, ""); result.Code != 403 {
		t.Fatalf("site-only account returned %d", result.Code)
	}
	admin, _ := login("monitor-admin")
	for _, query := range []string{"limit=0", "limit=101", "offset=-1", "limit=50&limit=1", "site_id=", "site_id=%2F", "search=x", "limit=%"} {
		if result := request(http.MethodGet, route+query, "", admin, ""); result.Code != 400 {
			t.Fatalf("malformed query %q returned %d", query, result.Code)
		}
	}
	if calls != 0 {
		t.Fatalf("rejected queries reached executor %d times", calls)
	}
	if result := request(http.MethodGet, route+"offset=100&limit=50", "", admin, ""); result.Code != 200 ||
		calls != 1 || !strings.Contains(result.Body.String(), `"read_only":true`) {
		t.Fatalf("valid policy page was not proxied: %d %s (%d calls)", result.Code, result.Body, calls)
	}
}
