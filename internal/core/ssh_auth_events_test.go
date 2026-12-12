package core

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"
)

func TestSSHAuthEventsRequireUnscopedHostAdministrator(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "ssh-audit-owner", "admin", nil)
	delegate := accessUser(t, store, "ssh-audit-delegate", "admin", []string{"security"})
	server, request, login := diskHostHTTPServer(t, store)
	ownerCookie, ownerCSRF := login(admin.Username)
	delegateCookie, delegateCSRF := login(delegate.Username)
	to := time.Unix(1_800_000_000, 0).UTC()
	report := SSHAuthEvents{From: to.Add(-24 * time.Hour), To: to, Events: []SSHAuthEvent{}}
	calls := 0
	server.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != http.MethodGet || r.URL.Path != "/v1/security/ssh/auth-events" || r.URL.RawQuery != "" || r.Body != nil {
			t.Fatalf("unexpected executor request %s %s", r.Method, r.URL)
		}
		body, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})}}
	const path = "/api/security/ssh/auth-events"
	if got := request("GET", path, "", nil, "").Code; got != http.StatusUnauthorized {
		t.Fatal("anonymous request got", got)
	}
	if got := request("GET", path, "", delegateCookie, delegateCSRF).Code; got != http.StatusForbidden {
		t.Fatal("delegated security administrator got", got)
	}
	if got := request("GET", path+"?unit=foreign.service", "", ownerCookie, ownerCSRF).Code; got != http.StatusBadRequest || calls != 0 {
		t.Fatal("arbitrary selector reached the native reader", got, calls)
	}
	w := request("GET", path, "", ownerCookie, ownerCSRF)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || calls != 1 {
		t.Fatal("full host administrator could not read native metadata", w.Code, calls)
	}
	report.Events = nil
	if got := request("GET", path, "", ownerCookie, ownerCSRF).Code; got != http.StatusServiceUnavailable {
		t.Fatal("missing journal result looked empty", got)
	}
}
