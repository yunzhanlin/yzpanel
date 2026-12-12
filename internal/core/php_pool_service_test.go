package core

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestPHPPoolRestartUsesCurrentSiteAndDoesNotReplayUnverifiedResponses(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "php-restart-admin", "admin", nil)
	delegate := accessUser(t, store, "php-restart-view", "admin", []string{"sites", "runtimes"})
	job, err := store.CreateSite("PHP restart", "php-restart", ID(), admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	var siteID string
	if err := store.DB.QueryRow("SELECT site_id FROM jobs WHERE id=?", job).Scan(&siteID); err != nil {
		t.Fatal(err)
	}
	const release = "php-8.5.13"
	instance := siteID + "-" + release
	if _, err := store.DB.Exec("UPDATE sites SET status='running', php_version_id=?, runtime_instance_id=? WHERE id=?", release, instance, siteID); err != nil {
		t.Fatal(err)
	}
	server, request, login := diskHostHTTPServer(t, store)
	cookie, csrf := login(admin.Username)
	delegateCookie, delegateCSRF := login(delegate.Username)
	old, next := ID(), ID()
	payload := `{"expected_invocation":"` + old + `"}`
	out := PHPPoolRestartResult{InstanceID: instance, Invocation: next}
	nativeResponse := http.StatusOK
	calls := 0
	server.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != http.MethodPost || r.URL.Path != "/v1/php/pools/"+instance+"/restart" || r.URL.RawQuery != "" {
			t.Fatal("unexpected restart scope", r.Method, r.URL)
		}
		var in PHPPoolRestartRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.Invocation != old {
			t.Fatal("expected exact observation token", err)
		}
		content, _ := json.Marshal(out)
		return &http.Response{StatusCode: nativeResponse, Body: io.NopCloser(strings.NewReader(string(content)))}, nil
	})}}
	path := "/api/sites/" + siteID + "/php/restart"
	if w := request(http.MethodPost, path, payload, delegateCookie, delegateCSRF); w.Code != 403 || calls != 0 {
		t.Fatal("delegated role reached pool restart", w.Code)
	}
	if w := request(http.MethodPost, path, payload, cookie, csrf); w.Code != 409 || calls != 0 {
		t.Fatal("pending site job did not prevent pool restart", w.Code)
	}
	if _, err := store.DB.Exec("UPDATE jobs SET state='succeeded' WHERE id=?", job); err != nil {
		t.Fatal(err)
	}
	if w := request(http.MethodPost, path, payload, cookie, "bad"); w.Code != 403 || calls != 0 {
		t.Fatal("empty CSRF authorization boundary", w.Code)
	}
	if w := request(http.MethodPost, path, payload, cookie, csrf); w.Code != 200 || calls != 1 || !strings.Contains(w.Body.String(), next) {
		t.Fatal("verified PHP-FPM process generation was lost", w.Code, calls)
	}
	var count int
	if err := store.DB.QueryRow("SELECT COUNT(*) FROM audit_logs WHERE action='php.fpm.restart' AND result=?", next).Scan(&count); err != nil || count != 1 {
		t.Fatal("verified restart audit entry missing", err, count)
	}
	out.Invocation = old
	if w := request(http.MethodPost, path, payload, cookie, csrf); w.Code != 503 || calls != 2 {
		t.Fatal("old service invocation treated as a completed restart", w.Code, calls)
	}
	nativeResponse, out.Invocation = http.StatusAccepted, next
	if w := request(http.MethodPost, path, payload, cookie, csrf); w.Code != 503 || calls != 3 {
		t.Fatal("accepted response treated as a completed restart", w.Code, calls)
	}
}
