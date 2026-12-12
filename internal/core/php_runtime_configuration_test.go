package core

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"local/panel/internal/runtimecatalog"
)

func TestPHPRuntimeConfigurationRequiresFullAccessAndMatchesRelease(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "ini-admin", "admin", nil)
	delegate := accessUser(t, store, "ini-limited", "admin", []string{"runtimes"})
	server, request, login := diskHostHTTPServer(t, store)
	adminCookie, adminCSRF := login(admin.Username)
	delegateCookie, delegateCSRF := login(delegate.Username)
	release, ok := runtimecatalog.Find("php-8.5.13")
	if !ok {
		t.Fatal("missing fixture release")
	}
	const sample = "expose_php=Off\ndisplay_errors=Off\n"
	response := PHPRuntimeConfiguration{ReleaseID: release.ID, Path: release.Prefix() + "/etc/php.ini", Content: sample, SHA256: Hash(sample)}
	endpoint := "/php/runtime/" + release.ID + "/configuration"
	calls := 0
	server.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != http.MethodGet || r.URL.Path != "/v1"+endpoint || r.URL.RawQuery != "" || r.Body != nil {
			t.Fatal("unexpected PHP INI read", r.Method, r.URL)
		}
		raw, _ := json.Marshal(response)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})}}
	if w := request(http.MethodGet, "/api"+endpoint, "", delegateCookie, delegateCSRF); w.Code != 403 || calls != 0 {
		t.Fatal("delegated admin reached root configuration", w.Code, calls)
	}
	if w := request(http.MethodGet, "/api"+endpoint+"?file=/etc/passwd", "", adminCookie, adminCSRF); w.Code != 404 || calls != 0 {
		t.Fatal("unrecognized option reached root configuration", w.Code, calls)
	}
	w := request(http.MethodGet, "/api"+endpoint, "", adminCookie, adminCSRF)
	var got PHPRuntimeConfiguration
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" ||
		json.Unmarshal(w.Body.Bytes(), &got) != nil || got != response {
		t.Fatal("exact base configuration did not round trip", w.Code)
	}
	response.Content += "foreign config"
	w = request(http.MethodGet, "/api"+endpoint, "", adminCookie, adminCSRF)
	if w.Code != 409 || strings.Contains(w.Body.String(), "foreign config") {
		t.Fatal("invalid config reached the caller", w.Code)
	}
}
