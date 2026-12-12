package core

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestOpenLiteSpeedConfigurationRequiresFullAccessAndMatchesSite(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "ols-config-admin", "admin", nil)
	delegate := accessUser(t, store, "ols-config-delegate", "admin", []string{"docker"})
	server, request, login := diskHostHTTPServer(t, store)
	adminCookie, adminCSRF := login(admin.Username)
	delegateCookie, delegateCSRF := login(delegate.Username)
	id := ID()
	endpoint := "/docker/projects/" + id + "/openlitespeed-configuration"
	const content = "# 站点配置\r\nrewrite {\r\n  enable 1\r\n}\r\n"
	response := OpenLiteSpeedConfiguration{
		ProjectID: id, Site: "Example", Path: "vhosts/Example/vhconf.conf",
		Content: content, SHA256: Hash(content),
	}
	calls := 0
	server.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != http.MethodGet || r.URL.Path != "/v1"+endpoint || r.URL.RawQuery != "site=Example" || r.Body != nil {
			t.Fatal("unexpected OpenLiteSpeed configuration request", r.Method, r.URL)
		}
		data, err := json.Marshal(response)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(data)))}, nil
	})}}
	if w := request(http.MethodGet, "/api"+endpoint+"?site=Example", "", delegateCookie, delegateCSRF); w.Code != http.StatusForbidden || calls != 0 {
		t.Fatal("delegated administrator reached original configuration", w.Code, calls)
	}
	if w := request(http.MethodGet, "/api"+endpoint+"?file=other.conf", "", adminCookie, adminCSRF); w.Code != http.StatusBadRequest || calls != 0 {
		t.Fatal("unrecognized query reached executor", w.Code, calls)
	}
	w := request(http.MethodGet, "/api"+endpoint+"?site=Example", "", adminCookie, adminCSRF)
	var got OpenLiteSpeedConfiguration
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" ||
		json.Unmarshal(w.Body.Bytes(), &got) != nil || got != response {
		t.Fatal("verified configuration changed during round trip", w.Code)
	}
	response.Site = "AnotherSite"
	w = request(http.MethodGet, "/api"+endpoint+"?site=Example", "", adminCookie, adminCSRF)
	if w.Code != http.StatusConflict || strings.Contains(w.Body.String(), "AnotherSite") {
		t.Fatal("wrong-scope content reached the caller", w.Code)
	}
}
