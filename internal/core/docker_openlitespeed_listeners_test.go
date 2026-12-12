package core

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestOpenLiteSpeedListenerReportBindsOriginalProjectAndPorts(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "ols-listener-admin", "admin", nil)
	viewer := accessUser(t, store, "ols-listener-viewer", "viewer", []string{"overview"})
	server, call, login := diskHostHTTPServer(t, store)
	adminCookie, adminCSRF := login(admin.Username)
	viewerCookie, viewerCSRF := login(viewer.Username)
	project := ID()
	path := "/api/docker/projects/" + project + "/openlitespeed-listeners"
	result := OpenLiteSpeedListenerReport{ProjectID: project, ObservedAt: Now(),
		Website:  ComposeHTTPListenerStatus{Port: 28288, HTTPStatus: 200},
		WebAdmin: ComposeHTTPListenerStatus{Port: 28289}}
	probes := 0
	server.Executor = registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/docker/projects/"+project+"/openlitespeed-listeners" || r.URL.RawQuery != "" {
			t.Fatalf("unexpected listener request: %s %s", r.Method, r.URL)
		}
		probes++
		_ = json.NewEncoder(w).Encode(result)
	})
	if w := call(http.MethodGet, path, "", nil, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous probe returned %d", w.Code)
	}
	if w := call(http.MethodGet, path, "", viewerCookie, viewerCSRF); w.Code != http.StatusForbidden {
		t.Fatalf("viewer probe returned %d", w.Code)
	}
	if w := call(http.MethodGet, path+"?port=1", "", adminCookie, adminCSRF); w.Code != http.StatusBadRequest {
		t.Fatalf("custom port returned %d", w.Code)
	}
	if w := call(http.MethodGet, path, "", adminCookie, adminCSRF); w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("one unavailable listener discarded the valid report: %d", w.Code)
	}
	result.WebAdmin.Port++
	if w := call(http.MethodGet, path, "", adminCookie, adminCSRF); w.Code != http.StatusBadGateway {
		t.Fatalf("unbound port returned %d", w.Code)
	}
	result.WebAdmin.Port--
	result.ProjectID = ID()
	if w := call(http.MethodGet, path, "", adminCookie, adminCSRF); w.Code != http.StatusBadGateway {
		t.Fatalf("foreign report returned %d", w.Code)
	}
	if probes != 3 {
		t.Fatalf("unexpected number of native probes: %d", probes)
	}
}

func TestOpenLiteSpeedConfigCheckRequiresOriginalProjectAndNoParameters(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "ols-config-admin", "admin", nil)
	viewer := accessUser(t, store, "ols-config-viewer", "viewer", []string{"overview"})
	server, call, login := diskHostHTTPServer(t, store)
	adminCookie, adminCSRF := login(admin.Username)
	viewerCookie, viewerCSRF := login(viewer.Username)
	project := ID()
	path := "/api/docker/projects/" + project + "/openlitespeed-config-check"
	exitCode := 0
	result := OpenLiteSpeedConfigReport{ProjectID: project, ObservedAt: Now(), ExitCode: &exitCode}
	probes := 0
	server.Executor = registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/docker/projects/"+project+"/openlitespeed-config-check" ||
			r.URL.RawQuery != "" || r.ContentLength != 0 {
			t.Errorf("unexpected config check %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		probes++
		_ = json.NewEncoder(w).Encode(result)
	})
	if w := call(http.MethodPost, path, "", viewerCookie, viewerCSRF); w.Code != http.StatusForbidden {
		t.Fatalf("viewer config check returned %d", w.Code)
	}
	if w := call(http.MethodPost, path, "", adminCookie, ""); w.Code != http.StatusForbidden {
		t.Fatalf("config check without CSRF returned %d", w.Code)
	}
	if w := call(http.MethodPost, path, "{}", adminCookie, adminCSRF); w.Code != http.StatusBadRequest {
		t.Fatalf("config check accepted external input: %d", w.Code)
	}
	if w := call(http.MethodPost, path, "", adminCookie, adminCSRF); w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("verified result returned %d %s", w.Code, w.Body.String())
	}
	exitCode = 1
	if w := call(http.MethodPost, path, "", adminCookie, adminCSRF); w.Code != http.StatusOK {
		t.Fatalf("native configuration rejection was lost: %d", w.Code)
	}
	result.ExitCode = nil
	if w := call(http.MethodPost, path, "", adminCookie, adminCSRF); w.Code != http.StatusBadGateway || probes != 3 {
		t.Fatalf("missing result was treated as a verified check: %d %d", w.Code, probes)
	}
}
