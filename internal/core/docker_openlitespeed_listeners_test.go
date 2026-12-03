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
		Website:  OpenLiteSpeedListenerStatus{Port: 28288, HTTPStatus: 200},
		WebAdmin: OpenLiteSpeedListenerStatus{Port: 28289}}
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
