package core

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestOpenLiteSpeedPHPReportIsBoundToAuthorizedVerifiedProject(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "ols-php-admin", "admin", nil)
	viewer := accessUser(t, store, "ols-php-viewer", "viewer", []string{"overview"})
	server, call, login := diskHostHTTPServer(t, store)
	adminCookie, adminCSRF := login(admin.Username)
	viewerCookie, viewerCSRF := login(viewer.Username)
	project := ID()
	path := "/api/docker/projects/" + project + "/openlitespeed-php"
	result := OpenLiteSpeedPHPInfo{ProjectID: project, ObservedAt: Now(), Version: "8.3.37", Extensions: []string{"mysqli", "Zend OPcache"}}
	calls := 0
	server.Executor = registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/docker/projects/"+project+"/openlitespeed-php" || r.URL.RawQuery != "" {
			t.Fatalf("unexpected runtime probe: %s %s", r.Method, r.URL)
		}
		calls++
		_ = json.NewEncoder(w).Encode(result)
	})
	if w := call(http.MethodGet, path, "", viewerCookie, viewerCSRF); w.Code != http.StatusForbidden {
		t.Fatalf("viewer probe returned %d", w.Code)
	}
	if w := call(http.MethodGet, path+"?version=5", "", adminCookie, adminCSRF); w.Code != http.StatusBadRequest || calls != 0 {
		t.Fatalf("arbitrary version dispatched, HTTP %d, calls %d", w.Code, calls)
	}
	if w := call(http.MethodGet, path, "", adminCookie, adminCSRF); w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("verified report unavailable, HTTP %d", w.Code)
	}
	result.ProjectID = ID()
	if w := call(http.MethodGet, path, "", adminCookie, adminCSRF); w.Code != http.StatusBadGateway {
		t.Fatalf("foreign report returned %d", w.Code)
	}
}
