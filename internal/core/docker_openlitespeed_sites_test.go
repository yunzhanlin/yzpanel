package core

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestOpenLiteSpeedSiteReportRequiresAuthorizedProjectAndSelectedSite(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "ols-sites-admin", "admin", nil)
	viewer := accessUser(t, store, "ols-sites-viewer", "viewer", []string{"overview"})
	server, call, login := diskHostHTTPServer(t, store)
	adminCookie, adminCSRF := login(admin.Username)
	viewerCookie, viewerCSRF := login(viewer.Username)
	id := ID()
	endpoint := "/api/docker/projects/" + id + "/openlitespeed-sites"
	report := OpenLiteSpeedSiteReport{ProjectID: id, ObservedAt: Now(), Selected: "Example", Rewrite: &OpenLiteSpeedRewrite{},
		Sites: []OpenLiteSpeedSiteConfig{{Name: "Example", Bindings: []OpenLiteSpeedSiteBinding{{Listener: "Default", Domains: []string{"*"}}}}}}
	calls := 0
	server.Executor = registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/docker/projects/"+id+"/openlitespeed-sites" || r.URL.RawQuery != "site=Example" {
			t.Fatalf("unexpected executor call: %s %s", r.Method, r.URL)
		}
		calls++
		_ = json.NewEncoder(w).Encode(report)
	})
	if w := call(http.MethodGet, endpoint+"?site=Example", "", viewerCookie, viewerCSRF); w.Code != http.StatusForbidden {
		t.Fatalf("viewer got %d", w.Code)
	}
	if w := call(http.MethodGet, endpoint+"?site=Example&site=Missing", "", adminCookie, adminCSRF); w.Code != http.StatusBadRequest || calls != 0 {
		t.Fatalf("ambiguous site dispatched: code=%d calls=%d", w.Code, calls)
	}
	if w := call(http.MethodGet, endpoint+"?site=Example", "", adminCookie, adminCSRF); w.Code != http.StatusOK ||
		w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("selected site unavailable: %d", w.Code)
	}
	report.Selected = "Elsewhere"
	if w := call(http.MethodGet, endpoint+"?site=Example", "", adminCookie, adminCSRF); w.Code != http.StatusBadGateway {
		t.Fatalf("different site response accepted: %d", w.Code)
	}
}
