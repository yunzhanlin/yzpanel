package core

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestMongoDBInventoryUsesDockerReadPermissionAndBindsOriginalProject(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "mongodb-inventory-admin", "admin", nil)
	viewer := accessUser(t, store, "mongodb-inventory-viewer", "viewer", []string{"overview"})
	server, request, login := diskHostHTTPServer(t, store)
	cookie, csrf := login(admin.Username)
	viewerCookie, viewerCSRF := login(viewer.Username)
	id := ID()
	route := "/api/docker/projects/" + id + "/mongodb-databases"
	probe := MongoDBDatabaseReport{ProjectID: id, ObservedAt: Now(), Databases: []MongoDBDatabase{}}
	reads := 0
	server.Executor = registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/docker/projects/"+id+"/mongodb-databases" || r.URL.RawQuery != "" {
			t.Fatalf("unexpected executor request %s %s", r.Method, r.URL)
		}
		reads++
		_ = json.NewEncoder(w).Encode(probe)
	})
	if w := request(http.MethodGet, route, "", nil, ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous read returned %d", w.Code)
	}
	if w := request(http.MethodGet, route, "", viewerCookie, viewerCSRF); w.Code != http.StatusForbidden {
		t.Fatalf("viewer outside Docker permissions returned %d", w.Code)
	}
	if w := request(http.MethodGet, route+"?filter=test", "", cookie, csrf); w.Code != http.StatusBadRequest {
		t.Fatalf("unexpected query parameter returned %d", w.Code)
	}
	if w := request(http.MethodGet, route, "", cookie, csrf); w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("authorized observation failed: %d %s", w.Code, w.Body.String())
	}
	probe.ProjectID = ID()
	if w := request(http.MethodGet, route, "", cookie, csrf); w.Code != http.StatusBadGateway {
		t.Fatalf("foreign probe returned %d", w.Code)
	}
	if reads != 2 {
		t.Fatalf("unexpected native read count %d", reads)
	}
}
