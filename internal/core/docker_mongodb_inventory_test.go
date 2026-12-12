package core

import (
	"encoding/json"
	"net/http"
	"net/url"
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

func TestMongoDBCollectionInventoryChecksQueryAccessAndReceipt(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "mongo-collection-admin", "admin", nil)
	viewer := accessUser(t, store, "mongo-collection-viewer", "viewer", []string{"overview"})
	server, request, login := diskHostHTTPServer(t, store)
	adminCookie, adminCSRF := login(admin.Username)
	viewerCookie, viewerCSRF := login(viewer.Username)
	id := ID()
	database := "项目+数据"
	route := "/api/docker/projects/" + id + "/mongodb-collections"
	query := url.Values{"database": {database}}.Encode()
	probe := MongoDBCollectionReport{
		ProjectID: id, Database: database, ObservedAt: Now(),
		Collections: []MongoDBCollection{{Name: "最近请求", Type: "view"}},
	}
	nativeReads := 0
	server.Executor = registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/docker/projects/"+id+"/mongodb-collections" || r.URL.RawQuery != query {
			t.Fatalf("unexpected executor route %s %s", r.Method, r.URL)
		}
		nativeReads++
		_ = json.NewEncoder(w).Encode(probe)
	})
	if w := request(http.MethodGet, route+"?"+query, "", viewerCookie, viewerCSRF); w.Code != http.StatusForbidden {
		t.Fatalf("viewer without Docker access read inventory: %d", w.Code)
	}
	for _, invalid := range []string{"", "database=qa&database=other", "database=qa&extra=1", "database=qa%2Fother", "database=qa%00"} {
		if w := request(http.MethodGet, route+"?"+invalid, "", adminCookie, adminCSRF); w.Code != http.StatusBadRequest {
			t.Fatalf("invalid database query %q returned %d", invalid, w.Code)
		}
	}
	if w := request(http.MethodGet, route+"?"+query, "", adminCookie, adminCSRF); w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("scoped inventory read returned %d: %s", w.Code, w.Body.String())
	}
	probe.Database = "another"
	if w := request(http.MethodGet, route+"?"+query, "", adminCookie, adminCSRF); w.Code != http.StatusBadGateway || nativeReads != 2 {
		t.Fatalf("mismatched collection inventory returned %d after %d native reads", w.Code, nativeReads)
	}
}

func TestMongoDBCollectionCreateRequiresDockerWritePermissionAndExactReceipt(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "mongo-create-admin", "admin", nil)
	viewer := accessUser(t, store, "mongo-create-viewer", "viewer", []string{"overview"})
	server, request, login := diskHostHTTPServer(t, store)
	adminCookie, adminCSRF := login(admin.Username)
	viewerCookie, viewerCSRF := login(viewer.Username)
	id := ID()
	route := "/api/docker/projects/" + id + "/mongodb-collections"
	input := MongoDBCreateCollection{Database: "验收", Collection: "事件.2026"}
	probe := MongoDBCreateCollectionReport{
		ProjectID: id, Database: input.Database, Collection: input.Collection, ObservedAt: Now(),
	}
	nativeWrites := 0
	server.Executor = registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		var got MongoDBCreateCollection
		if r.Method != http.MethodPost || r.URL.Path != "/v1/docker/projects/"+id+"/mongodb-collections" || r.URL.RawQuery != "" ||
			json.NewDecoder(r.Body).Decode(&got) != nil || got != input {
			t.Errorf("unexpected MongoDB dispatch %s %s (%+v)", r.Method, r.URL, got)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		nativeWrites++
		_ = json.NewEncoder(w).Encode(probe)
	})
	raw, _ := json.Marshal(input)
	if w := request(http.MethodPost, route, string(raw), viewerCookie, viewerCSRF); w.Code != http.StatusForbidden {
		t.Fatalf("viewer dispatched a mutation: %d", w.Code)
	}
	if w := request(http.MethodPost, route, string(raw), adminCookie, ""); w.Code != http.StatusForbidden {
		t.Fatalf("write without CSRF returned: %d", w.Code)
	}
	for _, invalid := range []string{
		`{"database":"ADMIN","collection":"events"}`,
		`{"database":"new_db","collection":"system.views"}`,
		`{"database":"bad?","collection":"events"}`,
		`{"database":"new_db","collection":"bad$collection"}`,
		`{"database":"new_db","collection":"events","operation":"drop"}`,
	} {
		if w := request(http.MethodPost, route, invalid, adminCookie, adminCSRF); w.Code != http.StatusBadRequest {
			t.Fatalf("invalid create %s returned %d", invalid, w.Code)
		}
	}
	if w := request(http.MethodPost, route, string(raw), adminCookie, adminCSRF); w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("scoped create returned %d: %s", w.Code, w.Body.String())
	}
	probe.AlreadyExists = true
	if w := request(http.MethodPost, route, string(raw), adminCookie, adminCSRF); w.Code != http.StatusOK {
		t.Fatalf("existing collection confirmation returned %d: %s", w.Code, w.Body.String())
	}
	probe.Collection = "foreign"
	if w := request(http.MethodPost, route, string(raw), adminCookie, adminCSRF); w.Code != http.StatusBadGateway || nativeWrites != 3 {
		t.Fatalf("foreign receipt returned %d after %d native writes", w.Code, nativeWrites)
	}
}

func TestMongoDBRuntimeReportRejectsForeignProjectAndInvalidMeasurements(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "mongo-runtime-admin", "admin", nil)
	server, request, login := diskHostHTTPServer(t, store)
	cookie, csrf := login(admin.Username)
	id := ID()
	route := "/api/docker/projects/" + id + "/mongodb-runtime"
	probe := MongoDBRuntimeReport{
		ProjectID: id, ObservedAt: Now(), Version: "8.0.38", Authorization: "enabled", StorageEngine: "wiredTiger",
		ConnectionCapacity: 100, Connections: 3, UptimeSeconds: 520,
	}
	reads := 0
	server.Executor = registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/docker/projects/"+id+"/mongodb-runtime" || r.URL.RawQuery != "" {
			t.Errorf("unexpected runtime dispatch: %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		reads++
		_ = json.NewEncoder(w).Encode(probe)
	})
	if w := request(http.MethodGet, route+"?extra=1", "", cookie, csrf); w.Code != http.StatusBadRequest || reads != 0 {
		t.Fatalf("unexpected query forwarded: %d %d", w.Code, reads)
	}
	if w := request(http.MethodGet, route, "", cookie, csrf); w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("native runtime report returned %d %s", w.Code, w.Body.String())
	}
	probe.ProjectID = ID()
	if w := request(http.MethodGet, route, "", cookie, csrf); w.Code != http.StatusBadGateway {
		t.Fatalf("foreign runtime report delivered: %d", w.Code)
	}
	probe.ProjectID, probe.Connections = id, 101
	if w := request(http.MethodGet, route, "", cookie, csrf); w.Code != http.StatusBadGateway {
		t.Fatalf("impossible connection totals delivered: %d", w.Code)
	}
}
