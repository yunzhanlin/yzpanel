package core

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"local/panel/internal/runtimecatalog"
)

func TestMySQLMemoryProtectionBindsPrivilegeInstanceAndRevision(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "mysql-memory-owner", "admin", nil)
	delegate := accessUser(t, store, "mysql-memory-delegate", "admin", []string{"databases"})
	release, ok := runtimecatalog.Find("mysql-8.4.13.1")
	if !ok || store.RecordInstallation(release, "amd64") != nil {
		t.Fatal("missing managed MySQL release")
	}
	id := ID()
	if _, err := store.DB.Exec(`INSERT INTO mysql_servers (id,name,release_id,port,status,created_at) VALUES(?,?,?,?,'stopped',?)`,
		id, "memory fixture", release.ID, 13828, Now()); err != nil {
		t.Fatal(err)
	}
	server, request, login := diskHostHTTPServer(t, store)
	ownerCookie, ownerCSRF := login(admin.Username)
	delegateCookie, delegateCSRF := login(delegate.Username)
	path := "/api/databases/instances/" + id + "/memory-protection"
	nativePath := "/v1/databases/instances/" + id + "/memory-protection"
	baseline := MySQLMemoryProtection{ServerID: id, ReleaseID: release.ID, Revision: ID()}
	current := baseline
	calls := 0
	server.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Path != nativePath || r.URL.RawQuery != "" {
			t.Fatal("unexpected executor resource", r.URL)
		}
		if r.Method == http.MethodPost {
			var in MySQLMemoryProtectionRequest
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil || !in.Valid() || in.ReleaseID != release.ID {
				t.Fatal("malformed update", in, err)
			}
			if in.ExpectedRevision != current.Revision {
				return &http.Response{StatusCode: http.StatusConflict, Body: io.NopCloser(strings.NewReader(`{"error":"stale"}`))}, nil
			}
			current.Revision, current.Enabled = ID(), *in.Enabled
		} else if r.Method != http.MethodGet || r.Body != nil {
			t.Fatal("unexpected executor method", r.Method)
		}
		raw, _ := json.Marshal(current)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})}}
	enable, _ := json.Marshal(map[string]any{"release_id": release.ID, "expected_revision": baseline.Revision, "enabled": true})
	if got := request("POST", path, string(enable), delegateCookie, delegateCSRF); got.Code != http.StatusForbidden || calls != 0 {
		t.Fatal("delegated account reached native mutation", got.Code)
	}
	if got := request("GET", path, "", ownerCookie, ownerCSRF); got.Code != http.StatusOK || got.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("owner could not inspect stopped managed instance", got.Code)
	}
	if got := request("POST", path, string(enable), ownerCookie, ownerCSRF); got.Code != http.StatusOK || !current.Enabled {
		t.Fatal("owner could not save the setting", got.Code, got.Body.String())
	}
	if got := request("POST", path, string(enable), ownerCookie, ownerCSRF); got.Code != http.StatusConflict {
		t.Fatal("stale revision unexpectedly accepted", got.Code)
	}
	current.ServerID = ID()
	if got := request("GET", path, "", ownerCookie, ownerCSRF); got.Code != http.StatusServiceUnavailable || calls != 4 {
		t.Fatal("different instance returned as current", got.Code, calls)
	}
}
