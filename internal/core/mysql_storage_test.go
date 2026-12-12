package core

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"local/panel/internal/runtimecatalog"
)

func TestMySQLStorageRequiresFullAccessAndBindsTheNativeMount(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "storage-owner", "admin", nil)
	limited := accessUser(t, store, "storage-delegate", "admin", []string{"databases"})
	release, ok := runtimecatalog.Find("mysql-8.4.13.1")
	if !ok || store.RecordInstallation(release, "amd64") != nil {
		t.Fatal("cannot register MySQL runtime fixture")
	}
	id := ID()
	if _, err := store.DB.Exec(`INSERT INTO mysql_servers(id,name,release_id,port,status,created_at) VALUES(?,?,?,?,'stopped',?)`, id, "fixture", release.ID, 13328, Now()); err != nil {
		t.Fatal(err)
	}
	server, request, login := diskHostHTTPServer(t, store)
	cookie, csrf := login(admin.Username)
	delegate, delegateCSRF := login(limited.Username)
	path := "/databases/instances/" + id + "/storage"
	returned := MySQLStorageSnapshot{ServerID: id, ReleaseID: release.ID, DataDirectory: "/srv/panel/mysql/" + id + "/data",
		Filesystem: "ext4", MountPoint: "/srv", TotalBytes: "18446744073709551614", AvailableBytes: "0", SampledAt: Now()}
	calls := 0
	server.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != http.MethodGet || r.URL.Path != "/v1"+path || r.URL.RawQuery != "" || r.Body != nil {
			t.Fatal("unexpected storage read", r.Method, r.URL)
		}
		raw, _ := json.Marshal(returned)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})}}
	if w := request(http.MethodGet, "/api"+path, "", delegate, delegateCSRF); w.Code != 403 || calls != 0 {
		t.Fatal("delegated admin reached the host filesystem", w.Code)
	}
	if w := request(http.MethodGet, "/api"+path+"?path=/home", "", cookie, csrf); w.Code != 404 || calls != 0 {
		t.Fatal("caller selected an arbitrary filesystem path", w.Code)
	}
	w := request(http.MethodGet, "/api"+path, "", cookie, csrf)
	var got MySQLStorageSnapshot
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &got) != nil || got != returned {
		t.Fatal("native result lost capacity precision or valid zero bytes", w.Code)
	}
	returned.MountPoint = "/sr"
	if w := request(http.MethodGet, "/api"+path, "", cookie, csrf); w.Code != 409 {
		t.Fatal("a lexical non-ancestor mount was treated as valid", w.Code)
	}
	returned.MountPoint, returned.AvailableBytes = "/srv", "18446744073709551615"
	if w := request(http.MethodGet, "/api"+path, "", cookie, csrf); w.Code != 409 {
		t.Fatal("inconsistent native capacity was accepted", w.Code)
	}
}

func TestMySQLStorageMigrationRequiresStoppedOriginalAndExactTarget(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "storage-migration-owner", "admin", nil)
	delegate := accessUser(t, store, "storage-migration-delegate", "admin", []string{"databases"})
	release, ok := runtimecatalog.Find("mysql-8.4.13.1")
	if !ok || store.RecordInstallation(release, "amd64") != nil {
		t.Fatal("cannot register MySQL runtime fixture")
	}
	id := ID()
	if _, err := store.DB.Exec(`INSERT INTO mysql_servers(id,name,release_id,port,status,created_at) VALUES(?,?,?,?,'stopped',?)`, id, "fixture", release.ID, 13328, Now()); err != nil {
		t.Fatal(err)
	}
	server, request, login := diskHostHTTPServer(t, store)
	cookie, csrf := login(admin.Username)
	delegatedCookie, delegatedCSRF := login(delegate.Username)
	path := "/databases/instances/" + id + "/storage/migration"
	target := MySQLStorageMigrationTarget{MountPoint: "/mnt/mysql-data", MountID: "9",
		BindingSHA: Hash("target"), Filesystem: "ext4", AvailableBytes: "536870912"}
	preview := MySQLStorageMigrationPreview{ServerID: id, ReleaseID: release.ID, Source: "/srv/panel/mysql/" + id + "/data",
		SourceMountID: "1", SourceBinding: Hash("source"), DataBytes: "1048576", RequiredBytes: "135266304",
		Targets: []MySQLStorageMigrationTarget{target}, SampledAt: Now()}
	calls := 0
	server.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != http.MethodGet || r.URL.Path != "/v1"+path || r.URL.RawQuery != "" || r.Body != nil {
			t.Fatal("unexpected migration filesystem request", r.Method, r.URL)
		}
		raw, _ := json.Marshal(preview)
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})}}
	if response := request(http.MethodGet, "/api"+path, "", delegatedCookie, delegatedCSRF); response.Code != http.StatusForbidden || calls != 0 {
		t.Fatal("delegated user reached migration storage", response.Code)
	}
	if response := request(http.MethodGet, "/api"+path+"?destination=/home", "", cookie, csrf); response.Code != http.StatusNotFound || calls != 0 {
		t.Fatal("arbitrary target accepted", response.Code)
	}
	response := request(http.MethodGet, "/api"+path, "", cookie, csrf)
	var observed MySQLStorageMigrationPreview
	if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" ||
		json.Unmarshal(response.Body.Bytes(), &observed) != nil || len(observed.Targets) != 1 || observed.Targets[0] != target {
		t.Fatal("owned capacity or mount identity did not survive authorized read", response.Code)
	}
	preview.Targets[0].MountID = preview.SourceMountID
	if response = request(http.MethodGet, "/api"+path, "", cookie, csrf); response.Code != http.StatusConflict {
		t.Fatal("source mount appeared as destination", response.Code)
	}
	preview.Targets[0] = target
	if _, err := store.DB.Exec(`UPDATE mysql_servers SET status='running' WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	selection := MySQLStorageSelection{ReleaseID: release.ID, SourceBinding: preview.SourceBinding,
		Target: target.MountPoint, TargetBinding: target.BindingSHA}
	raw, _ := json.Marshal(selection)
	if response = request(http.MethodPost, "/api"+path, string(raw), delegatedCookie, delegatedCSRF); response.Code != http.StatusForbidden {
		t.Fatal("delegated user queued storage migration", response.Code)
	}
	if response = request(http.MethodPost, "/api"+path, string(raw), cookie, csrf); response.Code != http.StatusConflict {
		t.Fatal("running instance accepted a storage migration", response.Code, response.Body.String())
	}
	before := calls
	if response = request(http.MethodGet, "/api"+path, "", cookie, csrf); response.Code != http.StatusConflict || calls != before {
		t.Fatal("running instance reached read-only offline preflight", response.Code)
	}
	if _, err := store.DB.Exec(`UPDATE mysql_servers SET status='stopped' WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	if response = request(http.MethodPost, "/api"+path, string(raw), cookie, csrf); response.Code != http.StatusAccepted {
		t.Fatal("authorized stopped instance failed storage migration admission", response.Code, response.Body.String())
	}
	var task struct {
		ID string `json:"job_id"`
	}
	if json.Unmarshal(response.Body.Bytes(), &task) != nil || !ValidID(task.ID) {
		t.Fatal("migration job receipt invalid")
	}
	var payload string
	if err := store.DB.QueryRow(`SELECT payload FROM mysql_jobs WHERE id=? AND kind=?`, task.ID, MySQLStorageMoveAction).Scan(&payload); err != nil {
		t.Fatal(err)
	}
	var op DatabaseOperation
	if json.Unmarshal([]byte(payload), &op) != nil || !op.ValidStorageMove() || op.Server.ID != id || *op.StorageMove != selection {
		t.Fatal("queued storage operation changed its approved source or target")
	}

}
