package core

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"local/panel/internal/runtimecatalog"
)

func TestMySQLInstanceDiagnosticsConfinesRawLogsAndChecksIdentity(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "mysql-full-admin", "admin", nil)
	limited := accessUser(t, store, "mysql-databases-only", "admin", []string{"databases"})
	viewer := accessUser(t, store, "mysql-viewer", "viewer", []string{"overview"})
	release, ok := runtimecatalog.Find("mysql-8.4.13.1")
	if !ok || store.RecordInstallation(release, "amd64") != nil {
		t.Fatal("cannot register MySQL runtime fixture")
	}
	id := ID()
	if _, err := store.DB.Exec(`INSERT INTO mysql_servers (id,name,release_id,port,status,created_at) VALUES(?,?,?,?,'running',?)`, id, "fixture", release.ID, 13306, Now()); err != nil {
		t.Fatal(err)
	}
	server, request, login := diskHostHTTPServer(t, store)
	adminCookie, adminCSRF := login(admin.Username)
	limitedCookie, limitedCSRF := login(limited.Username)
	viewerCookie, viewerCSRF := login(viewer.Username)
	log, slowLog := "fixture error log", "fixture slow statement"
	report := MySQLDiagnostics{ServerID: id, ReleaseID: release.ID, SampleState: "ready", LogState: "ready", ErrorLog: log, SlowLog: slowLog, SlowLogState: "ready"}
	query, reads := "error_log=1", 0
	server.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		reads++
		if r.Method != "GET" || r.URL.Path != "/v1/databases/instances/"+id+"/diagnostics" || r.URL.RawQuery != query || r.Body != nil {
			t.Fatal("unexpected executor request", r.Method, r.URL)
		}
		body, _ := json.Marshal(report)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})}}
	path := "/api/databases/instances/" + id + "/diagnostics"
	if w := request("GET", path, "", nil, ""); w.Code != 401 {
		t.Fatal("unauthenticated diagnostics accepted", w.Code)
	}
	if w := request("GET", path, "", viewerCookie, viewerCSRF); w.Code != 403 {
		t.Fatal("viewer diagnostics accepted", w.Code)
	}
	if w := request("GET", path+"?error_log=1", "", limitedCookie, limitedCSRF); w.Code != 404 || reads != 0 {
		t.Fatal("request-supplied log authorization reached the executor", w.Code, reads)
	}
	if w := request("GET", path, "", adminCookie, adminCSRF); w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), log) || !strings.Contains(w.Body.String(), slowLog) {
		t.Fatal("full administrator could not read the instance log", w.Code, w.Body.String())
	}
	query = ""
	if w := request("GET", path, "", limitedCookie, limitedCSRF); w.Code != 200 || !strings.Contains(w.Body.String(), `"log_state":"restricted"`) || strings.Contains(w.Body.String(), log) || strings.Contains(w.Body.String(), slowLog) || !strings.Contains(w.Body.String(), `"slow_log_state":"restricted"`) {
		t.Fatal("database-scoped administrator received raw logs", w.Code, w.Body.String())
	}
	required := false
	report.Transport = &MySQLTransportDiagnostics{Required: &required, Protocols: []string{"TLSv1.3"}}
	if w := request("GET", path+"?scope=metrics", "", adminCookie, adminCSRF); w.Code != 200 ||
		!strings.Contains(w.Body.String(), `"required":false`) || !strings.Contains(w.Body.String(), "TLSv1.3") ||
		strings.Contains(w.Body.String(), log) || strings.Contains(w.Body.String(), slowLog) {
		t.Fatal("TLS tab lost state or requested raw SQL logs", w.Code, w.Body.String())
	}
	for _, view := range []struct {
		name, expected, omitted string
	}{
		{"error", log, slowLog},
		{"slow", slowLog, log},
	} {
		query = "scope=" + view.name
		w := request("GET", path+"?"+query, "", adminCookie, adminCSRF)
		if w.Code != 200 || !strings.Contains(w.Body.String(), view.expected) || strings.Contains(w.Body.String(), view.omitted) {
			t.Fatal("diagnostics returned a different log than requested", view.name, w.Code, w.Body.String())
		}
		limitedPath := path + "?" + query
		query = ""
		w = request("GET", limitedPath, "", limitedCookie, limitedCSRF)
		if w.Code != 200 || strings.Contains(w.Body.String(), log) || strings.Contains(w.Body.String(), slowLog) {
			t.Fatal("scoped request exposed a private log", view.name, w.Code, w.Body.String())
		}
	}
	report.ServerID = ID()
	if w := request("GET", path, "", limitedCookie, limitedCSRF); w.Code != 503 || reads != 8 {
		t.Fatal("mismatched instance response accepted", w.Code, reads)
	}
}

func TestMySQLTuningRejectsDelegationAndRequiresSavedValue(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "tune-owner", "admin", nil)
	limited := accessUser(t, store, "tune-delegate", "admin", []string{"databases"})
	release, _ := runtimecatalog.Find("mysql-8.4.13.1")
	if err := store.RecordInstallation(release, "amd64"); err != nil {
		t.Fatal(err)
	}
	id := ID()
	if _, err := store.DB.Exec(`INSERT INTO mysql_servers(id,name,release_id,port,status,created_at) VALUES(?,?,?,?,'running',?)`, id, "fixture", release.ID, 13309, Now()); err != nil {
		t.Fatal(err)
	}
	server, request, login := diskHostHTTPServer(t, store)
	cookie, csrf := login(admin.Username)
	delegate, delegateCSRF := login(limited.Username)
	revision := strings.Repeat("b", 64)
	var threshold uint64 = 250000
	in := MySQLTuningRequest{ReleaseID: release.ID, ExpectedRevision: revision, Setting: "long_query_time", Value: &threshold}
	body, _ := json.Marshal(in)
	path := "/api/databases/instances/" + id + "/tuning"
	calls := 0
	out := MySQLTuning{ServerID: id, ReleaseID: release.ID, Revision: strings.Repeat("c", 64), Values: map[string]uint64{in.Setting: threshold}, Persisted: map[string]uint64{}}
	server.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != strings.Replace(path, "/api/", "/v1/", 1) || r.Method != http.MethodPost {
			t.Fatal("unexpected Root tuning endpoint", r.Method, r.URL)
		}
		var actual MySQLTuningRequest
		if err := json.NewDecoder(r.Body).Decode(&actual); err != nil || !actual.Valid() || actual.ExpectedRevision != revision || actual.Setting != in.Setting || *actual.Value != threshold {
			t.Fatal("Root request lost instance setting identity", actual, err)
		}
		calls++
		data, _ := json.Marshal(out)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(data))}, nil
	})}}
	if w := request("POST", path, string(body), delegate, delegateCSRF); w.Code != 403 || calls != 0 {
		t.Fatal("delegated user reached host tuning", w.Code, calls)
	}
	if w := request("POST", path, strings.Replace(string(body), "long_query_time", "general_log", 1), cookie, csrf); w.Code != 400 || calls != 0 {
		t.Fatal("unknown setting reached Root", w.Code, calls)
	}
	if w := request("POST", path, string(body), cookie, csrf); w.Code != 503 || calls != 1 {
		t.Fatal("runtime-only response incorrectly accepted", w.Code, calls)
	}
	out.Persisted[in.Setting] = threshold
	if w := request("POST", path, string(body), cookie, csrf); w.Code != 200 || calls != 2 {
		t.Fatal("verified instance value was not returned", w.Code, w.Body.String(), calls)
	}
	for _, test := range []struct {
		response string
		code     int
	}{
		{`{"error":"changed","code":"mysql_tuning_not_started"}`, 409},
		{`{"error":"changed","code":"mysql_tuning_not_started","code":"mysql_tuning_not_started"}`, 503},
		{`{"error":"changed","code":"mysql_tuning_not_started","unexpected":true}`, 503},
	} {
		server.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 409, Body: io.NopCloser(strings.NewReader(test.response))}, nil
		})}}
		if w := request("POST", path, string(body), cookie, csrf); w.Code != test.code {
			t.Fatal(w.Code, test.code)
		}
	}
}

func TestMySQLConfigurationRequiresFullAdministratorAndCurrentPort(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "mysql-config-admin", "admin", nil)
	delegate := accessUser(t, store, "mysql-config-delegate", "admin", []string{"databases"})
	release, _ := runtimecatalog.Find("mysql-8.4.13.1")
	if err := store.RecordInstallation(release, "amd64"); err != nil {
		t.Fatal(err)
	}
	id := ID()
	if _, err := store.DB.Exec(`INSERT INTO mysql_servers (id,name,release_id,port,status,created_at) VALUES(?,?,?,?,'stopped',?)`, id, "fixture", release.ID, 13306, Now()); err != nil {
		t.Fatal(err)
	}
	server, request, login := diskHostHTTPServer(t, store)
	adminCookie, adminCSRF := login(admin.Username)
	delegateCookie, delegateCSRF := login(delegate.Username)
	config := MySQLConfigSnapshot{
		ServerID: id, ReleaseID: release.ID, State: "ready", FilePort: 13307, StartupPort: 13306,
		Content: "[mysqld]\nport=13307\n",
	}
	reads := 0
	server.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		reads++
		if r.Method != http.MethodGet || r.URL.Path != "/v1/databases/instances/"+id+"/configuration" || r.URL.RawQuery != "" {
			t.Fatal("unexpected executor configuration request", r.Method, r.URL)
		}
		body, _ := json.Marshal(config)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body))}, nil
	})}}
	path := "/api/databases/instances/" + id + "/configuration"
	if w := request("GET", path, "", delegateCookie, delegateCSRF); w.Code != 403 || reads != 0 {
		t.Fatal("delegated administrator reached instance config", w.Code, reads)
	}
	if w := request("GET", path, "", adminCookie, adminCSRF); w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(w.Body.String(), "port=13307") || !strings.Contains(w.Body.String(), `"startup_port":13306`) {
		t.Fatal("full administrator missed the saved and configured ports", w.Code, w.Body.String())
	}
	config.StartupPort = 13308
	if w := request("GET", path, "", adminCookie, adminCSRF); w.Code != 409 || strings.Contains(w.Body.String(), "port=13307") {
		t.Fatal("configuration read admitted a different instance port", w.Code)
	}
}
