package core

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestPHPPoolDiagnosticsUsesAuthorizedCurrentSiteBinding(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "php-full", "admin", nil)
	delegate := accessUser(t, store, "php-site", "admin", []string{"sites", "runtimes"})
	job, err := store.CreateSite("PHP diagnostics", "php-diagnostics", ID(), admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	var id string
	if err := store.DB.QueryRow("SELECT site_id FROM jobs WHERE id=?", job).Scan(&id); err != nil {
		t.Fatal(err)
	}
	const release = "php-8.4.27"
	if _, err := store.DB.Exec("UPDATE sites SET status='running',php_version_id=?,runtime_instance_id=? WHERE id=?", release, id+"-"+release, id); err != nil {
		t.Fatal(err)
	}
	site, err := store.Site(id)
	if err != nil {
		t.Fatal(err)
	}
	wanted := PHPInstanceID(site)
	server, request, login := diskHostHTTPServer(t, store)
	adminCookie, adminCSRF := login(admin.Username)
	delegateCookie, delegateCSRF := login(delegate.Username)
	var metricsCalls int
	var query string
	report := PHPPoolDiagnostics{SiteID: id, ReleaseID: release, InstanceID: wanted, State: "running", SampledAt: Now(), Journal: "fixture service log", JournalState: "ready", SlowLog: "private slow PHP record", SlowLogState: "ready", SlowLogSeconds: 1}
	server.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		metricsCalls++
		if r.Method != "GET" || r.URL.Path != "/v1/php/pools/"+wanted+"/diagnostics" || r.URL.RawQuery != query || r.Body != nil {
			t.Fatal("unexpected native read", r.Method, r.URL)
		}
		data, _ := json.Marshal(report)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(data)))}, nil
	})}}
	path := "/api/sites/" + id + "/php/diagnostics"
	if w := request("GET", path, "", nil, ""); w.Code != 401 {
		t.Fatal("accepted anonymous diagnostics", w.Code)
	}
	if _, err := store.DB.Exec("UPDATE app_user_roles SET site_ids=? WHERE user_id=?", `["`+ID()+`"]`, delegate.ID); err != nil {
		t.Fatal(err)
	}
	if w := request("GET", path, "", delegateCookie, delegateCSRF); w.Code != 403 || metricsCalls != 0 {
		t.Fatal("another site reached native diagnostics", w.Code, metricsCalls)
	}
	if _, err := store.DB.Exec("UPDATE app_user_roles SET site_ids=? WHERE user_id=?", `["`+id+`"]`, delegate.ID); err != nil {
		t.Fatal(err)
	}
	if w := request("GET", path+"?journal=1", "", delegateCookie, delegateCSRF); w.Code != 404 || metricsCalls != 0 {
		t.Fatal("caller enabled log access", w.Code, metricsCalls)
	}
	if w := request("GET", path, "", delegateCookie, delegateCSRF); w.Code != 200 || strings.Contains(w.Body.String(), report.Journal) || strings.Contains(w.Body.String(), report.SlowLog) || !strings.Contains(w.Body.String(), "restricted") {
		t.Fatal("site delegate missed allowed metrics or received the journal", w.Code, w.Body.String())
	}
	query = "journal=1"
	if w := request("GET", path, "", adminCookie, adminCSRF); w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), report.Journal) || !strings.Contains(w.Body.String(), report.SlowLog) {
		t.Fatal("full administrator missed the service journal", w.Code)
	}
	for _, view := range []struct {
		scope, nativeQuery    string
		wantJournal, wantSlow bool
	}{
		{"scope=service", "scope=service", true, false},
		{"scope=slow", "scope=slow", false, true},
		{"scope=metrics", "", false, false},
	} {
		query = view.nativeQuery
		w := request("GET", path+"?"+view.scope, "", adminCookie, adminCSRF)
		if w.Code != 200 || strings.Contains(w.Body.String(), report.Journal) != view.wantJournal ||
			strings.Contains(w.Body.String(), report.SlowLog) != view.wantSlow {
			t.Fatal("scope did not match the diagnostic response", view.scope, w.Code, w.Body.String())
		}
	}

	// FPM configuration cannot appear in any other diagnostic view.
	report.FPMConfig = "[site]\npm = ondemand\n"
	report.FPMConfigState = "ready"
	query = ""
	if w := request("GET", path+"?scope=config", "", delegateCookie, delegateCSRF); w.Code != 200 ||
		strings.Contains(w.Body.String(), "pm = ondemand") || !strings.Contains(w.Body.String(), `"fpm_config_state":"restricted"`) {
		t.Fatal("delegated diagnostic could read FPM configuration", w.Code, w.Body.String())
	}
	if w := request("GET", path+"?scope=metrics", "", adminCookie, adminCSRF); w.Code != 200 ||
		strings.Contains(w.Body.String(), "fpm_config") {
		t.Fatal("metrics response leaked FPM configuration", w.Code, w.Body.String())
	}
	query = "scope=config"
	if w := request("GET", path+"?"+query, "", adminCookie, adminCSRF); w.Code != 200 ||
		!strings.Contains(w.Body.String(), "pm = ondemand") || strings.Contains(w.Body.String(), report.Journal) ||
		strings.Contains(w.Body.String(), report.SlowLog) {
		t.Fatal("configuration view missed the configured file or carried another log", w.Code, w.Body.String())
	}
	query = "journal=1"
	report.InstanceID = id + "-php-8.3.28"
	if w := request("GET", path, "", adminCookie, adminCSRF); w.Code != 409 || metricsCalls != 9 {
		t.Fatal("accepted different active pool", w.Code, metricsCalls)
	}
}
