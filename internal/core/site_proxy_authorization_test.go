package core

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSiteProxyUpstreamPolicy(t *testing.T) {
	for _, endpoint := range []string{
		"http://127.0.0.1:18480", "http://[::1]:8042", "http://localhost:018480",
		"http://10.1.2.3:8080/application", "https://backend.example.test", "https://localhost:8443",
	} {
		if err := ValidateSiteProxyUpstream(endpoint); err != nil {
			t.Errorf("allowed backend %s: %v", endpoint, err)
		}
	}

	for _, endpoint := range []string{
		"http://localhost:019100", "https://backend.example.test:0019102", "http://127.0.0.1:19080",
		"http://169.254.169.254", "http://[::ffff:169.254.169.254]", "http://[fd00:ec2::254]",
		"http://100.100.100.200", "http://255.255.255.255", "http://127.000.0.1",
	} {
		if err := ValidateSiteProxyUpstream(endpoint); err == nil {
			t.Errorf("rejected destination was accepted: %s", endpoint)
		}
	}
	legacy := SiteSettings{Mode: "proxy", ProxyURL: "http://localhost:019100"}
	if err := ValidateSiteSettings(legacy, "legacy.example.test", ""); err != nil {
		t.Fatalf("stored legacy settings must remain readable for stop: %v", err)
	}
}

func TestDelegatedSiteProxySettingsAndActivation(t *testing.T) {
	store := testStore(t)
	fileSite := settingsSite(t, store, "scoped-files")
	proxySite := settingsSite(t, store, "scoped-proxy")
	admin := accessUser(t, store, "site-master", "admin", nil)
	limited := accessUser(t, store, "site-limited", "admin", []string{"sites", "system-tools", "audit"})
	operator := accessUser(t, store, "site-operator", "operator", []string{"sites"})

	finish := func(jobID, status, detail string) Job {
		t.Helper()
		job, err := store.NextJob()
		if err != nil || job.ID != jobID {
			t.Fatalf("claim %s: got %s, %v", jobID, job.ID, err)
		}
		if err := store.Finish(job, status, detail, nil); err != nil {
			t.Fatal(err)
		}
		return job
	}

	managedJob, err := store.CreateAppProxySite("Managed app", "scoped-app", "app.example.test", ID(), 18480, ID(), admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	managedID := finish(managedJob, "stopped", "").SiteID
	scopes, _ := json.Marshal([]string{fileSite.ID, proxySite.ID, managedID})
	if _, err = store.DB.Exec("UPDATE app_user_roles SET site_ids=? WHERE user_id=?", string(scopes), operator.ID); err != nil {
		t.Fatal(err)
	}

	originalProxy := SiteSettings{Mode: "proxy", ProxyURL: "http://127.0.0.1:18481", ProxyPreserveHost: true}
	proxyJob, err := store.QueueSiteSettings(proxySite.ID, originalProxy, 0, Hash("prior"), ID(), admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	finish(proxyJob, "running", "")
	proxySite, err = store.Site(proxySite.ID)
	if err != nil {
		t.Fatal(err)
	}

	server, err := NewServer(store, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Socket: "/missing", Origin: "http://127.0.0.1:19100"})
	if err != nil {
		t.Fatal(err)
	}
	previewCalls := 0
	server.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		previewCalls++
		if r.Method != http.MethodPost || r.URL.Path != "/v1/sites/preview" {
			t.Errorf("unexpected executor request: %s %s", r.Method, r.URL.Path)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"config_sha":"` + Hash("current") + `"}`))}, nil
	})}}
	sessions := map[string]accountSession{}
	for _, user := range []identity{admin, limited, operator} {
		session, err := store.authenticateAccount(user.Username, "access-test-password-long", "", server.accountSecretKey, time.Now(), "")
		if err != nil {
			t.Fatal(err)
		}
		sessions[user.ID] = session
	}

	request := func(user identity, path string, payload any, expected int) *httptest.ResponseRecorder {
		t.Helper()
		raw, _ := json.Marshal(payload)
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		r.Header.Set("Origin", server.Config.Origin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", ID())
		session := sessions[user.ID]
		r.AddCookie(&http.Cookie{Name: server.sessionCookieName(), Value: session.Token})
		r.Header.Set("X-CSRF-Token", session.CSRF)
		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)
		if w.Code != expected {
			t.Fatalf("%s %s: got %d, want %d: %s", user.Username, path, w.Code, expected, w.Body)
		}
		return w
	}
	settings := func(user identity, site Site, action string, next SiteSettings, expected int) *httptest.ResponseRecorder {
		t.Helper()
		body := map[string]any{"settings": next, "expected_revision": site.SettingsRevision, "expected_config_sha": Hash("current")}
		if action == "/preview" {
			delete(body, "expected_config_sha")
		}
		return request(user, "/api/sites/"+site.ID+"/settings"+action, body, expected)
	}

	retarget := proxySite.Settings
	retarget.ProxyURL = "https://backend.example.test"
	forwardHost := proxySite.Settings
	forwardHost.ProxyPreserveHost = false
	public := proxySite.Settings
	public.PublicIngress = true
	aliases := proxySite.Settings
	aliases.Domains = []string{"extra.example.test"}
	for _, user := range []identity{operator, limited} {
		for _, action := range []string{"/preview", ""} {
			settings(user, fileSite, action, originalProxy, http.StatusForbidden)
			for _, candidate := range []SiteSettings{retarget, forwardHost, public, aliases, fileSite.Settings} {
				settings(user, proxySite, action, candidate, http.StatusForbidden)
			}
		}
	}
	if previewCalls != 0 {
		t.Fatal("rejected settings reached the executor")
	}

	unauthorizedJob, err := store.queueSiteSettingsCandidate(fileSite.ID, originalProxy, fileSite.SettingsRevision, Hash("current"), "", ID(), operator.Username, operator.ID, nil, "", nil)
	if unauthorizedJob != "" || err != errSiteProxyAdminRequired {
		t.Fatalf("transaction did not enforce proxy authorization: %q, %v", unauthorizedJob, err)
	}

	ordinary := proxySite.Settings
	ordinary.IndexFiles = []string{"home.html"}
	settings(operator, proxySite, "/preview", ordinary, http.StatusOK)
	w := settings(operator, proxySite, "", ordinary, http.StatusAccepted)
	var receipt map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	finish(receipt["job_id"], "running", "")

	settings(admin, fileSite, "/preview", originalProxy, http.StatusOK)
	w = settings(admin, fileSite, "", originalProxy, http.StatusAccepted)
	if err := json.Unmarshal(w.Body.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	// A failed configuration has no new delegation, including when its
	// original author was an administrator.
	failed := finish(receipt["job_id"], "stopped", "fixture failure")
	request(limited, "/api/jobs/"+failed.ID+"/retry", nil, http.StatusForbidden)
	request(admin, "/api/jobs/"+failed.ID+"/retry", nil, http.StatusAccepted)
	finish(failed.ID, "running", "")

	shutdown := request(operator, "/api/sites/"+proxySite.ID+"/disable", nil, http.StatusAccepted)
	if err := json.Unmarshal(shutdown.Body.Bytes(), &receipt); err != nil {
		t.Fatal(err)
	}
	finish(receipt["job_id"], "stopped", "")
	request(operator, "/api/sites/"+proxySite.ID+"/enable", nil, http.StatusForbidden)
	request(limited, "/api/sites/"+proxySite.ID+"/enable", nil, http.StatusForbidden)
	request(admin, "/api/sites/"+proxySite.ID+"/enable", nil, http.StatusAccepted)
	request(operator, "/api/sites/"+managedID+"/enable", nil, http.StatusAccepted)
}
