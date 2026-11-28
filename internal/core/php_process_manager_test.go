package core

import (
	"encoding/json"
	"local/panel/internal/runtimecatalog"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPHPProcessManagerPreservesLegacyJSONAndChangesBindingIdentity(t *testing.T) {
	legacy := DefaultPHPSettings()
	b, err := json.Marshal(legacy)
	want := `{"memory_mb":128,"max_execution_seconds":60,"upload_mb":2,"post_mb":8,"timezone":"UTC","display_errors":false,"max_children":3,"max_requests":500}`
	if err != nil || string(b) != want {
		t.Fatalf("legacy settings hash input changed: %s %v", b, err)
	}
	site := Site{ID: ID(), PHPVersionID: "php-8.5.10", Settings: DefaultSiteSettings(SiteSettings{PHP: &legacy})}
	old := PHPInstanceID(site)
	legacy.ProcessManager = "dynamic"
	if err = ValidatePHPSettings(&legacy); err != nil || PHPInstanceID(site) == old {
		t.Fatal("manager change must use a new verified candidate pool", err)
	}
	legacy.ProcessManager = "ondemand"
	if err = ValidatePHPSettings(&legacy); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"static", "Dynamic", "dynamic\ninclude=/etc/passwd", " dynamic", "dynamic "} {
		legacy.ProcessManager = value
		if ValidatePHPSettings(&legacy) == nil {
			t.Fatalf("unreviewed manager accepted: %q", value)
		}
	}
}

func TestCreateSitePHPSettingsHTTPKeepsLegacyRequestsAndImmutableRetry(t *testing.T) {
	s := testStore(t)
	rt, _ := runtimecatalog.Find("php-8.5.10")
	if err := s.RecordInstallation(rt, "amd64"); err != nil {
		t.Fatal(err)
	}
	a := &Server{Store: s, Executor: readyWAFAdmissionClient(t)}
	request := func(body, key string) (int, string) {
		r := httptest.NewRequest("POST", "/api/sites", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		a.createSite(w, r, identity{Username: "admin"})
		return w.Code, w.Body.String()
	}
	legacy := `{"name":"Legacy API","slug":"legacy-api","php_version_id":"php-8.5.10"}`
	code, first := request(legacy, "legacy-request")
	if code != 202 {
		t.Fatal(code, first)
	}
	if code, again := request(legacy, "legacy-request"); code != 202 || again != first {
		t.Fatal("legacy request retry changed", code, again)
	}
	j, err := s.NextJob()
	if err != nil {
		t.Fatal(err)
	}
	var oldPayload JobPayload
	if err = json.Unmarshal([]byte(j.Payload), &oldPayload); err != nil || oldPayload.Settings != nil {
		t.Fatal("legacy create mutated settings payload", err)
	}
	if err = s.Finish(j, "running", "", nil); err != nil {
		t.Fatal(err)
	}
	site, err := s.Site(j.SiteID)
	if err != nil || site.Settings.PHP != nil || site.RuntimeInstanceID != site.ID+"-php-8.5.10" {
		t.Fatal("legacy pool identity changed", site, err)
	}
	configured := `{"name":"Dynamic","slug":"dynamic-api","php_version_id":"php-8.5.10","php_settings":` +
		`{"memory_mb":128,"max_execution_seconds":60,"upload_mb":2,"post_mb":8,"timezone":"UTC","display_errors":false,"max_children":1,"max_requests":500,"process_manager":"dynamic"}}`
	code, first = request(configured, "dynamic-request")
	if code != 202 {
		t.Fatal(code, first)
	}
	if code, again := request(configured, "dynamic-request"); code != 202 || again != first {
		t.Fatal("configured retry lost same job", code, again)
	}
	if code, detail := request(strings.Replace(configured, `"dynamic"`, `"ondemand"`, 1), "dynamic-request"); code != 409 {
		t.Fatal("same key accepted changed process mode", code, detail)
	}
	if code, detail := request(strings.Replace(configured, `"dynamic"`, `"invalid"`, 1), "invalid-request"); code != 409 {
		t.Fatal("invalid mode queued", code, detail)
	}
	extension := strings.Replace(configured, `"php_settings":{`, `"php_settings":{"extensions":["redis-6.3.0"],`, 1)
	if code, detail := request(extension, "uninstalled-extension-request"); code != 409 {
		t.Fatal("uninstalled exact-version extension queued", code, detail)
	}
	var count int
	if err = s.DB.QueryRow(`SELECT count(*) FROM jobs`).Scan(&count); err != nil || count != 2 {
		t.Fatal("rejected creates changed the job inventory", count, err)
	}
	j, err = s.NextJob()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(j, "running", "", nil); err != nil {
		t.Fatal(err)
	}
	site, err = s.Site(j.SiteID)
	if err != nil || site.Settings.PHP == nil || site.Settings.PHP.ProcessManager != "dynamic" || site.Settings.PHP.MaxChildren != 1 || site.RuntimeInstanceID != PHPInstanceID(site) {
		t.Fatal("verified manager settings not committed", site, err)
	}
}
