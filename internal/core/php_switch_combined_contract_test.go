package core

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPHPSwitchHTTPCombinesOriginalBindingDigestAndRequest(t *testing.T) {
	s := testStore(t)
	site := phpSwitchSite(t, s)
	server := &Server{Store: s}
	key := ID()
	digest := strings.Repeat("a", 64)
	submit := func(sha string, revision int64) *httptest.ResponseRecorder {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"release_id": "php-8.4.27", "expected_release_id": site.PHPVersionID, "expected_settings_revision": revision, "expected_config_sha": sha})
		r := httptest.NewRequest("POST", "/api/sites/"+site.ID+"/php", strings.NewReader(string(body)))
		r.SetPathValue("id", site.ID)
		r.Header.Set("Idempotency-Key", key)
		w := httptest.NewRecorder()
		server.switchPHP(w, r, identity{Username: "fixture-owner"})
		return w
	}
	for _, bad := range []string{"invalid", strings.Repeat("A", 64), strings.Repeat("a", 65)} {
		if w := submit(bad, site.SettingsRevision); w.Code != 409 {
			t.Fatal("invalid proof accepted", w.Code, w.Body.String())
		}
	}
	if w := submit(digest, site.SettingsRevision+1); w.Code != 409 {
		t.Fatal("stale original binding accepted", w.Code)
	}
	w := submit(digest, site.SettingsRevision)
	if w.Code != 202 {
		t.Fatal(w.Code, w.Body.String())
	}
	var original struct {
		ID string `json:"job_id"`
	}
	if json.Unmarshal(w.Body.Bytes(), &original) != nil || !ValidID(original.ID) {
		t.Fatal("missing original job")
	}
	var raw string
	if err := s.DB.QueryRow("SELECT payload FROM jobs WHERE id=?", original.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var payload JobPayload
	if json.Unmarshal([]byte(raw), &payload) != nil || payload.ExpectedConfigSHA != digest || payload.ExpectedPHPBinding == nil || !payload.ExpectedPHPBinding.matches(site.PHPVersionID, site.SettingsRevision) {
		t.Fatal("queue lost one original precondition", raw)
	}
	if w := submit(strings.Repeat("b", 64), site.SettingsRevision); w.Code != 409 {
		t.Fatal("same key accepted another digest", w.Code)
	}
	if _, err := s.DB.Exec("UPDATE sites SET php_version_id=?,settings_revision=settings_revision+1 WHERE id=?", "php-8.4.27", site.ID); err != nil {
		t.Fatal(err)
	}
	replay := submit(digest, site.SettingsRevision)
	if replay.Code != 202 || replay.Body.String() != w.Body.String() {
		t.Fatal("original observation created another request", replay.Code, replay.Body.String())
	}
	var count int
	if err := s.DB.QueryRow("SELECT count(*) FROM jobs WHERE site_id=? AND kind='switch_php'", site.ID).Scan(&count); err != nil || count != 1 {
		t.Fatal("duplicate original job", count, err)
	}
}
