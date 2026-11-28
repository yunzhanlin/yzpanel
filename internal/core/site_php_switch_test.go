package core

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"local/panel/internal/runtimecatalog"
)

func TestPHPSwitchChecksBrowserBindingAndRetry(t *testing.T) {
	s := testStore(t)
	release := runtimecatalog.PHP[0]
	if err := s.RecordInstallation(release, "amd64"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateSite("PHP switch", "php-switch", ID(), "admin"); err != nil {
		t.Fatal(err)
	}
	created, err := s.NextJob()
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Finish(created, "running", "", nil); err != nil {
		t.Fatal(err)
	}

	hash, err := bcrypt.GenerateFromPassword([]byte("switch-test-password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec(`INSERT INTO users VALUES(?,?,?,?)`, ID(), "admin", hash, Now()); err != nil {
		t.Fatal(err)
	}
	const origin = "http://127.0.0.1:19100"
	server, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: origin, Socket: "/missing.sock"})
	if err != nil {
		t.Fatal(err)
	}
	request := func(path, body string, cookie *http.Cookie, csrf, key string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", origin)
		req.Header.Set("X-CSRF-Token", csrf)
		req.Header.Set("Idempotency-Key", key)
		if cookie != nil {
			req.AddCookie(cookie)
		}
		res := httptest.NewRecorder()
		server.ServeHTTP(res, req)
		return res
	}
	login := request("/api/login", `{"username":"admin","password":"switch-test-password"}`, nil, "", "")
	var auth map[string]string
	if login.Code != http.StatusOK || json.Unmarshal(login.Body.Bytes(), &auth) != nil || auth["csrf"] == "" {
		t.Fatal("login failed", login.Code, login.Body.String())
	}
	cookie := login.Result().Cookies()[0]
	sitePath := "/api/sites/" + created.SiteID + "/php"
	submitKey := func(body, key string, status int) *httptest.ResponseRecorder {
		t.Helper()
		res := request(sitePath, body, cookie, auth["csrf"], key)
		if res.Code != status {
			t.Fatalf("switch request returned %d, want %d: %s", res.Code, status, res.Body)
		}
		return res
	}
	submit := func(body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		return submitKey(body, "", status)
	}
	bound := func(target, current string, revision int64) string {
		t.Helper()
		raw, err := json.Marshal(map[string]any{
			"release_id": target, "expected_release_id": current, "expected_settings_revision": revision,
		})
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	checkQueueCount := func(want int) {
		t.Helper()
		for _, query := range []string{
			`SELECT count(*) FROM jobs WHERE kind='switch_php'`,
			`SELECT count(*) FROM audit_logs WHERE action='site.php.switch'`,
		} {
			var count int
			if err := s.DB.QueryRow(query).Scan(&count); err != nil || count != want {
				t.Fatalf("switch count=%d, want %d: %v", count, want, err)
			}
		}
	}
	take := func(res *httptest.ResponseRecorder) Job {
		t.Helper()
		var out map[string]string
		if err := json.Unmarshal(res.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		job, err := s.NextJob()
		if err != nil || job.ID != out["job_id"] || job.Kind != "switch_php" {
			t.Fatalf("unexpected switch job: %s %v", job.ID, err)
		}
		return job
	}

	submit(`{"release_id":"","expected_release_id":""}`, http.StatusBadRequest)
	submit(`{"expected_release_id":"","expected_settings_revision":0}`, http.StatusBadRequest)
	submit(bound(release.ID, "", -1), http.StatusBadRequest)
	submit(bound("", "", 0), http.StatusConflict)
	submit(bound(release.ID, "", 1), http.StatusConflict)
	checkQueueCount(0)

	key, body := ID(), bound(release.ID, "", 0)
	originalResponse := make(chan *httptest.ResponseRecorder, 1)
	dropped := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		response := httptest.NewRecorder()
		server.ServeHTTP(response, r)
		select {
		case originalResponse <- response:
		default:
			t.Error("original HTTP request arrived more than once")
		}
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = conn.Close()
	}))
	t.Cleanup(dropped.Close)
	req, err := http.NewRequest(http.MethodPost, dropped.URL+sitePath, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", origin)
	req.Header.Set("X-CSRF-Token", auth["csrf"])
	req.Header.Set("Idempotency-Key", key)
	req.AddCookie(cookie)
	client := dropped.Client()
	client.Timeout = 5 * time.Second
	if response, err := client.Do(req); err == nil {
		response.Body.Close()
		t.Fatal("the original HTTP response was not lost")
	}
	var pending *httptest.ResponseRecorder
	select {
	case pending = <-originalResponse:
	default:
		t.Fatal("original HTTP request was not received")
	}
	if pending.Code != http.StatusAccepted {
		t.Fatal(pending.Code, pending.Body.String())
	}
	assertOriginal := func() {
		t.Helper()
		if replay := submitKey(body, key, http.StatusAccepted); replay.Body.String() != pending.Body.String() {
			t.Fatal("same submission returned a different job", replay.Body.String(), pending.Body.String())
		}
	}
	assertOriginal()
	submitKey(bound(release.ID, "", 1), key, http.StatusConflict)
	submitKey(bound("", "", 0), key, http.StatusConflict)
	if other := request("/api/sites/"+ID()+"/php", body, cookie, auth["csrf"], key); other.Code != http.StatusConflict {
		t.Fatal("key was accepted for another site", other.Code)
	}
	submit(body, http.StatusConflict)
	job := take(pending)
	var payload JobPayload
	if err := json.Unmarshal([]byte(job.Payload), &payload); err != nil || payload.ExpectedPHPBinding == nil ||
		!payload.ExpectedPHPBinding.matches("", 0) || payload.ReleaseID != release.ID {
		t.Fatalf("original binding not recorded: %+v %v", payload, err)
	}
	if err := s.Finish(job, "running", "", nil); err != nil {
		t.Fatal(err)
	}
	assertOriginal()
	if res := submit(bound("", "", 0), http.StatusConflict); !strings.Contains(res.Body.String(), stalePHPBinding) {
		t.Fatal("stale confirmation lacked the conflict reason", res.Body.String())
	}
	checkQueueCount(1)

	toStatic := take(submit(bound("", release.ID, 0), http.StatusAccepted))
	if err := s.Finish(toStatic, "running", "candidate probe failed", nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Retry(toStatic.ID, "admin"); err != nil {
		t.Fatal("original binding remains valid for an explicit retry", err)
	}
	retry, err := s.NextJob()
	if err != nil || retry.ID != toStatic.ID {
		t.Fatal("retry lost the original job", err)
	}
	if err := s.Finish(retry, "running", "candidate probe failed", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DB.Exec(`UPDATE sites SET settings_revision=1 WHERE id=?`, created.SiteID); err != nil {
		t.Fatal(err)
	}
	if err := s.Retry(toStatic.ID, "admin"); err == nil {
		t.Fatal("old failed job retried over changed settings")
	}
	submit(bound("", release.ID, 0), http.StatusConflict)
	checkQueueCount(2)

	toStatic = take(submit(bound("", release.ID, 1), http.StatusAccepted))
	if err := s.Finish(toStatic, "running", "", nil); err != nil {
		t.Fatal(err)
	}
	site, err := s.Site(created.SiteID)
	if err != nil || site.PHPVersionID != "" || site.RuntimeInstanceID != "static" {
		t.Fatal("confirmed switch to static did not commit", site.PHPVersionID, err)
	}
	legacy := take(submit(`{"release_id":""}`, http.StatusAccepted))
	payload = JobPayload{}
	if err := json.Unmarshal([]byte(legacy.Payload), &payload); err != nil || payload.ExpectedPHPBinding != nil {
		t.Fatal("legacy API payload changed", err)
	}
	checkQueueCount(4)
}
