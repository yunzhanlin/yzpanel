package core

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestNginxReloadRequiresFullAdminAndMatchingReceipt(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "nginx-full", "admin", nil)
	limited := accessUser(t, store, "nginx-limited", "admin", []string{"runtimes"})
	server, request, login := diskHostHTTPServer(t, store)
	cookie, csrf := login(admin.Username)
	limitedCookie, limitedCSRF := login(limited.Username)
	revision, next := strings.Repeat("a", 64), strings.Repeat("b", 64)
	path := "/api/runtimes/nginx/reload"
	body := `{"expected_revision":"` + revision + `"}`
	posts := 0
	var response string
	status := http.StatusOK
	server.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == "GET" && r.URL.Path == "/v1/runtimes/nginx/inspection" {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"reload_revision":"` + revision + `"}`))}, nil
		}
		if r.Method != "POST" || r.URL.Path != "/v1/runtimes/nginx/reload" || r.URL.RawQuery != "" {
			t.Fatal("unexpected Root request", r.Method, r.URL)
		}
		var in NginxReloadRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.ExpectedRevision != revision {
			t.Fatal("incorrect Root request", err, in)
		}
		var requested int
		if err := store.DB.QueryRow("SELECT count(*) FROM audit_logs WHERE actor=? AND action='nginx.service.reload.requested' AND target=?", admin.Username, revision).Scan(&requested); err != nil || requested != posts+1 {
			t.Fatal("Root was reached before intent audit", requested, err)
		}
		posts++
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(response))}, nil
	})}}

	for _, tc := range []struct {
		label, target, payload, token string
		privileged                    bool
		code                          int
	}{
		{"missing CSRF", path, body, "", true, 403},
		{"delegated admin", path, body, limitedCSRF, false, 403},
		{"query", path + "?service=other", body, csrf, true, 400},
		{"extra field", path, `{"expected_revision":"` + revision + `","service":"other"}`, csrf, true, 400},
	} {
		var w int
		if tc.privileged {
			w = request("POST", tc.target, tc.payload, cookie, tc.token).Code
		} else {
			w = request("POST", tc.target, tc.payload, limitedCookie, tc.token).Code
		}
		if w != tc.code || posts != 0 {
			t.Fatal(tc.label, "status", w, "unexpected Root calls", posts)
		}
	}
	inspection := "/api/runtimes/nginx/inspection"
	if w := request("GET", inspection, "", limitedCookie, limitedCSRF); w.Code != 200 || strings.Contains(w.Body.String(), "reload_revision") {
		t.Fatal("limited user was offered global reload", w.Code)
	}
	if w := request("GET", inspection, "", cookie, csrf); w.Code != 200 || !strings.Contains(w.Body.String(), revision) {
		t.Fatal("full admin was not offered reload revision", w.Code)
	}
	response = `{"previous_revision":"` + next + `","revision":"` + revision + `","main_pid":123}`
	if w := request("POST", path, body, cookie, csrf); w.Code != 503 {
		t.Fatal("accepted a reversed receipt", w.Code)
	}
	response = `{"previous_revision":"` + revision + `","revision":"` + next + `","main_pid":123}`
	if w := request("POST", path, body, cookie, csrf); w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), next) {
		t.Fatal("verified receipt not returned", w.Code, w.Body.String())
	}
	status, response = 409, `{"code":"nginx_reload_not_started","error":"配置已改变","operation_id":"`+revision+`"}`
	if w := request("POST", path, body, cookie, csrf); w.Code != 409 || !strings.Contains(w.Body.String(), "配置已改变") || posts != 3 {
		t.Fatal("refusal was not distinguished", w.Code, w.Body.String(), posts)
	}
}

func TestNginxDiagnosticsPreservesMetricsAndRestrictsHostContent(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "nginx-logs-admin", "admin", nil)
	limited := accessUser(t, store, "nginx-logs-limited", "admin", []string{"runtimes"})
	server, request, login := diskHostHTTPServer(t, store)
	adminCookie, _ := login(admin.Username)
	limitedCookie, _ := login(limited.Username)
	var queries []string
	server.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		queries = append(queries, r.URL.RawQuery)
		var payload string
		switch r.URL.Path {
		case "/v1/runtimes/nginx/diagnostics":
			// A pre-upgrade executor may still return private data for metrics-only requests.
			payload = `{"metrics":{"tasks":0},"sample_generation":"12345678901234567890123456789012","journal":"host-log-needle","error_log":"host-log-needle","error_log_path":"/var/log/nginx/error.log"}`
		case "/v1/runtimes/nginx/inspection":
			payload = `{"version":"Nginx","config_content":"host-config-needle","config_check_output":"host-config-needle","config_path":"/etc/nginx/nginx.conf","config_sha256":"fixture","reload_revision":"fixture"}`
		default:
			t.Fatalf("unexpected diagnostic request %s", r.URL.Path)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(payload))}, nil
	})}}

	diagnostics := "/api/runtimes/nginx/diagnostics"
	if w := request("GET", diagnostics+"?metrics=1", "", limitedCookie, ""); w.Code != 400 || len(queries) != 0 {
		t.Fatal("request used a caller-supplied Root option", w.Code, queries)
	}
	w := request("GET", diagnostics, "", limitedCookie, "")
	body := w.Body.String()
	if w.Code != http.StatusOK || len(queries) != 1 || queries[0] != "metrics=1" || w.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(body, `"tasks":0`) || !strings.Contains(body, `"log_restricted":true`) ||
		strings.Contains(body, "host-log-needle") || strings.Contains(body, "error_log_path") {
		t.Fatal("delegated diagnostics exposed shared logs or lost the exact zero metrics", w.Code, body, queries)
	}
	w = request("GET", diagnostics, "", adminCookie, "")
	if w.Code != http.StatusOK || len(queries) != 2 || queries[1] != "" || !strings.Contains(w.Body.String(), "host-log-needle") {
		t.Fatal("full admin lost service logs", w.Code, queries)
	}
	w = request("GET", diagnostics+"?scope=metrics", "", adminCookie, "")
	if w.Code != http.StatusOK || len(queries) != 3 || queries[2] != "metrics=1" ||
		!strings.Contains(w.Body.String(), "sample_generation") || strings.Contains(w.Body.String(), "host-log-needle") {
		t.Fatal("owner metrics-only query did not stay scoped", w.Code, w.Body.String(), queries)
	}
	inspection := "/api/runtimes/nginx/inspection"
	w = request("GET", inspection, "", limitedCookie, "")
	body = w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, `"config_restricted":true`) ||
		strings.Contains(body, "host-config-needle") || strings.Contains(body, "reload_revision") || strings.Contains(body, "config_path") {
		t.Fatal("delegated inspection exposed host content", w.Code, body)
	}
	w = request("GET", inspection, "", adminCookie, "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "host-config-needle") {
		t.Fatal("full admin lost host configuration", w.Code)
	}
}

func TestNginxControlJobUsesOriginalRequestAndDoesNotReplayAfterRestart(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "control-nginx-owner", "admin", nil)
	limited := accessUser(t, store, "control-nginx-limited", "admin", []string{"runtimes"})
	server, request, login := diskHostHTTPServer(t, store)
	ownerCookie, ownerCSRF := login(admin.Username)
	limitedCookie, limitedCSRF := login(limited.Username)
	revision, changed := strings.Repeat("a", 64), strings.Repeat("b", 64)
	target := "/api/runtimes/nginx/service"
	payload := `{"action":"restart","expected_revision":"` + revision + `"}`
	if w := request("POST", target, payload, limitedCookie, limitedCSRF); w.Code != http.StatusForbidden {
		t.Fatal("delegated administrator queued host control", w.Code)
	}
	if w := request("POST", target, payload, ownerCookie, ""); w.Code != http.StatusForbidden {
		t.Fatal("missing CSRF accepted", w.Code)
	}
	access, err := store.UserAccess(admin.ID)
	if err != nil {
		t.Fatal(err)
	}
	in := nginxControlPayload{ActorID: admin.ID, AccessRevision: access.Revision, Request: NginxControlRequest{Action: "restart", ExpectedRevision: revision}}
	accepted := request("POST", target, payload, ownerCookie, ownerCSRF)
	var response struct {
		JobID string `json:"job_id"`
	}
	if err := json.Unmarshal(accepted.Body.Bytes(), &response); accepted.Code != http.StatusAccepted || err != nil || !ValidID(response.JobID) {
		t.Fatal("service request did not return a persisted job", accepted.Code, accepted.Body.String(), err)
	}
	id := response.JobID
	if original, err := store.queueNginxControl(in, strings.Repeat("a", 32), admin.Username); err != nil || original != id {
		t.Fatal("identical retry did not return original job", original, err)
	}
	if _, err := store.queueNginxControl(in, "owned-nginx-two", admin.Username); err == nil {
		t.Fatal("parallel request was accepted")
	}
	altered := in
	altered.Request.Action = "stop"
	if _, err := store.queueNginxControl(altered, strings.Repeat("a", 32), admin.Username); err == nil {
		t.Fatal("changed action was admitted under previous key")
	}
	job, err := store.NextRuntimeJob()
	if err != nil || job.ID != id || job.Kind != nginxControlJobKind {
		t.Fatal("unexpected runtime queue job", job, err)
	}
	calls := 0
	server.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		var body NginxControlRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body != in.Request || r.Method != http.MethodPost || r.URL.Path != "/v1/runtimes/nginx/service" {
			t.Fatal("unexpected executor service request", r.Method, r.URL, body, err)
		}
		result := `{"action":"restart","previous_revision":"` + revision + `","revision":"` + changed + `","state":"active","main_pid":19}`
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(result))}, nil
	})}}
	runRuntimeJob(t.Context(), store, server.Executor, job)
	var state string
	if err := store.DB.QueryRow(`SELECT state FROM runtime_jobs WHERE id=?`, id).Scan(&state); err != nil || state != "succeeded" || calls != 1 {
		t.Fatal("verified result not stored", state, calls, err)
	}
	fresh, err := store.queueNginxControl(in, "owned-nginx-three", admin.Username)
	if err != nil {
		t.Fatal(err)
	}
	if j, err := store.NextRuntimeJob(); err != nil || j.ID != fresh {
		t.Fatal("second job unavailable", j, err)
	}
	if err := store.Recover(); err != nil {
		t.Fatal(err)
	}
	if err := store.DB.QueryRow(`SELECT state FROM runtime_jobs WHERE id=?`, fresh).Scan(&state); err != nil || state != "needs_attention" {
		t.Fatal("interrupted service operation was not retained", state, err)
	}
}
