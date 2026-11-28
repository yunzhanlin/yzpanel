package core

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIntrusionHTTPAuthorizationConfirmationAndSameQueue(t *testing.T) {
	s := testStore(t)
	accessUser(t, s, "allowed", "admin", []string{"runtimes", "security"})
	accessUser(t, s, "store-only", "admin", []string{"runtimes"})
	accessUser(t, s, "denied", "admin", []string{"files"})
	accessUser(t, s, "viewer", "viewer", nil)
	a, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing"})
	if err != nil {
		t.Fatal(err)
	}
	rootCalls := 0
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		rootCalls++
		if r.Method != "GET" || r.URL.Path != "/v1/software/intrusion-prevention/inspection" && r.URL.Path != "/v1/software/intrusion-prevention/workspace" {
			t.Fatal("API read became mutation", r.Method, r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"state_known":false}`)), Header: make(http.Header)}, nil
	})}}
	key := ID()
	request := func(method, path, body, csrf string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", a.Config.Origin)
		r.Header.Set("X-CSRF-Token", csrf)
		r.Header.Set("Idempotency-Key", key)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	login := func(user string) (*http.Cookie, string) {
		w := request("POST", "/api/login", `{"username":"`+user+`","password":"access-test-password-long"}`, "", nil)
		var session accountSession
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &session) != nil {
			t.Fatal(w.Code, w.Body.String())
		}
		return w.Result().Cookies()[0], session.CSRF
	}
	id, digest := ID(), Hash("original")
	raw, _ := json.Marshal(map[string]any{"settings": map[string]any{"transaction_id": id, "plan_sha256": digest, "confirm": id}})
	body := string(raw)
	base := "/api/software/intrusion-prevention/"
	lookupPath := func(key, id, digest string) string {
		return base + "recover/requests/" + key + "?transaction_id=" + id + "&plan_sha256=" + digest
	}
	original := lookupPath(key, id, digest)
	if w := request("POST", base+"recover", body, "", nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := request("GET", original, "", "", nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	for _, user := range []string{"denied", "viewer", "store-only"} {
		cookie, csrf := login(user)
		if w := request("POST", base+"recover", body, csrf, cookie); w.Code != 403 {
			t.Fatal("unauthorized mutation admitted", user, w.Code, w.Body.String())
		}
		if w := request("GET", original, "", "", cookie); w.Code != 403 {
			t.Fatal("unauthorized lookup admitted", user, w.Code, w.Body.String())
		}
	}
	cookie, csrf := login("allowed")
	if w := request("POST", base+"recover", body, "wrong", cookie); w.Code != 403 {
		t.Fatal("CSRF admitted", w.Code)
	}
	if w := request("POST", base+"recover", strings.Replace(body, id, ID(), 1), csrf, cookie); w.Code != 400 {
		t.Fatal("unconfirmed original admitted", w.Code, w.Body.String())
	}
	var count int
	if err = s.DB.QueryRow("SELECT COUNT(*) FROM runtime_jobs").Scan(&count); err != nil || count != 0 || rootCalls != 0 {
		t.Fatal("rejected request reached queue/root", count, rootCalls, err)
	}
	checkLookup := func(path string, want intrusionRecoveryRequestStatus) {
		t.Helper()
		w := request("GET", path, "", "", cookie)
		var got intrusionRecoveryRequestStatus
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &got) != nil || got != want {
			t.Fatal(w.Code, w.Body.String(), want)
		}
	}
	missing := intrusionRecoveryRequestStatus{TransactionID: id, PlanSHA256: digest}
	checkLookup(original, missing)
	for _, path := range []string{original + "&transaction_id=" + id, original + "&extra=x", original + "&bad=%FF;ignored"} {
		if w := request("GET", path, "", "", cookie); w.Code != 400 {
			t.Fatal("ambiguous lookup admitted", w.Code, w.Body.String())
		}
	}
	var job string
	for n := 0; n < 2; n++ {
		w := request("POST", base+"recover", body, csrf, cookie)
		var out map[string]string
		if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &out) != nil || !ValidID(out["job_id"]) {
			t.Fatal(w.Code, w.Body.String())
		}
		if n == 0 {
			job = out["job_id"]
		} else if out["job_id"] != job {
			t.Fatal("retry changed original job")
		}
	}
	if err = s.DB.QueryRow("SELECT COUNT(*) FROM runtime_jobs").Scan(&count); err != nil || count != 1 || rootCalls != 0 {
		t.Fatal("normal API did not enqueue exactly once", count, rootCalls, err)
	}
	want := intrusionRecoveryRequestStatus{Found: true, TransactionID: id, PlanSHA256: digest, JobID: job, State: "queued"}
	checkLookup(original, want)
	checkLookup(lookupPath(ID(), id, digest), missing)
	for _, path := range []string{lookupPath(key, ID(), digest), lookupPath(key, id, Hash("other")), lookupPath("invalid", id, digest)} {
		if w := request("GET", path, "", "", cookie); w.Code != 409 {
			t.Fatal("unbound lookup admitted", w.Code, w.Body.String())
		}
	}
	if _, err = s.DB.Exec("UPDATE runtime_jobs SET state='succeeded' WHERE id=?", job); err != nil {
		t.Fatal(err)
	}
	foreignKey := ID()
	if _, err = s.QueueSoftwareAction("intrusion-prevention", "uninstall", nil, foreignKey, "allowed"); err != nil {
		t.Fatal(err)
	}
	if w := request("GET", lookupPath(foreignKey, id, digest), "", "", cookie); w.Code != 409 {
		t.Fatal("another operation disclosed", w.Code, w.Body.String())
	}
	want.State = "succeeded"
	checkLookup(original, want)
	if err = s.DB.QueryRow("SELECT COUNT(*) FROM audit_logs WHERE action='software.recover' AND target='intrusion-prevention'").Scan(&count); err != nil || count != 1 || rootCalls != 0 {
		t.Fatal("lookup changed the recovery audit or contacted root", count, rootCalls, err)
	}
	for _, endpoint := range []string{"inspection", "workspace"} {
		if w := request("GET", base+endpoint, "", "", nil); w.Code != 401 {
			t.Fatal(w.Code)
		}
		w := request("GET", base+endpoint, "", csrf, cookie)
		if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || !strings.Contains(w.Body.String(), `"state_known":false`) {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	if rootCalls != 2 {
		t.Fatal("read-only endpoint mapping lost", rootCalls)
	}
}
