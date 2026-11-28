package core

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRecoveryPrecheckClockDoesNotRefreshCachedReceipt(t *testing.T) {
	s := testStore(t)
	accessUser(t, s, "admin", "admin", nil)
	a, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing"})
	if err != nil {
		t.Fatal(err)
	}
	id := ID()
	old := time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339)
	cached := RecoveryImportPrecheck{ID: id, State: "complete", UpdatedAt: old, CollectionID: ID(),
		SnapshotSHA256: Hash("clock-fixture"), SourceSchema: 55, SourceArchitecture: "amd64",
		TargetArchitecture: "amd64", TargetOS: "Debian 12", TargetCheckedAt: old,
		Checks: []RecoveryImportCheck{{Code: "runtime_versions", Status: "blocked", Detail: "Exact runtime still missing"}},
		Phases: []string{"precheck"}}
	if !ValidRecoveryImportPrecheck(cached) {
		t.Fatal("invalid fixture")
	}
	var calls int
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != "GET" || r.URL.Path != "/v1/recovery-imports/"+id+"/precheck" {
			t.Fatal("unexpected executor call", r.Method, r.URL.Path)
		}
		raw, _ := json.Marshal(cached)
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(raw)))}, nil
	})}}
	login := httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"username":"admin","password":"access-test-password-long"}`))
	login.Header.Set("Content-Type", "application/json")
	login.Header.Set("Origin", a.Config.Origin)
	w := httptest.NewRecorder()
	a.ServeHTTP(w, login)
	if w.Code != 200 {
		t.Fatal("login", w.Code)
	}
	cookie := w.Result().Cookies()[0]
	for i := 0; i < 2; i++ {
		start := time.Now().Add(-time.Second)
		r := httptest.NewRequest("GET", "/api/backups/recovery-imports/"+id+"/precheck", nil)
		r.AddCookie(cookie)
		w = httptest.NewRecorder()
		a.ServeHTTP(w, r)
		var response struct {
			RecoveryImportPrecheck
			ServerTime string `json:"server_time"`
		}
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &response) != nil {
			t.Fatal("precheck response", w.Code)
		}
		serverTime, err := time.Parse(time.RFC3339, response.ServerTime)
		if err != nil || serverTime.Before(start) || serverTime.After(time.Now()) {
			t.Fatal("response must have a current server clock")
		}
		if response.TargetCheckedAt != old || response.UpdatedAt != old || response.ID != id || response.ReadyToApply {
			t.Fatal("reading cached precheck must not refresh or authorize its receipt")
		}
	}
	if calls != 2 || cached.TargetCheckedAt != old {
		t.Fatal("unexpected replay or source receipt mutation")
	}
}
