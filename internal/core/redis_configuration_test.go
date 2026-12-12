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

func TestRedisConfigurationLimitsAuthorityAndReturnFields(t *testing.T) {
	s, a, login := wafTaskTestServer(t)
	accessUser(t, s, "database-admin", "admin", []string{"databases"})
	adminCookie := login("database-admin")
	otherCookie := login("runtime-admin")
	id := strings.Repeat("c", 32)
	path := "/api/redis/instances/" + id + "/configuration"
	configured := RedisCacheConfiguration{MaxMemoryBytes: 128 << 20, EvictionPolicy: "allkeys-lru", AOFEnabled: true}
	out := RedisConfiguration{InstanceID: id, ReleaseID: "redis-8.2.10", Port: 16379, CheckedAt: time.Now().UTC(), Configured: configured}
	var calls int
	a.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != http.MethodGet || r.URL.Path != "/v1/redis/instances/"+id+"/configuration" || r.URL.RawQuery != "" {
			t.Fatal("unexpected Redis executor call")
		}
		payload, _ := json.Marshal(struct {
			RedisConfiguration
			PrivateValue string `json:"private_value"`
		}{out, "placeholder"})
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(payload)))}, nil
	})}}
	read := func(path string, who *http.Cookie, want int) *httptest.ResponseRecorder {
		t.Helper()
		w, request := httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, path, nil)
		if who != nil {
			request.AddCookie(who)
		}
		a.ServeHTTP(w, request)
		if w.Code != want {
			t.Fatalf("status %d wanted %d: %s", w.Code, want, w.Body)
		}
		return w
	}
	read(path, nil, http.StatusUnauthorized)
	read(path, otherCookie, http.StatusForbidden)
	read(path+"?config=all", adminCookie, http.StatusBadRequest)
	if calls != 0 {
		t.Fatal("unauthorized read reached executor")
	}
	got := read(path, adminCookie, http.StatusOK)
	if got.Header().Get("Cache-Control") != "no-store" || strings.Contains(got.Body.String(), "private_value") || strings.Contains(got.Body.String(), "\"effective\"") {
		t.Fatal("unexpected response for unavailable Redis runtime", got.Body)
	}
	out.InstanceID = strings.Repeat("a", 32)
	read(path, adminCookie, http.StatusBadGateway)
}

func TestRedisCacheSettingsRequireDatabaseAdminAndMatchedReadback(t *testing.T) {
	store := testStore(t)
	admin := accessUser(t, store, "redis-settings-admin", "admin", []string{"databases"})
	other := accessUser(t, store, "redis-settings-runtime", "admin", []string{"runtimes"})
	server, request, login := diskHostHTTPServer(t, store)
	cookie, csrf := login(admin.Username)
	otherCookie, otherCSRF := login(other.Username)
	id := strings.Repeat("a", 32)
	path := "/api/redis/instances/" + id + "/configuration"
	release := "redis-8.2.11"
	in := RedisCacheSettingsRequest{
		ReleaseID: release, ExpectedRevision: strings.Repeat("b", 64),
		RedisCacheSettings: RedisCacheSettings{MaxMemoryMB: 64, EvictionPolicy: "noeviction"},
	}
	body, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	out := RedisConfiguration{
		InstanceID: id, ReleaseID: release, Port: 16379, Revision: strings.Repeat("c", 64), CheckedAt: time.Now().UTC(),
		Configured: RedisCacheConfiguration{MaxMemoryBytes: 32 << 20, EvictionPolicy: "noeviction", AOFEnabled: true},
	}
	calls := 0
	server.Executor = &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Method != http.MethodPost || r.URL.Path != strings.Replace(path, "/api/", "/v1/", 1) {
			t.Fatal("incorrect mutation route")
		}
		var actual RedisCacheSettingsRequest
		if err := json.NewDecoder(r.Body).Decode(&actual); err != nil || actual != in {
			t.Fatal("incorrect forwarded settings", err)
		}
		payload, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(payload)))}, nil
	})}}
	if w := request("POST", path, string(body), otherCookie, otherCSRF); w.Code != http.StatusForbidden || calls != 0 {
		t.Fatal("admin outside the database scope reached Redis settings", w.Code, calls)
	}
	bad := strings.Replace(string(body), "noeviction", "allkeys-lrm", 1)
	if w := request("POST", path, bad, cookie, csrf); w.Code != http.StatusBadRequest || calls != 0 {
		t.Fatal("unsupported policy reached Redis settings", w.Code, calls)
	}
	if w := request("POST", path, string(body), cookie, csrf); w.Code != http.StatusServiceUnavailable || calls != 1 {
		t.Fatal("mismatched startup settings were accepted", w.Code, calls)
	}
	out.Configured.MaxMemoryBytes = 64 << 20
	if w := request("POST", path, string(body), cookie, csrf); w.Code != http.StatusOK || calls != 2 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("verified startup settings were not returned", w.Code, calls)
	}
}
