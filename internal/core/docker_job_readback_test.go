package core

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDockerJobReadbackPreservesOriginalAcrossUnavailableExecutor(t *testing.T) {
	store := testStore(t)
	accessUser(t, store, "admin", "admin", nil)
	server, err := NewServer(store, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Socket: "/missing", Origin: "http://panel.test"})
	if err != nil {
		t.Fatal(err)
	}
	login := httptest.NewRequest(http.MethodPost, "http://panel.test/api/login", strings.NewReader(`{"username":"admin","password":"access-test-password-long"}`))
	login.Header.Set("Content-Type", "application/json")
	login.Header.Set("Origin", "http://panel.test")
	signed := httptest.NewRecorder()
	server.ServeHTTP(signed, login)
	cookies := signed.Result().Cookies()
	if signed.Code != http.StatusOK || len(cookies) != 1 {
		t.Fatalf("login = %d", signed.Code)
	}
	id := ID()
	for _, check := range []struct {
		name                       string
		upstreamStatus, wantStatus int
	}{
		{"protected observer", http.StatusConflict, http.StatusServiceUnavailable},
		{"unreadable result", http.StatusServiceUnavailable, http.StatusServiceUnavailable},
		{"closed connection", 0, http.StatusServiceUnavailable},
		{"settled original", http.StatusOK, http.StatusOK},
		{"missing original", http.StatusNotFound, http.StatusNotFound},
	} {
		t.Run(check.name, func(t *testing.T) {
			server.Executor.Client.Transport = scheduleRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.Method != http.MethodGet || req.URL.Path != "/v1/docker/jobs/"+id {
					t.Fatalf("original operation changed: %s %s", req.Method, req.URL.Path)
				}
				if check.upstreamStatus == 0 {
					return nil, io.ErrUnexpectedEOF
				}
				data := `{"error":"readback fixture"}`
				if check.upstreamStatus == http.StatusOK {
					data = `{"job_id":"` + id + `","state":"succeeded"}`
				}
				return &http.Response{StatusCode: check.upstreamStatus, Body: io.NopCloser(strings.NewReader(data)), Header: make(http.Header)}, nil
			})
			r := httptest.NewRequest(http.MethodGet, "/api/docker/jobs/"+id, nil)
			r.AddCookie(cookies[0])
			response := httptest.NewRecorder()
			server.ServeHTTP(response, r)
			if response.Code != check.wantStatus {
				t.Fatalf("readback = %d, want %d", response.Code, check.wantStatus)
			}
			if check.wantStatus == http.StatusServiceUnavailable && (response.Header().Get("Retry-After") != "3" || response.Header().Get("Cache-Control") != "no-store") {
				t.Fatal("expected bounded retry of the original job")
			}
			if check.wantStatus == http.StatusOK {
				var result DockerJobResult
				if json.Unmarshal(response.Body.Bytes(), &result) != nil || result.JobID != id || result.State != "succeeded" {
					t.Fatal("the same original receipt was not returned")
				}
			}
		})
	}
}
