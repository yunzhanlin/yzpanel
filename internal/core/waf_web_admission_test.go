package core

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func readyWAFAdmissionClient(t *testing.T) *ExecutorClient {
	t.Helper()
	return &ExecutorClient{Client: &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" || r.URL.Path != "/v1/software/nginx-waf/web-admission" {
			t.Fatalf("unexpected test executor call %s %s", r.Method, r.URL.Path)
		}
		data, _ := json.Marshal(map[string]any{"ready": true, "implementation_version": WAFVersion})
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(string(data)))}, nil
	})}}
}

func TestWAFWebCreationRejectsBeforeProvisioningAndAllowsVerifiedReady(t *testing.T) {
	for _, mode := range []string{"old-native", "unverified", "no-executor", "ready"} {
		t.Run(mode, func(t *testing.T) {
			s := testStore(t)
			peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.URL.Path != "/v1/software/nginx-waf/web-admission" {
					t.Error("unexpected mutation admission request", r.Method, r.URL.Path)
				}
				if mode == "old-native" {
					http.Error(w, `{"error":"请先更新防火墙"}`, 409)
					return
				}
				json.NewEncoder(w).Encode(map[string]any{"ready": mode == "ready", "implementation_version": WAFVersion})
			}))
			defer peer.Close()
			a := &Server{Store: s, Executor: &ExecutorClient{Client: &http.Client{Transport: rewriteExecutorTransport{base: http.DefaultTransport, url: peer.URL}}}}
			if mode == "no-executor" {
				a.Executor = nil
			}
			w := httptest.NewRecorder()
			req := httptest.NewRequest("POST", "/api/sites", strings.NewReader(`{"name":"own","slug":"own-site","domain":"own-site.example.test"}`))
			req.Header.Set("Idempotency-Key", ID())
			a.createSite(w, req, identity{Username: "admin"})
			want := 0
			if mode == "ready" {
				want = 1
				if w.Code != 202 {
					t.Fatal(w.Code, w.Body.String())
				}
			} else if w.Code != 409 {
				t.Fatal(w.Code, w.Body.String())
			}
			for _, table := range []string{"sites", "jobs"} {
				var n int
				if err := s.DB.QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil || n != want {
					t.Fatal("precondition left a blocking provisioning row", table, n, want, err)
				}
			}
		})
	}
}
