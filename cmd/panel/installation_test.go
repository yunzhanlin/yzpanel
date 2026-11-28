package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestUnpublishedCandidateCannotAdmitWritesOrSessions(t *testing.T) {
	calls := 0
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; w.WriteHeader(200) })
	handler := installationHandler(app, true)
	for _, tc := range []struct{ method, path string }{{"POST", "/api/login"}, {"POST", "/api/sites"}, {"GET", "/api/overview"}, {"GET", "/entry/api/ready"}, {"POST", "/api/ready"}, {"GET", "/"}} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != 503 || w.Header().Get("Retry-After") == "" || calls != 0 {
			t.Fatalf("candidate admitted %v: %d %d", tc, w.Code, calls)
		}
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest("GET", "/api/ready", nil))
	if w.Code != 200 || calls != 1 {
		t.Fatal("readiness was not permitted")
	}
	installationHandler(app, false).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/api/sites", nil))
	if calls != 2 {
		t.Fatal("published request was not served")
	}
}

func TestFreshStagingOnlyAdmitsDirectLocalBootstrap(t *testing.T) {
	calls := 0
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++; w.WriteHeader(201) })
	handler := installationHandlerWithBootstrap(app, true, true)
	for _, tc := range []struct{ remote, method, path, header string }{
		{"127.0.0.1:9876", "POST", "/api/bootstrap", ""},
		{"[::1]:9876", "POST", "/api/bootstrap", ""},
		{"192.0.2.1:9876", "POST", "/api/bootstrap", ""},
		{"127.0.0.1:9876", "GET", "/api/bootstrap", ""},
		{"127.0.0.1:9876", "POST", "/api/login", ""},
		{"127.0.0.1:9876", "POST", "/api/bootstrap", "X-Forwarded-For"},
		{"127.0.0.1:9876", "POST", "/api/bootstrap", "Forwarded"},
		{"127.0.0.1:9876", "POST", "/api/bootstrap", "X-Panel-Connection"},
	} {
		r := httptest.NewRequest(tc.method, tc.path, nil)
		r.RemoteAddr = tc.remote
		if tc.header != "" {
			r.Header.Set(tc.header, "untrusted")
		}
		w := httptest.NewRecorder()
		before := calls
		handler.ServeHTTP(w, r)
		allowed := tc.method == "POST" && tc.path == "/api/bootstrap" && tc.header == "" && tc.remote != "192.0.2.1:9876"
		if allowed && (w.Code != 201 || calls != before+1) || !allowed && (w.Code != 503 || calls != before) {
			t.Fatalf("invalid bootstrap admission: %+v %d", tc, w.Code)
		}
	}
}
