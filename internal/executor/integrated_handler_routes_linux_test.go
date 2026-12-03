//go:build linux

package executor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Match the actual Root mux without calling privileged handlers. This detects
// both omitted registrars and conflicting patterns in the complete service.
func TestIntegratedHandlerPreservesMainAndApplicationRouteRegistrations(t *testing.T) {
	s := New(Config{Run: func(context.Context, string, ...string) (string, error) {
		t.Fatal("route registration attempted a command")
		return "", nil
	}})
	handler := s.Handler()
	mux, ok := handler.(*http.ServeMux)
	if !ok {
		t.Fatal("unexpected Root handler")
	}
	for _, route := range []struct{ method, path string }{
		{"GET", "/v1/health"}, {"POST", "/v1/site-apply-operations"},
		{"GET", "/v1/software/apache-waf/body-engines"},
		{"GET", "/v1/software/apache-waf/body-report"},
		{"GET", "/v1/platform-maintenance/plan"},
		{"POST", "/v1/load-balance-stream/install-jobs"},
		{"GET", "/v1/load-balance-stream/workspace"},
		{"GET", "/v1/software/nginx-waf/config-inspection"},
		{"GET", "/v1/software/nginx-waf/config-backup-slots"},
	} {
		_, pattern := mux.Handler(httptest.NewRequest(route.method, route.path, nil))
		if pattern == "" {
			t.Errorf("actual Root mux omitted %s %s", route.method, route.path)
		}
	}
}
