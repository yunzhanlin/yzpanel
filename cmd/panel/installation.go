package main

import (
	"net"
	"net/http"
)

// An unpublished candidate may run schema migration and readiness checks, but
// cannot admit user operations or background workers against a rollback image.
func installationHandler(app http.Handler, staging bool) http.Handler {
	return installationHandlerWithBootstrap(app, staging, false)
}

func installationHandlerWithBootstrap(app http.Handler, staging, firstBootstrap bool) http.Handler {
	if !staging {
		return app
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/ready" {
			app.ServeHTTP(w, r)
			return
		}
		// Only a direct loopback request can initialize a fresh, unpublished
		// database. The application still validates its one-time bootstrap token.
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		ip := net.ParseIP(host)
		if firstBootstrap && err == nil && ip != nil && ip.IsLoopback() && r.Method == http.MethodPost && r.URL.Path == "/api/bootstrap" && r.Header.Get("Forwarded") == "" && r.Header.Get("X-Forwarded-For") == "" && r.Header.Get("X-Forwarded-Host") == "" && r.Header.Get("X-Panel-Connection") == "" {
			app.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Retry-After", "5")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"面板正在验证更新，请稍后重试"}`))
	})
}
