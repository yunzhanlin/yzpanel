package core

import (
	"context"
	"local/panel/internal/appcatalog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRegistrySlowRuntimeCannotEraseKnownModuleState(t *testing.T) {
	executor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/runtimes":
			<-r.Context().Done()
		case "/v1/software":
			_, _ = w.Write([]byte(`[{"id":"task-manager","installed":true,"healthy":true}]`))
		default:
			http.Error(w, `{"error":"probe unavailable"}`, 503)
		}
	}))
	defer executor.Close()
	address := strings.TrimPrefix(executor.URL, "http://")
	client := &ExecutorClient{Client: &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", address)
	}}}}
	defer client.Client.CloseIdleConnections()
	server := &Server{Executor: client}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	rows := server.appRegistryStatuses(ctx, appcatalog.Catalog{Apps: []appcatalog.CatalogItem{
		{ID: "php-82", Stage: "ready", Provider: "runtime", Target: "php-8.2.33"},
		{ID: "task-manager", Stage: "ready", Provider: "panel-module", Target: "task-manager"},
		{ID: "mongodb", Stage: "ready", Provider: "compose", Target: "mongodb"},
	}})
	if rows[0].StateKnown || rows[2].StateKnown || !strings.Contains(rows[0].Detail, "未确认") {
		t.Fatal("failed probes were falsely reported as known-uninstalled", rows)
	}
	if !rows[1].StateKnown || !rows[1].Installed || !rows[1].Healthy {
		t.Fatal("slow runtime probe erased independent module evidence", rows)
	}
}

func TestRegistryComposeReadinessPreservesIndependentApplicationState(t *testing.T) {
	ready, notReady := true, false
	for _, tc := range []struct {
		name, nativeProjects string
		want                 *bool
	}{
		{"ready", `{"projects":[],"compose_ready":true}`, &ready},
		{"not_ready", `{"projects":[],"compose_ready":false}`, &notReady},
		{"older_executor", `{"projects":[]}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			executor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/runtimes":
					_, _ = w.Write([]byte(`{"installed":[]}`))
				case "/v1/software":
					_, _ = w.Write([]byte(`[{"id":"task-manager","installed":true,"healthy":true}]`))
				case "/v1/docker/projects":
					_, _ = w.Write([]byte(tc.nativeProjects))
				default:
					t.Errorf("unexpected executor route %q", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer executor.Close()
			address := strings.TrimPrefix(executor.URL, "http://")
			transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", address)
			}}
			defer transport.CloseIdleConnections()
			server := Server{Executor: &ExecutorClient{Client: &http.Client{Transport: transport}}}
			rows := server.appRegistryStatuses(context.Background(), appcatalog.Catalog{Apps: []appcatalog.CatalogItem{
				{ID: "rabbitmq", Stage: "ready", Provider: "compose", Target: RabbitMQ440Template, Version: rabbitMQ440AppVersion},
				{ID: "task-manager", Stage: "ready", Provider: "panel-module", Target: "task-manager"},
			}})
			if !rows[0].StateKnown || rows[0].Installed || !rows[1].Installed || rows[1].ComposeReady != nil {
				t.Fatal("container dependency probe incorrectly changed existing application state", rows)
			}
			got := rows[0].ComposeReady
			if (tc.want == nil) != (got == nil) || tc.want != nil && *got != *tc.want {
				t.Fatalf("application readiness got %v, want %v", got, tc.want)
			}
		})
	}
}
