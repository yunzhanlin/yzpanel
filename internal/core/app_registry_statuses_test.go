package core

import (
	"context"
	"encoding/json"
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

func TestRegistryComposeStoppedRequiresEveryInstalledInstanceToHaveExited(t *testing.T) {
	type nativeProject struct {
		ID                  string `json:"id"`
		TemplateID          string `json:"template_id"`
		State               string `json:"state"`
		Services            int    `json:"services"`
		Running             int    `json:"running"`
		Healthy             int    `json:"healthy"`
		AllContainersExited bool   `json:"all_containers_exited,omitempty"`
		StateKnown          *bool  `json:"state_known,omitempty"`
	}
	const first = "00000000000000000000000000000001"
	const second = "00000000000000000000000000000002"
	exited := nativeProject{ID: first, TemplateID: RabbitMQ440Template, State: "stopped", Services: 1, AllContainersExited: true}
	exitedSecond := exited
	exitedSecond.ID = second
	older := exited
	older.AllContainersExited = false
	empty := older
	empty.State = "empty"
	running := nativeProject{ID: second, TemplateID: RabbitMQ440Template, State: "running", Services: 1, Running: 1}
	healthy := running
	healthy.Healthy = 1
	unknown := exitedSecond
	unknownState := false
	unknown.StateKnown = &unknownState
	for _, tc := range []struct {
		name                               string
		projects                           []nativeProject
		stopped, installed, healthy, known bool
	}{
		{"all exited", []nativeProject{exited}, true, true, false, true},
		{"multiple exited", []nativeProject{exited, exitedSecond}, true, true, false, true},
		{"no executor evidence", []nativeProject{older}, false, true, false, true},
		{"empty project", []nativeProject{empty}, false, true, false, true},
		{"running needs health check", []nativeProject{exited, running}, false, true, false, true},
		{"running healthy", []nativeProject{exited, healthy}, false, true, true, true},
		{"unknown inventory", []nativeProject{exited, unknown}, false, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			executor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/runtimes":
					_, _ = w.Write([]byte(`{"installed":[]}`))
				case "/v1/software":
					_, _ = w.Write([]byte(`[]`))
				case "/v1/docker/projects":
					if err := json.NewEncoder(w).Encode(map[string][]nativeProject{"projects": tc.projects}); err != nil {
						t.Error(err)
					}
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
			}})
			status := rows[0]
			if status.ComposeStopped != tc.stopped || status.Installed != tc.installed || status.Healthy != tc.healthy || status.StateKnown != tc.known {
				t.Fatalf("unexpected live app status: %+v", status)
			}
			if strings.Contains(status.Detail, "实例均已停止") != tc.stopped {
				t.Fatalf("unexpected app status description: %q", status.Detail)
			}
		})
	}
}
