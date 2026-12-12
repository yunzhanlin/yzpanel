package core

import (
	"context"
	"local/panel/internal/appcatalog"
	"net/http"
	"strings"
	"testing"
)

func TestRegistryModuleMissingRowAndUntrustedRecordStayUnknown(t *testing.T) {
	for _, body := range []string{`[]`, `[{"id":"task-manager","state_unknown":true,"installed":false,"healthy":false,"detail":"private record refused"}]`, `[{"id":"task-manager","state_unknown":true,"installed":true,"healthy":true,"version":"1.0"}]`, `[{"id":"task-manager","installed":true,"healthy":true,"version":"1.0"},{"id":"task-manager","installed":true,"healthy":true,"version":"1.0"}]`} {
		executor := registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/software" {
				w.Write([]byte(body))
				return
			}
			http.Error(w, "closed unrelated probe", 503)
		})
		server := &Server{Store: testStore(t), Executor: executor}
		rows := server.appRegistryStatuses(context.Background(), appcatalog.Catalog{Apps: []appcatalog.CatalogItem{{ID: "task-manager", Target: "task-manager", Provider: "panel-module", Stage: "ready", Version: "1.2.0"}}})
		if len(rows) != 1 || rows[0].StateKnown || rows[0].Installed || rows[0].Healthy || rows[0].VersionKnown || rows[0].UpdateAvailable || rows[0].UpdateSupported || !strings.Contains(rows[0].Detail, "未确认") {
			t.Fatal("missing/untrusted per-app record certified", rows)
		}
	}
}

func TestRegistryVerifiedInstallationDoesNotClaimLoadBalanceHealth(t *testing.T) {
	executor := registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/software" && r.URL.Query().Get("inventory") == "1" {
			w.Write([]byte(`[{"id":"load-balance","installed":true,"healthy":false,"health_pending":true,"version":"1.9.0"}]`))
			return
		}
		http.NotFound(w, r)
	})
	server := &Server{Store: testStore(t), Executor: executor}
	rows := server.appRegistryStatuses(context.Background(), appcatalog.Catalog{Apps: []appcatalog.CatalogItem{
		{ID: "load-balance", Target: "load-balance", Provider: "panel-module", Stage: "ready", Version: "1.9.0"},
	}})
	if len(rows) != 1 || !rows[0].StateKnown || !rows[0].Installed || rows[0].Healthy || !rows[0].HealthPending ||
		!rows[0].VersionKnown || rows[0].InstalledVersion != "1.9.0" || rows[0].UpdateAvailable {
		t.Fatal("verified installation and pending runtime observation diverged", rows)
	}
}

func TestRegistryLoadBalanceReceiptIsIndependentFromSharedInventory(t *testing.T) {
	for _, test := range []struct {
		name       string
		statusCode int
		receipt    string
		wantKnown  bool
	}{
		{"verified", http.StatusOK, `{"id":"load-balance","installed":true,"health_pending":true,"version":"1.9.0"}`, true},
		{"wrong identity", http.StatusOK, `{"id":"nginx-waf","installed":true,"version":"1.9.0"}`, false},
		{"unverified", http.StatusOK, `{"id":"load-balance","state_unknown":true,"installed":true,"version":"1.9.0"}`, false},
		{"read failed", http.StatusServiceUnavailable, `{"error":"receipt unavailable"}`, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			executor := registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case LoadBalanceInventoryPath:
					w.WriteHeader(test.statusCode)
					_, _ = w.Write([]byte(test.receipt))
				case "/v1/software":
					if r.URL.Query().Get("inventory") != "1" || r.URL.Query().Get("exclude_load_balance") != "1" {
						t.Error("parallel inventory must exclude the independent receipt")
					}
					http.Error(w, "shared inventory unavailable", http.StatusServiceUnavailable)
				default:
					http.NotFound(w, r)
				}
			})
			server := &Server{Store: testStore(t), Executor: executor}
			rows := server.appRegistryStatuses(context.Background(), appcatalog.Catalog{Apps: []appcatalog.CatalogItem{
				{ID: "load-balance", Target: "load-balance", Provider: "panel-module", Stage: "ready", Version: "1.9.0"},
				{ID: "nginx-waf", Target: "nginx-waf", Provider: "panel-module", Stage: "ready", Version: "2.7.0"},
			}})
			if len(rows) != 2 || rows[0].StateKnown != test.wantKnown || rows[0].Installed != test.wantKnown ||
				rows[0].HealthPending != test.wantKnown || rows[0].Healthy || rows[1].StateKnown {
				t.Fatalf("unexpected store state: %+v", rows)
			}
		})
	}
}
