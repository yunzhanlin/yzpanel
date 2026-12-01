package core

import (
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"local/panel/internal/appcatalog"
	"local/panel/internal/loadbalancestream"
)

func TestLoadBalanceStreamStoreReadinessPreservesExistingApplication(t *testing.T) {
	app := appcatalog.CatalogItem{ID: "load-balance", Target: "load-balance", Provider: "panel-module", Version: loadbalancestream.AppVersion}
	for _, test := range []struct {
		name, result, detail string
		installed, supported bool
		code                 int
	}{
		{"installed missing engine", `{"format":1,"nginx_ready":false}`, "stream 模块", true, false, http.StatusOK},
		{"new install missing engine", `{"format":1,"nginx_ready":false}`, "stream 模块", false, false, http.StatusOK},
		{"verified engine", `{"format":1,"nginx_ready":true}`, "", true, true, http.StatusOK},
		{"old executor", "", "暂时无法核对", true, false, http.StatusNotFound},
		{"unrecognized response", `{"format":2,"nginx_ready":true}`, "暂时无法核对", false, false, http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			a := &Server{Executor: registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.Method != http.MethodGet || r.URL.Path != LoadBalanceStreamStoreReadinessPath || r.URL.RawQuery != "" {
					t.Error("unexpected probe request", r.Method, r.URL)
				}
				w.WriteHeader(test.code)
				io.WriteString(w, test.result)
			})}
			status := AppRegistryStatus{
				StateKnown: true, Installed: test.installed, InstalledVersion: "1.8.5",
				Supported: true, UpdateAvailable: test.installed, UpdateSupported: test.installed,
				Healthy: test.installed, PackageVerified: true, PackageState: "verified",
			}
			a.applyLoadBalanceStreamStoreReview(t.Context(), app, &status)
			if calls.Load() != 1 || status.Supported != test.supported || status.UpdateSupported != (test.supported && test.installed) ||
				status.Installed != test.installed || status.Healthy != test.installed || status.UpdateAvailable != test.installed ||
				status.InstalledVersion != "1.8.5" || !status.PackageVerified || status.PackageState != "verified" {
				t.Fatal("unexpected host or existing application state", calls.Load(), status)
			}
			if test.detail != "" {
				detail := status.CompatibilityDetail
				if test.installed {
					detail = status.UpdateDetail
				}
				if status.UpdateKind != "module-prerequisite" || !strings.Contains(detail, test.detail) {
					t.Fatal("missing precise prerequisite", status)
				}
			}
		})
	}
}

func TestLoadBalanceStreamStoreDoesNotProbeUnrelatedOrNonActionablePackages(t *testing.T) {
	a := &Server{Executor: registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		t.Error("non-actionable row triggered host probe", r.Method, r.URL)
		w.WriteHeader(http.StatusInternalServerError)
	})}
	app := appcatalog.CatalogItem{ID: "load-balance", Target: "load-balance", Provider: "panel-module", Version: "1.8.5"}
	status := AppRegistryStatus{StateKnown: true, Supported: true}
	a.applyLoadBalanceStreamStoreReview(t.Context(), app, &status)
	if !status.Supported {
		t.Fatal("legacy load balance lost availability")
	}
	app.Version = loadbalancestream.AppVersion
	status.Installed, status.Healthy = true, true
	a.applyLoadBalanceStreamStoreReview(t.Context(), app, &status)
	if !status.Healthy || !status.Supported {
		t.Fatal("current installed application lost its health")
	}
}
