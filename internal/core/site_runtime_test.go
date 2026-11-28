package core

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func runtimeTestSite(id, status, php, webServer string) Site {
	return Site{ID: id, Status: status, PHPVersionID: php, Settings: DefaultSiteSettings(SiteSettings{WebServer: webServer})}
}

func runtimeTestExecutor(t *testing.T, change func([]MonitorServiceActual) []MonitorServiceActual) *ExecutorClient {
	t.Helper()
	return registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/monitor/services" {
			t.Errorf("unexpected probe %s %s", r.Method, r.URL.Path)
		}
		var in struct{ Services []MonitorServiceRequest }
		if e := json.NewDecoder(r.Body).Decode(&in); e != nil {
			t.Error(e)
		}
		rows := []MonitorServiceActual{}
		for _, item := range in.Services {
			rows = append(rows, MonitorServiceActual{Kind: item.Kind, ResourceID: item.ResourceID, ActualState: "active", LoadState: "loaded", SubState: "running"})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"services": change(rows)})
	})
}

func TestSiteRuntimeKeepsIntentAndRequiresAllSiteServices(t *testing.T) {
	id := strings.Repeat("a", 32)
	for _, tc := range []struct{ name, kind, active, load, sub, want string }{
		{"all-live", "", "active", "loaded", "running", "running"},
		{"nginx-stopped", "nginx", "inactive", "loaded", "dead", "service_stopped"},
		{"php-failed", "php", "failed", "loaded", "failed", "service_stopped"},
		{"apache-stopped", "apache", "inactive", "loaded", "dead", "service_stopped"},
		{"missing-unit", "php", "inactive", "not-found", "dead", "unknown"},
		{"active-exited-not-serving", "nginx", "active", "loaded", "exited", "unknown"},
		{"starting-not-running", "nginx", "activating", "loaded", "start", "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &Server{Executor: runtimeTestExecutor(t, func(rows []MonitorServiceActual) []MonitorServiceActual {
				for i := range rows {
					if rows[i].Kind == tc.kind {
						rows[i].ActualState, rows[i].LoadState, rows[i].SubState = tc.active, tc.load, tc.sub
					}
				}
				return rows
			})}
			site := runtimeTestSite(id, "running", "php-8.4.25", "apache")
			out := a.siteRuntimeViews(context.Background(), []Site{site})
			if out[0].Runtime.State != tc.want || out[0].Status != "running" || out[0].Runtime.CheckedAt == "" || !reflect.DeepEqual(out[0].Site, site) {
				t.Fatal("intent or runtime misreported", out)
			}
		})
	}
}

func TestSiteRuntimeBadResponsesNeverReuseSuccessfulState(t *testing.T) {
	for _, kind := range []string{"missing", "duplicate", "unrequested", "stopped-and-missing"} {
		t.Run(kind, func(t *testing.T) {
			calls := 0
			a := &Server{Executor: runtimeTestExecutor(t, func(rows []MonitorServiceActual) []MonitorServiceActual {
				calls++
				if calls == 1 {
					return rows
				}
				switch kind {
				case "missing":
					return nil
				case "duplicate":
					return append(rows, rows[0])
				case "unrequested":
					return append(rows, MonitorServiceActual{Kind: "nginx", ResourceID: "foreign"})
				default:
					rows[0].ActualState, rows[0].SubState = "inactive", "dead"
					return rows[:1]
				}
			})}
			sites := []Site{runtimeTestSite(strings.Repeat("b", 32), "running", "php-8.4.25", "nginx")}
			if a.siteRuntimeViews(context.Background(), sites)[0].Runtime.State != "running" {
				t.Fatal("healthy baseline")
			}
			want := "unknown"
			if kind == "stopped-and-missing" {
				want = "service_stopped"
			}
			if out := a.siteRuntimeViews(context.Background(), sites); out[0].Runtime.State != want || out[0].Status != "running" {
				t.Fatal(out)
			}
		})
	}
}

func TestSiteRuntimeCancelledProbePreservesReadableSiteInventory(t *testing.T) {
	a := &Server{Executor: registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-time.After(time.Second):
		}
	})}
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	start := time.Now()
	out := a.siteRuntimeViews(ctx, []Site{runtimeTestSite(strings.Repeat("c", 32), "running", "", "nginx")})
	if len(out) != 1 || out[0].Runtime.State != "unknown" || out[0].Status != "running" || time.Since(start) > time.Second {
		t.Fatal(out)
	}
}

func TestSiteRuntimePausedAndIncompleteAreNotRunningOrPausedByGuess(t *testing.T) {
	a := &Server{Executor: registryTestExecutor(t, func(http.ResponseWriter, *http.Request) { t.Error("no live configured site requires a probe") })}
	sites := []Site{{Status: "stopped"}, {Status: "provisioning"}, {Status: "needs_attention"}, {Status: "foreign"}}
	out := a.siteRuntimeViews(context.Background(), sites)
	for i, want := range []string{"paused", "provisioning", "needs_attention", "unknown"} {
		if out[i].Runtime.State != want || !reflect.DeepEqual(out[i].Site, sites[i]) {
			t.Fatal(out)
		}
	}
	counts := siteRuntimeCounts(out)
	if counts["running_sites"] != 0 || counts["enabled_sites"] != 0 || counts["site_runtime_unknown"] != 1 {
		t.Fatal(counts)
	}
}

func TestSiteRuntimeBatchesAndDeduplicatesSharedServices(t *testing.T) {
	calls, total := 0, 0
	a := &Server{Executor: runtimeTestExecutor(t, func(rows []MonitorServiceActual) []MonitorServiceActual {
		calls++
		total += len(rows)
		if len(rows) > 500 {
			t.Error("executor service limit exceeded")
		}
		return rows
	})}
	sites := []Site{}
	for i := 0; i < 510; i++ {
		sites = append(sites, runtimeTestSite(fmt.Sprintf("%032x", i), "running", "php-8.4.25", "nginx"))
	}
	out := a.siteRuntimeViews(context.Background(), sites)
	if calls != 2 || total != 511 || siteRuntimeCounts(out)["running_sites"] != 510 {
		t.Fatal(calls, total)
	}
}

func TestSiteRuntimeHTTPAndOverviewKeepConfiguredDatabaseStatus(t *testing.T) {
	s := testStore(t)
	id := ID()
	if _, e := s.DB.Exec(`INSERT INTO users VALUES(?,?,?,?)`, id, "runtime-test-admin", []byte("unused-hash"), Now()); e != nil {
		t.Fatal(e)
	}
	if _, e := s.CreateSite("runtime test", "runtime-test", "", "admin"); e != nil {
		t.Fatal(e)
	}
	job, e := s.NextJob()
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Finish(job, "running", "", nil); e != nil {
		t.Fatal(e)
	}
	executor := registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/overview" {
			_, _ = w.Write([]byte(`{"nginx_active":false}`))
			return
		}
		_, _ = w.Write([]byte(`{"services":[{"kind":"nginx","resource_id":"nginx","actual_state":"inactive","load_state":"loaded","sub_state":"dead"}]}`))
	})
	a := &Server{Store: s, Executor: executor}
	u := identity{ID: id, Username: "runtime-test-admin"}
	w := httptest.NewRecorder()
	a.sites(w, httptest.NewRequest("GET", "/api/sites", nil), u)
	var out []SiteRuntimeView
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || len(out) != 1 || out[0].Status != "running" || out[0].Runtime.State != "service_stopped" {
		t.Fatal(w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	a.overview(w, httptest.NewRequest("GET", "/api/overview", nil), u)
	var overview struct{ Counts map[string]int }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &overview) != nil || overview.Counts["running_sites"] != 0 || overview.Counts["enabled_sites"] != 1 {
		t.Fatal(w.Code, w.Body.String())
	}
	if site, e := s.Site(job.SiteID); e != nil || site.Status != "running" {
		t.Fatal(site, e)
	}
	if report, e := a.appDailyReport(context.Background()); e != nil {
		t.Fatal(e)
	} else if row := report.(map[string]any); row["running_sites"] != 0 || row["enabled_sites"] != 1 {
		t.Fatal("daily report confused configuration with runtime", row)
	}
	// A probe outage still returns site names/configuration, with unknown state.
	a.Executor = registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) { http.Error(w, "unavailable", 503) })
	w = httptest.NewRecorder()
	a.sites(w, httptest.NewRequest("GET", "/api/sites", nil), u)
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &out) != nil || out[0].Runtime.State != "unknown" || out[0].Status != "running" {
		t.Fatal(w.Code, w.Body.String())
	}
}
