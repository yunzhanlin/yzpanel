package core

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"local/panel/internal/appcatalog"
	"local/panel/internal/runtimecatalog"
)

func TestWAFPackageReviewRequiresMatchingLiveInstall(t *testing.T) {
	app := appcatalog.CatalogItem{ID: "nginx-waf", Target: "nginx-waf", Provider: "panel-module", Version: WAFVersion, SHA256: strings.Repeat("a", 64)}
	matching := registryReceipt{Version: app.Version, SHA256: app.SHA256, Target: app.Target}
	for _, tt := range []struct {
		name                             string
		version                          string
		known, healthy, enabled, blocked bool
		receipt                          registryReceipt
		review, recorded                 bool
	}{
		{"missing", app.Version, true, true, true, false, registryReceipt{}, true, false},
		{"older", app.Version, true, true, true, false, registryReceipt{Version: "2.5.2", SHA256: app.SHA256, Target: app.Target}, true, false},
		{"exact", app.Version, true, true, true, false, matching, false, true},
		{"conflicting_digest", app.Version, true, true, true, false, registryReceipt{Version: app.Version, SHA256: strings.Repeat("b", 64), Target: app.Target}, false, false},
		{"unknown", app.Version, false, true, true, false, registryReceipt{}, false, false},
		{"unhealthy", app.Version, true, false, true, false, registryReceipt{}, false, false},
		{"disabled", app.Version, true, true, false, false, registryReceipt{}, false, false},
		{"pending_recovery", app.Version, true, true, true, true, registryReceipt{}, false, false},
		{"older_live", "2.5.2", true, true, true, false, registryReceipt{}, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := map[string]registryReceipt{}
			if tt.receipt.Version != "" {
				r["nginx-waf:nginx-waf"] = tt.receipt
			}
			status := AppRegistryStatus{StateKnown: tt.known, Installed: true, Healthy: tt.healthy, InstalledVersion: tt.version}
			applyWAFRegistryPackageReview(&status, app, SoftwareAppStatus{Enabled: tt.enabled, Recovery: &SecurityRecoveryStatus{Blocked: tt.blocked}}, r)
			if status.WAFPackageReview != tt.review || status.UpdateAvailable != tt.review || (status.InstalledPackageVersion != "") != tt.recorded {
				t.Fatal(status)
			}
			if tt.name == "conflicting_digest" && status.UpdateDetail == "" {
				t.Fatal("conflict is hidden")
			}
		})
	}
}

func TestSignedWAFRegistryReviewsAlreadyInstalledVersion(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || runtimecatalog.HostPlatform() != "debian-12" {
		t.Skip("exercises the real Debian 12 manifest admission")
	}
	for _, mode := range []string{"no_change", "unexpected_mutation"} {
		t.Run(mode, func(t *testing.T) {
			s := testStore(t)
			accessUser(t, s, "signed-review", "admin", []string{"runtimes", "security"})
			a, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing.sock"})
			if err != nil {
				t.Fatal(err)
			}
			client, item := signedWAFRegistryFixture(t)
			a.AppCatalog = client
			var job, attempt string
			var posts atomic.Int32
			var staleLive atomic.Bool
			a.Executor = registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/software":
					version := item.Version
					if staleLive.Load() {
						version = "2.5.2"
					}
					json.NewEncoder(w).Encode([]SoftwareAppStatus{{ID: item.ID, Version: version, Installed: true, Enabled: true, Healthy: true}})
				case "/v1/runtimes":
					w.Write([]byte(`{"installed":[]}`))
				case "/v1/docker/projects":
					w.Write([]byte(`{"projects":[]}`))
				case "/v1/software/nginx-waf/update":
					var request WAFUpgradeRequest
					if json.NewDecoder(r.Body).Decode(&request) != nil || !request.VerifyOnly || request.JobID != job || request.AttemptID != attempt || request.Sites == nil {
						t.Error("missing no-change task binding", request)
					}
					posts.Add(1)
					w.Write([]byte(`{"status":"updated"}`))
				default:
					if r.URL.Path != "/v1/software/nginx-waf/upgrades/"+job+"/"+attempt {
						t.Error("unexpected executor path", r.URL.Path)
						w.WriteHeader(500)
						return
					}
					if posts.Load() == 0 {
						w.WriteHeader(404)
						return
					}
					receipt := WAFUpgradeReceipt{JobID: job, AttemptID: attempt, SourceVersion: item.Version, TargetVersion: item.Version, State: "committed", Operation: "noop", NginxReleaseID: "nginx-system", BeforeRevision: 7, Revision: 7}
					if mode == "unexpected_mutation" {
						receipt.SourceVersion, receipt.Operation, receipt.Revision = "2.5.2", "metadata", 8
					}
					json.NewEncoder(w).Encode(receipt)
				}
			})
			var cookie *http.Cookie
			var csrf string
			call := func(method, path, body, key string) *httptest.ResponseRecorder {
				r := httptest.NewRequest(method, path, strings.NewReader(body))
				r.Header.Set("Origin", a.Config.Origin)
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Idempotency-Key", key)
				r.Header.Set("X-CSRF-Token", csrf)
				if cookie != nil {
					r.AddCookie(cookie)
				}
				w := httptest.NewRecorder()
				a.ServeHTTP(w, r)
				return w
			}
			w := call("POST", "/api/login", `{"username":"signed-review","password":"access-test-password-long"}`, "")
			if w.Code != 200 || len(w.Result().Cookies()) == 0 {
				t.Fatal(w.Code, w.Body.String())
			}
			var logged map[string]string
			if err := json.Unmarshal(w.Body.Bytes(), &logged); err != nil {
				t.Fatal(err)
			}
			cookie, csrf = w.Result().Cookies()[0], logged["csrf"]
			status := func() AppRegistryStatus {
				t.Helper()
				var page AppRegistryPage
				w := call("GET", "/api/app-registry", "", "")
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Status) != 1 {
					t.Fatal(w.Code, w.Body.String())
				}
				return page.Status[0]
			}
			first := status()
			if !first.WAFPackageReview || !first.UpdateSupported || first.UpdateKind != "waf-package-review" || first.InstalledPackageVersion != "" || !first.PackageVerified {
				t.Fatal(first)
			}
			url := "/api/app-registry/nginx-waf/update"
			key := "same-version-registration"
			post := func(digest string, review bool) *httptest.ResponseRecorder {
				raw, _ := json.Marshal(registryUpdateRequest{ExpectedVersion: item.Version, ExpectedSHA256: digest, ReviewPackage: review})
				return call("POST", url, string(raw), key)
			}
			if w := post(strings.Repeat("0", 64), true); w.Code != 409 {
				t.Fatal(w.Code, w.Body.String())
			}
			if w := post(item.SHA256, false); w.Code != 409 {
				t.Fatal("unsigned review intent was inferred", w.Code, w.Body.String())
			}
			staleLive.Store(true)
			if w := post(item.SHA256, true); w.Code != 409 {
				t.Fatal("an old review button queued a real migration", w.Code, w.Body.String())
			}
			staleLive.Store(false)
			w = post(item.SHA256, true)
			var queued map[string]string
			if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &queued) != nil || !ValidID(queued["job_id"]) {
				t.Fatal(w.Code, w.Body.String())
			}
			job = queued["job_id"]
			j, err := s.nextRuntimeControlJob()
			if err != nil || j.ID != job {
				t.Fatal(j, err)
			}
			native, err := readNativeInstallAttempt(j.Payload)
			if err != nil || !sameSharedWAFQueueIntent(j.Payload) {
				t.Fatal(native, err)
			}
			attempt = native.ID
			runRuntimeJob(context.Background(), s, a.Executor, j)
			var phase string
			if err = s.DB.QueryRow(`SELECT state FROM runtime_jobs WHERE id=?`, job).Scan(&phase); err != nil || posts.Load() != 1 {
				t.Fatal(phase, err, posts.Load())
			}
			after := status()
			if mode == "no_change" {
				if phase != "succeeded" || after.WAFPackageReview || after.UpdateAvailable || after.InstalledPackageVersion != item.Version {
					t.Fatal(phase, after)
				}
			} else if phase != "needs_attention" || after.InstalledPackageVersion != "" {
				t.Fatal("unexpected mutation was registered", phase, after)
			}
			if w = post(item.SHA256, true); w.Code != 202 || !strings.Contains(w.Body.String(), job) {
				t.Fatal(w.Code, w.Body.String())
			}
			if w = post(strings.Repeat("f", 64), true); w.Code != 409 {
				t.Fatal(w.Code, w.Body.String())
			}
		})
	}
}
