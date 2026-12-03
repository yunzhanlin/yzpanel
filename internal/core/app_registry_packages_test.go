package core

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"local/panel/internal/appcatalog"
	"local/panel/internal/runtimecatalog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestRegistrySignedPackageConstraintsPreserveInstalledInventory(t *testing.T) {
	for _, scenario := range []string{"OS", "architecture", "unverified", "handler", "supported", "local-handler-missing"} {
		t.Run(scenario, func(t *testing.T) {
			status := AppRegistryStatus{ID: "sample-app", StateKnown: true, Installed: true, Healthy: true, Detail: "original live inventory", InstalledVersion: "1.0", LatestVersion: "1.1", UpdateAvailable: true, Supported: true, UpdateSupported: true, UpdateKind: "module"}
			m := appcatalog.Manifest{ID: "sample-app", Version: "1.1", Delivery: appcatalog.Delivery{Provider: "panel-module", Target: "sample-app"}, Compatibility: appcatalog.Compatibility{OS: []string{"debian-12"}, Architectures: []string{"amd64"}}}
			check := registryPackageCheck{manifest: m}
			switch scenario {
			case "OS":
				check.manifest.Compatibility.OS = []string{"debian-13"}
			case "architecture":
				check.manifest.Compatibility.Architectures = []string{"arm64"}
			case "unverified":
				check.err = errors.New("SHA-256 mismatch")
			case "handler":
				check.manifest.RequiredPanelFeatures = []string{"future-handler-v1"}
			case "local-handler-missing":
				status.Supported, status.UpdateSupported = false, false
				status.CompatibilityDetail = "compiled handler unavailable"
			}
			applyRegistryPackageCheck(&status, check, "debian-12", "amd64")
			if !status.StateKnown || !status.Installed || !status.Healthy || status.InstalledVersion != "1.0" || status.Detail != "original live inventory" || !status.UpdateAvailable {
				t.Fatal("package availability erased real installed-state evidence", status)
			}
			if scenario == "supported" {
				if !status.PackageVerified || status.PackageState != "verified" || !status.Supported || !status.UpdateSupported {
					t.Fatal(status)
				}
			} else if scenario == "local-handler-missing" {
				if status.Supported || status.UpdateSupported || status.CompatibilityDetail != "compiled handler unavailable" {
					t.Fatal("broad manifest created a missing compiled handler", status)
				}
			} else {
				if status.Supported || status.UpdateSupported || !strings.HasPrefix(status.UpdateKind, "package-") || status.CompatibilityDetail == "" {
					t.Fatal("an action rejected by signed constraints remained available", status)
				}
				if scenario == "OS" && (!strings.Contains(status.CompatibilityDetail, "debian-12") || !strings.Contains(status.CompatibilityDetail, "debian-13")) {
					t.Fatal("signed OS restriction is not explained", status)
				}
				if status.PackageVerified != (scenario != "unverified") {
					t.Fatal("checksum verification confused with handler availability", status)
				}
			}
		})
	}
}

func registryInspectionFixture(t *testing.T, count int, serve func(http.ResponseWriter, *http.Request)) (*Server, appcatalog.Catalog) {
	t.Helper()
	host := httptest.NewServer(http.HandlerFunc(serve))
	t.Cleanup(host.Close)
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	client, err := appcatalog.New(host.URL, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), host.Client())
	if err != nil {
		t.Fatal(err)
	}
	catalog := appcatalog.Catalog{}
	for i := 0; i < count; i++ {
		id := fmt.Sprintf("sample-%02d", i)
		m := appcatalog.Manifest{SchemaVersion: 1, ID: id, Name: id, Category: "professional", Version: "1.0", Summary: "sample application package", Stage: "ready", Risk: "maintained", Delivery: appcatalog.Delivery{Provider: "panel-module", Target: id}, Capabilities: []string{"sample"}, Compatibility: appcatalog.Compatibility{OS: []string{"debian-12"}, Architectures: []string{"amd64"}}}
		raw, _ := json.Marshal(m)
		digest := sha256.Sum256(raw)
		catalog.Apps = append(catalog.Apps, appcatalog.CatalogItem{ID: id, Name: id, Category: m.Category, Version: m.Version, Summary: m.Summary, Stage: m.Stage, Risk: m.Risk, Provider: m.Delivery.Provider, Target: id, Capabilities: m.Capabilities, PackageURL: host.URL + "/dist/apps/" + id + "/1.0/manifest.json", SHA256: hex.EncodeToString(digest[:])})
	}
	return &Server{Config: Config{DataDir: t.TempDir()}, AppCatalog: client}, catalog
}

func TestRegistryPackageInspectionConcurrencyAndDeadlineAreBounded(t *testing.T) {
	var active, maximum, calls atomic.Int32
	startedRequests := make(chan struct{}, registryPackageWorkers)
	a, catalog := registryInspectionFixture(t, 11, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		n := active.Add(1)
		defer active.Add(-1)
		for old := maximum.Load(); n > old; old = maximum.Load() {
			if maximum.CompareAndSwap(old, n) {
				break
			}
		}
		startedRequests <- struct{}{}
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan []registryPackageCheck, 1)
	go func() { finished <- a.inspectRegistryPackages(ctx, catalog) }()
	for range registryPackageWorkers {
		select {
		case <-startedRequests:
		case <-time.After(2 * time.Second):
			t.Fatal("inspection workers did not start")
		}
	}
	cancel()
	var checks []registryPackageCheck
	select {
	case checks = <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("metadata workers escaped cancellation")
	}
	if maximum.Load() != registryPackageWorkers || calls.Load() != registryPackageWorkers {
		t.Fatal("unexpected unbounded or restarted inspections", maximum.Load(), calls.Load())
	}
	for i, check := range checks {
		if check.err == nil {
			t.Fatal("deadline left unchecked package available", i)
		}
	}
}

func TestRegistryPackageHTTPShowsSignedRestrictionsAndPreservesManagementAndJobs(t *testing.T) {
	s := testStore(t)
	accessUser(t, s, "allowed", "admin", []string{"runtimes", "security"})
	accessUser(t, s, "denied", "admin", []string{"files"})
	a, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing.sock"})
	if err != nil {
		t.Fatal(err)
	}
	var rootCalls, repoCalls, packageCalls atomic.Int32
	var offline atomic.Bool
	a.Executor = registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		rootCalls.Add(1)
		if r.Method != "GET" {
			t.Error("package inspection became a root mutation", r.Method, r.URL.Path)
		}
		switch r.URL.Path {
		case "/v1/software":
			io.WriteString(w, `[{"id":"nginx-waf","installed":true,"healthy":true,"version":"2.5.2","detail":"actual installed fixture"}]`)
		case "/v1/runtimes":
			io.WriteString(w, `{"installed":[]}`)
		case "/v1/docker/projects":
			io.WriteString(w, `{"projects":[]}`)
		default:
			t.Error("unexpected executor request", r.URL.Path)
			http.NotFound(w, r)
		}
	})
	onlyOS := "debian-13"
	if runtimecatalog.HostPlatform() == onlyOS {
		onlyOS = "debian-12"
	}
	m := appcatalog.Manifest{SchemaVersion: 1, ID: "nginx-waf", Name: "Nginx WAF", Category: "professional", Version: "2.5.2", Summary: "signed OS restriction fixture", Stage: "ready", Risk: "maintained", Delivery: appcatalog.Delivery{Provider: "panel-module", Target: "nginx-waf", ManageRoute: "security"}, Capabilities: []string{"site bound health"}, RequiredPanelFeatures: []string{appcatalog.WAFBoundHealthFeature}, Compatibility: appcatalog.Compatibility{OS: []string{onlyOS}, Architectures: []string{"amd64", "arm64"}}}
	manifest, _ := json.Marshal(m)
	digest := sha256.Sum256(manifest)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var bundle []byte
	repo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		repoCalls.Add(1)
		if offline.Load() && strings.HasPrefix(r.URL.Path, "/signatures/") {
			http.Error(w, "catalog unavailable", http.StatusServiceUnavailable)
			return
		}
		switch r.URL.Path {
		case "/signatures/catalog-v1.bundle.json":
			w.Write(bundle)
		case "/dist/apps/nginx-waf/2.5.2/manifest.json":
			packageCalls.Add(1)
			w.Write(manifest)
		default:
			http.NotFound(w, r)
		}
	}))
	defer repo.Close()
	item := appcatalog.CatalogItem{ID: m.ID, Name: m.Name, Category: m.Category, Version: m.Version, Summary: m.Summary, Stage: m.Stage, Risk: m.Risk, Provider: m.Delivery.Provider, Target: m.ID, ManageRoute: m.Delivery.ManageRoute, Capabilities: m.Capabilities, PackageURL: repo.URL + "/dist/apps/nginx-waf/2.5.2/manifest.json", SHA256: hex.EncodeToString(digest[:])}
	catalog, _ := json.Marshal(appcatalog.Catalog{SchemaVersion: 1, GeneratedAt: time.Now().UTC().Format(time.RFC3339), Apps: []appcatalog.CatalogItem{item}})
	bundle, _ = json.Marshal(map[string]string{"catalog": string(catalog), "signature": base64.StdEncoding.EncodeToString(ed25519.Sign(private, catalog))})
	der, _ := x509.MarshalPKIXPublicKey(public)
	a.AppCatalog, err = appcatalog.New(repo.URL, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), repo.Client())
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path, body, csrf string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", a.Config.Origin)
		r.Header.Set("X-CSRF-Token", csrf)
		r.Header.Set("Idempotency-Key", ID())
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	login := func(name string) (*http.Cookie, string) {
		w := request("POST", "/api/login", `{"username":"`+name+`","password":"access-test-password-long"}`, "", nil)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		var me map[string]string
		json.Unmarshal(w.Body.Bytes(), &me)
		return w.Result().Cookies()[0], me["csrf"]
	}
	if w := request("GET", "/api/app-registry", "", "", nil); w.Code != 401 || repoCalls.Load() != 0 || rootCalls.Load() != 0 {
		t.Fatal("anonymous registry read reached probes", w.Code)
	}
	denied, _ := login("denied")
	if w := request("GET", "/api/app-registry", "", "", denied); w.Code != 403 || repoCalls.Load() != 0 || rootCalls.Load() != 0 {
		t.Fatal("wrong menu reached probes", w.Code)
	}
	cookie, csrf := login("allowed")
	for range 2 {
		w := request("GET", "/api/app-registry", "", "", cookie)
		var page AppRegistryPage
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Status) != 1 {
			t.Fatal(w.Code, w.Body.String())
		}
		row := page.Status[0]
		if !row.Installed || !row.Healthy || row.InstalledVersion != "2.5.2" || !row.PackageVerified || row.Supported || row.UpdateSupported || row.PackageState != "incompatible" || !strings.Contains(row.CompatibilityDetail, onlyOS) {
			t.Fatal("signed OS restriction or live management state missing", row)
		}
	}
	catalogProbes := int32(1)
	if runtimecatalog.HostPlatform() != "" {
		catalogProbes++ // A missing host bundle precedes the global bundle.
	}
	if packageCalls.Load() != 1 || repoCalls.Load() != catalogProbes+1 {
		t.Fatal("immutable package metadata was fetched again", repoCalls.Load(), packageCalls.Load())
	}
	body, _ := json.Marshal(map[string]string{"expected_version": item.Version, "expected_sha256": item.SHA256})
	w := request("POST", "/api/app-registry/nginx-waf/install", string(body), csrf, cookie)
	if w.Code != 409 {
		t.Fatal("install bypassed existing action gate", w.Code, w.Body.String())
	}
	packageReads := packageCalls.Load()
	offline.Store(true)
	if w := request("POST", "/api/app-registry/nginx-waf/install", string(body), csrf, cookie); w.Code != 503 || packageCalls.Load() != packageReads {
		t.Fatal("a previous catalog authorized an installation after refresh failed", w.Code, w.Body.String())
	}
	for _, table := range []string{"runtime_jobs", "jobs", "app_registry_receipts", "app_registry_pending"} {
		var count int
		if err := s.DB.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 0 {
			t.Fatal("read or denied install created a job/receipt", table, count)
		}
	}
}
