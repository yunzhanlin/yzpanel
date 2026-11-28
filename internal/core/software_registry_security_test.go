package core

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"local/panel/internal/appcatalog"
	"local/panel/internal/runtimecatalog"
)

func signedWAFRegistryFixture(t *testing.T) (*appcatalog.Client, appcatalog.CatalogItem) {
	t.Helper()
	manifest := appcatalog.Manifest{
		SchemaVersion: 1, ID: "nginx-waf", Name: "Nginx WAF", Category: "professional", Version: WAFVersion,
		Summary: "Shared rules with a version-bound Nginx handler", Stage: "ready", Risk: "maintained",
		Delivery:              appcatalog.Delivery{Provider: "panel-module", Target: "nginx-waf", ManageRoute: "security"},
		Compatibility:         appcatalog.Compatibility{OS: []string{"debian-12"}, Architectures: []string{"amd64"}},
		Capabilities:          []string{"Shared rules and per-site policies"},
		RequiredPanelFeatures: []string{appcatalog.WAFSharedRulesFeature},
		Health:                appcatalog.Health{Probe: "panel-api", Target: "/api/software/nginx-waf/config"},
		Uninstall:             appcatalog.Uninstall{PreserveData: true, ReferenceCheck: true},
	}
	raw, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	path := "/dist/apps/nginx-waf/" + WAFVersion + "/manifest.json"
	var bundle []byte
	repo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/signatures/catalog-v1.bundle.json":
			w.Write(bundle)
		case path:
			w.Write(raw)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(repo.Close)
	item := appcatalog.CatalogItem{ID: manifest.ID, Name: manifest.Name, Category: manifest.Category, Version: manifest.Version,
		Summary: manifest.Summary, Stage: manifest.Stage, Risk: manifest.Risk, Provider: manifest.Delivery.Provider,
		Target: manifest.Delivery.Target, ManageRoute: manifest.Delivery.ManageRoute, Capabilities: manifest.Capabilities,
		PackageURL: repo.URL + path, SHA256: Hash(string(raw))}
	catalog, err := json.Marshal(appcatalog.Catalog{SchemaVersion: 1, GeneratedAt: time.Now().UTC().Format(time.RFC3339), Apps: []appcatalog.CatalogItem{item}})
	if err != nil {
		t.Fatal(err)
	}
	bundle, err = json.Marshal(map[string]string{"catalog": string(catalog), "signature": base64.StdEncoding.EncodeToString(ed25519.Sign(private, catalog))})
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	client, err := appcatalog.New(repo.URL, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), repo.Client())
	if err != nil {
		t.Fatal(err)
	}
	return client, item
}

func TestSignedWAFRegistryInstallsWithAtomicPackageBinding(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || runtimecatalog.HostPlatform() != "debian-12" {
		t.Skip("checks the exact Debian 12 signed application compatibility")
	}
	s := testStore(t)
	accessUser(t, s, "signed-waf", "admin", []string{"runtimes", "security"})
	accessUser(t, s, "signed-waf-second", "admin", []string{"runtimes", "security"})
	a, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing.sock"})
	if err != nil {
		t.Fatal(err)
	}
	client, item := signedWAFRegistryFixture(t)
	a.AppCatalog = client
	var dispatches atomic.Int32
	a.Executor = registryTestExecutor(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/software":
			io.WriteString(w, `[]`)
		case "/v1/runtimes":
			io.WriteString(w, `{"installed":[]}`)
		case "/v1/docker/projects":
			io.WriteString(w, `{"projects":[]}`)
		case "/v1/software/nginx-waf/install":
			var body softwareActionPayload
			if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&body) != nil || body.Version != item.Version || body.Package != nil {
				t.Error("Root dispatch did not carry only the exact checked install version", body)
			}
			if dispatches.Add(1) == 2 {
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				conn.Close()
				return
			}
			io.WriteString(w, `{"status":"installed","steps":[]}`)
		default:
			t.Error("unexpected executor request", r.Method, r.URL.Path)
			http.NotFound(w, r)
		}
	})
	var cookie *http.Cookie
	var csrf string
	request := func(method, path, body, key string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", a.Config.Origin)
		r.Header.Set("X-CSRF-Token", csrf)
		r.Header.Set("Idempotency-Key", key)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w
	}
	w := request("POST", "/api/login", `{"username":"signed-waf","password":"access-test-password-long"}`, "")
	var session map[string]string
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &session) != nil || len(w.Result().Cookies()) == 0 {
		t.Fatal("cannot log in to real Core handler", w.Code, w.Body.String())
	}
	cookie, csrf = w.Result().Cookies()[0], session["csrf"]
	w = request("GET", "/api/app-registry", "", "")
	var page AppRegistryPage
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Status) != 1 ||
		!page.Status[0].Supported || !page.Status[0].PackageVerified {
		t.Fatal("signed WAF was not verified for Debian 12", w.Code, w.Body.String())
	}

	post := func(digest, key string) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(map[string]string{"expected_version": item.Version, "expected_sha256": digest})
		return request("POST", "/api/app-registry/nginx-waf/install", string(raw), key)
	}
	count := func(table string) int {
		t.Helper()
		var n int
		if err := s.DB.QueryRow("SELECT count(*) FROM " + table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if w = post(strings.Repeat("0", 64), "wrong-digest"); w.Code != 409 {
		t.Fatal("wrong digest was admitted", w.Code, w.Body.String())
	}
	if _, err = s.DB.Exec(`CREATE TRIGGER refuse_binding BEFORE INSERT ON app_registry_pending BEGIN SELECT RAISE(ABORT,'binding fixture'); END`); err != nil {
		t.Fatal(err)
	}
	if w = post(item.SHA256, "atomic-install"); w.Code != 409 || count("runtime_jobs") != 0 || count("app_registry_pending") != 0 {
		t.Fatal("an aborted binding leaked an executable job", w.Code, w.Body.String())
	}
	if _, err = s.DB.Exec(`DROP TRIGGER refuse_binding`); err != nil {
		t.Fatal(err)
	}
	w = post(item.SHA256, "atomic-install")
	var queued map[string]string
	if w.Code != 202 || json.Unmarshal(w.Body.Bytes(), &queued) != nil || !ValidID(queued["job_id"]) {
		t.Fatal("valid signature did not queue WAF", w.Code, w.Body.String())
	}
	id := queued["job_id"]
	if err = matchRegistryJob(s.DB, item, item.Target, id); err != nil {
		t.Fatal(err)
	}
	if w = post(item.SHA256, "atomic-install"); w.Code != 202 || count("runtime_jobs") != 1 || count("app_registry_pending") != 1 ||
		!strings.Contains(w.Body.String(), id) {
		t.Fatal("same signature did not observe the same job", w.Code, w.Body.String())
	}
	other := item
	other.SHA256 = strings.Repeat("e", 64)
	if _, err = s.queueSignedSecurityAction(other, "install", nil, "atomic-install", "signed-waf", signedSecurityRequest{}); err == nil {
		t.Fatal("another package digest reused the same operation")
	}
	j, err := s.nextRuntimeControlJob()
	if err != nil || j.ID != id {
		t.Fatal("cannot claim exact software job", j, err)
	}
	runRuntimeJob(context.Background(), s, a.Executor, j)
	if err = a.reconcileRegistryReceipts(context.Background()); err != nil {
		t.Fatal(err)
	}
	receipts, err := s.registryReceipts()
	if err != nil || receipts["nginx-waf:nginx-waf"].SHA256 != item.SHA256 || count("app_registry_pending") != 0 {
		t.Fatal("wrong successful package receipt", receipts, err)
	}

	if w = post(item.SHA256, "lost-root-reply"); w.Code != 202 {
		t.Fatal("cannot enqueue controlled lost response", w.Code, w.Body.String())
	}
	j, err = s.nextRuntimeControlJob()
	if err != nil {
		t.Fatal(err)
	}
	runRuntimeJob(context.Background(), s, a.Executor, j)
	var state string
	if err = s.DB.QueryRow(`SELECT state FROM runtime_jobs WHERE id=?`, j.ID).Scan(&state); err != nil ||
		state != "needs_attention" || dispatches.Load() != 2 {
		t.Fatal("lost Root reply did not remain uncertain", state, err, dispatches.Load())
	}
	if err = a.reconcileRegistryReceipts(context.Background()); err != nil || count("app_registry_pending") != 1 {
		t.Fatal("lost response discarded original binding", err)
	}
	lostID := j.ID
	var catalogRequests atomic.Int32
	a.AppCatalog.HTTP = &http.Client{Transport: scheduleRoundTripFunc(func(r *http.Request) (*http.Response, error) {
		catalogRequests.Add(1)
		return nil, io.ErrUnexpectedEOF
	})}
	auditCount := count("audit_logs")
	if w = post(item.SHA256, "atomic-install"); w.Code != 202 || !strings.Contains(w.Body.String(), id) {
		t.Fatal("original successful job was lost with the catalog", w.Code, w.Body.String())
	}
	if w = post(item.SHA256, "lost-root-reply"); w.Code != 202 || !strings.Contains(w.Body.String(), lostID) {
		t.Fatal("unknown original job was lost with the catalog", w.Code, w.Body.String())
	}
	if w = post(strings.Repeat("0", 64), "atomic-install"); w.Code != 409 {
		t.Fatal("another package digest observed the original", w.Code)
	}
	for path, body := range map[string]string{
		"/api/app-registry/nginx-waf/install":      `{"expected_version":"` + item.Version + `","expected_sha256":"` + item.SHA256 + `","settings":{"profile":"strict"}}`,
		"/api/app-registry/anti-intrusion/install": `{"expected_version":"` + item.Version + `","expected_sha256":"` + item.SHA256 + `"}`,
		"/api/app-registry/nginx-waf/update":       `{"expected_version":"` + item.Version + `","expected_sha256":"` + item.SHA256 + `"}`,
	} {
		if w = request("POST", path, body, "atomic-install"); w.Code != 409 {
			t.Fatal("different request observed an original job", path, w.Code, w.Body.String())
		}
	}
	originalCSRF := csrf
	csrf = "wrong"
	if w = post(item.SHA256, "atomic-install"); w.Code != 403 {
		t.Fatal("original receipt skipped CSRF", w.Code)
	}
	csrf = originalCSRF
	if catalogRequests.Load() != 0 || count("runtime_jobs") != 2 || count("app_registry_pending") != 1 ||
		count("audit_logs") != auditCount || dispatches.Load() != 2 {
		t.Fatal("original lookup contacted the catalog or changed persisted jobs")
	}
	w = request("POST", "/api/login", `{"username":"signed-waf-second","password":"access-test-password-long"}`, "")
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &session) != nil || len(w.Result().Cookies()) == 0 {
		t.Fatal("cannot log in second administrator", w.Code, w.Body.String())
	}
	cookie, csrf = w.Result().Cookies()[0], session["csrf"]
	if w = post(item.SHA256, "atomic-install"); w.Code != 409 || catalogRequests.Load() != 0 {
		t.Fatal("different administrator observed an original job", w.Code, w.Body.String())
	}
}

func TestSignedSecurityRecoveryAndSharedWAFRetryRetainPackage(t *testing.T) {
	s := testStore(t)
	item := appcatalog.CatalogItem{ID: "nginx-waf", Provider: "panel-module", Target: "nginx-waf", Version: WAFVersion, SHA256: strings.Repeat("a", 64)}
	id, err := s.queueSignedSecurityAction(item, "install", nil, "interrupted-signed-install", "admin", signedSecurityRequest{})
	if err != nil {
		t.Fatal(err)
	}
	j, err := s.nextRuntimeControlJob()
	if err != nil || j.ID != id {
		t.Fatal(j, err)
	}
	if err = s.Recover(); err != nil {
		t.Fatal(err)
	}
	var state string
	if err = s.DB.QueryRow(`SELECT state FROM runtime_jobs WHERE id=?`, id).Scan(&state); err != nil || state != "needs_attention" {
		t.Fatal("Core recovery automatically requeued unknown install", state, err)
	}

	update, err := s.queueSignedSecurityAction(item, "update", nil, "signed-shared-waf", "admin", signedSecurityRequest{})
	if err != nil {
		t.Fatal(err)
	}
	j, err = s.nextRuntimeControlJob()
	if err != nil || j.ID != update || !sameSharedWAFQueueIntent(j.Payload) {
		t.Fatal(j, err)
	}
	before, err := readNativeInstallAttempt(j.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.FinishRuntime(j, "original attempt failed", nil); err != nil {
		t.Fatal(err)
	}
	a := &Server{Store: s}
	if err = a.reconcileRegistryReceipts(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err = s.RetryRuntime(update, "admin"); err != nil {
		t.Fatal(err)
	}
	retry, err := s.nextRuntimeControlJob()
	if err != nil || retry.ID != update || !sameSharedWAFQueueIntent(retry.Payload) {
		t.Fatal(retry, err)
	}
	after, err := readNativeInstallAttempt(retry.Payload)
	if err != nil || after.ID == before.ID || !after.Retry {
		t.Fatal("explicit retry lost the original job or new attempt", before, after, err)
	}
	if err = matchRegistryJob(s.DB, item, item.Target, update); err != nil {
		t.Fatal("explicit retry did not restore the same signed binding", err)
	}
}

func TestSignedSecurityUpdateReturnsOriginalWithoutCatalog(t *testing.T) {
	s := testStore(t)
	admin := accessUser(t, s, "signed-update", "admin", []string{"runtimes", "security"})
	item := appcatalog.CatalogItem{ID: "nginx-waf", Provider: "panel-module", Target: "nginx-waf", Version: WAFVersion, SHA256: strings.Repeat("b", 64)}
	in := registryUpdateRequest{ExpectedVersion: item.Version, ExpectedSHA256: item.SHA256}
	job, err := s.queueSignedSecurityAction(item, "update", nil, "signed-update-original", admin.Username, registrySecurityRequest(admin, in))
	if err != nil {
		t.Fatal(err)
	}
	running, err := s.nextRuntimeControlJob()
	if err != nil || running.ID != job {
		t.Fatal(running, err)
	}
	if err = s.FinishRuntime(running, "", nil); err != nil {
		t.Fatal(err)
	}
	server, err := NewServer(s, Config{DataDir: t.TempDir(), WebDir: t.TempDir(), Origin: "http://127.0.0.1:19100", Socket: "/missing.sock"})
	if err != nil {
		t.Fatal(err)
	}
	server.AppCatalog = nil
	request := func(path, body, csrf string, cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", server.Config.Origin)
		req.Header.Set("X-CSRF-Token", csrf)
		req.Header.Set("Idempotency-Key", "signed-update-original")
		if cookie != nil {
			req.AddCookie(cookie)
		}
		res := httptest.NewRecorder()
		server.ServeHTTP(res, req)
		return res
	}
	login := request("/api/login", `{"username":"signed-update","password":"access-test-password-long"}`, "", nil)
	var session map[string]string
	if login.Code != 200 || json.Unmarshal(login.Body.Bytes(), &session) != nil || len(login.Result().Cookies()) == 0 {
		t.Fatal(login.Code, login.Body.String())
	}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	res := request("/api/app-registry/nginx-waf/update", string(raw), session["csrf"], login.Result().Cookies()[0])
	if res.Code != 202 || !strings.Contains(res.Body.String(), job) {
		t.Fatal("original update required a fresh catalog or became executable again", res.Code, res.Body.String())
	}
	var state string
	if err = s.DB.QueryRow(`SELECT state FROM runtime_jobs WHERE id=?`, job).Scan(&state); err != nil || state != "succeeded" {
		t.Fatal("original successful update state changed", state, err)
	}
}
