package appcatalog

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPlatformCatalogKeepsGlobalVersionAndRejectsDowngrade(t *testing.T) {
	debian12 := CatalogScope{Platform: "debian-12", Architecture: "amd64"}
	debian13 := CatalogScope{Platform: "debian-13", Architecture: "amd64"}
	arm := CatalogScope{Platform: "debian-12", Architecture: "arm64"}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	type response struct {
		path string
		body []byte
		code int
	}
	responses := make(chan response, 1)
	repo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == debian13.bundlePath() || r.URL.Path == arm.bundlePath() {
			http.NotFound(w, r)
			return
		}
		select {
		case response := <-responses:
			if response.path != r.URL.Path || r.URL.Query().Get("check") == "" {
				t.Errorf("unexpected repository request %s", r.URL)
			}
			w.WriteHeader(response.code)
			_, _ = w.Write(response.body)
		default:
			t.Errorf("unexpected repository request %s", r.URL)
			http.NotFound(w, r)
		}
	}))
	defer repo.Close()
	client, err := New(repo.URL, key, repo.Client())
	if err != nil {
		t.Fatal(err)
	}
	const globalPath = "/signatures/catalog-v1.bundle.json"
	bundle := func(scope *CatalogScope, version, digest, generated string, badSignature bool) []byte {
		t.Helper()
		app := CatalogItem{ID: "nginx-waf", Name: "Nginx WAF", Category: "professional", Version: version,
			Summary: "Nginx request protection", Stage: "ready", Risk: "maintained",
			Provider: "panel-module", Target: "nginx-waf", ManageRoute: "security",
			Capabilities: []string{"request protection"}, SHA256: strings.Repeat(digest, 64),
			PackageURL: repo.URL + "/dist/apps/nginx-waf/" + version + "/manifest.json"}
		raw, err := json.Marshal(Catalog{SchemaVersion: 1, GeneratedAt: generated, Scope: scope, Apps: []CatalogItem{app}})
		if err != nil {
			t.Fatal(err)
		}
		signature := ed25519.Sign(private, raw)
		if badSignature {
			signature[0] ^= 1
		}
		result, err := json.Marshal(catalogBundle{Catalog: string(raw), Signature: base64.StdEncoding.EncodeToString(signature)})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	enqueue := func(path string, body []byte, code int) {
		responses <- response{path: path, body: body, code: code}
	}
	cache := t.TempDir()
	ctx := context.Background()
	const oldTime = "2026-11-13T08:00:00Z"
	const newTime = "2026-11-14T08:00:00Z"
	global := bundle(nil, "2.5.2", "1", oldTime, false)
	scoped := bundle(&debian12, "2.6.0", "2", newTime, false)
	check := func(scope CatalogScope, age time.Duration, version string, platformScoped, stale bool) {
		t.Helper()
		catalog, info, err := client.LoadCatalogForHost(ctx, cache, age, scope)
		item, ok := Find(catalog, "nginx-waf")
		if err != nil || !ok || item.Version != version || (catalog.Scope != nil) != platformScoped || info.Stale != stale {
			t.Fatalf("unexpected catalog for %v: %+v %+v %v", scope, catalog, info, err)
		}
	}
	enqueue(globalPath, global, 200)
	if _, _, err := client.LoadCatalog(ctx, cache, 0); err != nil {
		t.Fatal(err)
	}
	enqueue(debian12.bundlePath(), bundle(&debian12, "2.5.1", "3", newTime, false), 200)
	check(debian12, 0, "2.5.2", false, true)
	enqueue(debian12.bundlePath(), scoped, 200)
	check(debian12, 0, "2.6.0", true, false)
	check(debian12, time.Hour, "2.6.0", true, false)
	enqueue(globalPath, global, 200)
	check(debian13, 0, "2.5.2", false, false)
	enqueue(globalPath, global, 200)
	check(arm, 0, "2.5.2", false, false)

	for _, invalid := range []struct {
		body []byte
		code int
	}{
		{nil, 404},
		{nil, 503},
		{global, 200},
		{bundle(&debian13, "2.6.0", "2", newTime, false), 200},
		{bundle(&arm, "2.6.0", "2", newTime, false), 200},
		{bundle(&debian12, "2.6.0", "2", newTime, true), 200},
		{bundle(&debian12, "2.6.0", "3", newTime, false), 200},
		{bundle(&debian12, "2.6.0", "2", oldTime, false), 200},
		{bundle(&debian12, "2.5.2", "1", newTime, false), 200},
	} {
		enqueue(debian12.bundlePath(), invalid.body, invalid.code)
		check(debian12, 0, "2.6.0", true, true)
	}

	enqueue(debian12.bundlePath(), global, 200)
	if _, _, err := client.LoadCatalogForHost(ctx, t.TempDir(), 0, debian12); err == nil {
		t.Fatal("scope-less data at the host path authorized a fresh installation")
	}
	enqueue(globalPath, scoped, 200)
	if _, _, err := client.LoadCatalog(ctx, t.TempDir(), 0); err == nil {
		t.Fatal("a host catalog was accepted as the global catalog")
	}
	if _, _, err := client.LoadCatalogForHost(ctx, cache, 0, CatalogScope{Platform: "../debian-12", Architecture: "amd64"}); err == nil {
		t.Fatal("invalid host catalog path was accepted")
	}
}
