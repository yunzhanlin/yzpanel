package appcatalog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManifestInspectionCacheIsDigestBoundAndCannotAuthorizeInstallation(t *testing.T) {
	client, item, server := testRepository(t, "ready")
	defer server.Close()
	if _, _, _, err := client.FetchCatalog(context.Background()); err != nil {
		t.Fatal(err)
	}
	cache := t.TempDir()
	if _, err := client.InspectManifest(context.Background(), item, cache); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(cache, item.ID, item.Version, item.SHA256+".json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	server.Close()
	if m, err := client.InspectManifest(context.Background(), item, cache); err != nil || m.Compatibility.OS[0] != "debian-12" {
		t.Fatal("an authenticated immutable inspection should work offline", m, err)
	}
	if _, err := client.FetchManifest(context.Background(), item, cache); err == nil {
		t.Fatal("inspection cache granted installation authority without a fresh package fetch")
	}
	changed := item
	changed.SHA256 = strings.Repeat("0", 64)
	if _, err := client.InspectManifest(context.Background(), changed, cache); err == nil {
		t.Fatal("old inspection satisfied a changed signed digest")
	}
	if err = os.WriteFile(path, append(raw, ' '), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := client.InspectManifest(context.Background(), item, cache); err == nil {
		t.Fatal("tampered cached metadata was trusted")
	}
	changed = item
	changed.PackageURL = "https://example.invalid/manifest.json"
	if _, err := client.InspectManifest(context.Background(), changed, cache); err == nil {
		t.Fatal("inspection accepted an arbitrary package URL")
	}
}

func TestManifestInspectionReportsUnsupportedRequirementsWithoutEnteringInstallCache(t *testing.T) {
	m := Manifest{SchemaVersion: 1, ID: "sample-app", Name: "Sample App", Category: "professional", Version: "1.0", Summary: "sample future handler", Stage: "ready", Risk: "maintained", Delivery: Delivery{Provider: "panel-module", Target: "sample-app"}, Capabilities: []string{"sample"}, RequiredPanelFeatures: []string{"future-handler-v1"}, Compatibility: Compatibility{OS: []string{"debian-13"}, Architectures: []string{"arm64"}}}
	raw, _ := json.Marshal(m)
	digest := sha256.Sum256(raw)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(raw) }))
	defer server.Close()
	client, err := New(server.URL, []byte(defaultPublicKey), server.Client())
	if err != nil {
		t.Fatal(err)
	}
	item := CatalogItem{ID: m.ID, Name: m.Name, Category: m.Category, Version: m.Version, Summary: m.Summary, Stage: m.Stage, Risk: m.Risk, Provider: m.Delivery.Provider, Target: m.ID, Capabilities: m.Capabilities, PackageURL: server.URL + "/dist/apps/sample-app/1.0/manifest.json", SHA256: hex.EncodeToString(digest[:])}
	cache := t.TempDir()
	inspected, err := client.InspectManifest(context.Background(), item, filepath.Join(cache, "inspection"))
	if err != nil || inspected.RequiredPanelFeatures[0] != "future-handler-v1" || inspected.Compatibility.OS[0] != "debian-13" {
		t.Fatal("inspection hid checksum-authenticated constraints", inspected, err)
	}
	if err = CheckPanelRequirements(inspected); err == nil {
		t.Fatal("inspection invented compiled support")
	}
	if _, err = client.FetchManifest(context.Background(), item, filepath.Join(cache, "packages")); err == nil {
		t.Fatal("unsupported inspection crossed the action gate")
	}
	if _, err = os.Stat(filepath.Join(cache, "packages", item.ID, item.Version, "manifest.json")); !os.IsNotExist(err) {
		t.Fatal("unsupported manifest entered install cache", err)
	}
	item.SHA256 = strings.Repeat("0", 64)
	if _, err = client.InspectManifest(context.Background(), item, filepath.Join(cache, "inspection")); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatal("inspection skipped the digest gate", err)
	}
}

func TestManifestInspectionCachesUnknownSchemaWithoutAcceptingIt(t *testing.T) {
	client, item, server := testRepository(t, "ready")
	defer server.Close()
	m, raw, err := client.fetchManifest(context.Background(), item)
	if err != nil || m.ID != item.ID {
		t.Fatal(err)
	}
	var future map[string]any
	if err = json.Unmarshal(raw, &future); err != nil {
		t.Fatal(err)
	}
	future["future_delivery_channel"] = map[string]any{"id": "future-v1"}
	raw, _ = json.Marshal(future)
	server.Close()
	newHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(raw) }))
	defer newHost.Close()
	client.BaseURL, client.HTTP = newHost.URL, newHost.Client()
	item.PackageURL = newHost.URL + "/dist/apps/sample-app/1.0/manifest.json"
	digest := sha256.Sum256(raw)
	item.SHA256 = hex.EncodeToString(digest[:])
	cache := t.TempDir()
	if _, err = client.InspectManifest(context.Background(), item, cache); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatal("future schema was silently ignored", err)
	}
	newHost.Close()
	if _, err = client.InspectManifest(context.Background(), item, cache); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatal("immutable unsupported schema caused another network fetch", err)
	}
	if _, err = client.FetchManifest(context.Background(), item, cache); err == nil {
		t.Fatal("unsupported inspection authorized installation")
	}
}
