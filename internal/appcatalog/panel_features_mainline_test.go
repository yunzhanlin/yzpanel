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
	"runtime"
	"strings"
	"testing"
)

func hardeningFeatureManifest() Manifest {
	return Manifest{SchemaVersion: 1, ID: "system-hardening", Name: "System hardening", Category: "professional", Version: "1.1.0", Summary: "reversible baseline", Stage: "ready", Risk: "privileged",
		Delivery:     Delivery{Provider: "panel-module", Target: "system-hardening", ManageRoute: "security"},
		Capabilities: []string{"reversible baseline"}, RequiredPanelFeatures: []string{HardeningJournalFeature}}
}

func TestPanelFeatureRequirementsBindCompiledHandlerToExactApplication(t *testing.T) {
	known := func(s string) bool { return s == HardeningJournalFeature }
	for _, tc := range []struct {
		name string
		edit func(*Manifest)
	}{
		{"missing", func(m *Manifest) { m.RequiredPanelFeatures = nil }},
		{"duplicate", func(m *Manifest) { m.RequiredPanelFeatures = append(m.RequiredPanelFeatures, HardeningJournalFeature) }},
		{"future", func(m *Manifest) { m.Version = "1.2.0" }},
		{"version-alias", func(m *Manifest) { m.Version = "1.1.0-dev" }},
		{"foreign-app", func(m *Manifest) { m.ID, m.Delivery.Target = "intrusion-prevention", "intrusion-prevention" }},
		{"foreign-target", func(m *Manifest) { m.Delivery.Target = "nginx-waf" }},
		{"foreign-provider", func(m *Manifest) { m.Delivery.Provider = "runtime" }},
		{"unknown", func(m *Manifest) {
			m.ID, m.Delivery.Target = "sample-app", "sample-app"
			m.RequiredPanelFeatures = []string{"future-handler-v1"}
		}},
		{"invalid-name", func(m *Manifest) { m.RequiredPanelFeatures = []string{"../handler"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := hardeningFeatureManifest()
			tc.edit(&m)
			if err := validatePanelRequirements(m, known); err == nil {
				t.Fatal("unimplemented handler authority accepted")
			}
		})
	}
	m := hardeningFeatureManifest()
	if err := validatePanelRequirements(m, known); err != nil {
		t.Fatal(err)
	}
	if err := validatePanelRequirements(m, func(string) bool { return false }); err == nil {
		t.Fatal("unavailable compiled handler accepted")
	}
	if err := validatePanelRequirements(m, nil); err == nil {
		t.Fatal("missing handler registry accepted")
	}
	m.Version, m.RequiredPanelFeatures = "1.0", nil
	if err := validatePanelRequirements(m, nil); err != nil {
		t.Fatal("legacy manifest changed", err)
	}
	if panelFeatureAvailable(HardeningJournalFeature) != (runtime.GOOS == "linux") || panelFeatureAvailable("future-handler-v1") {
		t.Fatal("feature availability exceeds compiled handler")
	}
}

func TestFetchManifestChecksRequirementsBeforeWritingVerifiedCache(t *testing.T) {
	for _, scenario := range []string{"supported", "unknown", "missing", "checksum-mismatch"} {
		t.Run(scenario, func(t *testing.T) {
			m := hardeningFeatureManifest()
			if scenario == "unknown" {
				m.RequiredPanelFeatures = []string{"future-handler-v1"}
			}
			if scenario == "missing" {
				m.RequiredPanelFeatures = nil
			}
			raw, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(raw)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(raw) }))
			defer server.Close()
			client, err := New(server.URL, []byte(defaultPublicKey), server.Client())
			if err != nil {
				t.Fatal(err)
			}
			item := CatalogItem{ID: m.ID, Name: m.Name, Category: m.Category, Version: m.Version, Summary: m.Summary, Stage: m.Stage, Risk: m.Risk, Provider: m.Delivery.Provider, Target: m.Delivery.Target, ManageRoute: m.Delivery.ManageRoute, Capabilities: m.Capabilities, PackageURL: server.URL + "/dist/apps/system-hardening/1.1.0/manifest.json", SHA256: hex.EncodeToString(digest[:])}
			if scenario == "checksum-mismatch" {
				item.SHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
			}
			cache := filepath.Join(t.TempDir(), "packages")
			_, err = client.FetchManifest(context.Background(), item, cache)
			wantSuccess := scenario == "supported" && runtime.GOOS == "linux"
			if (err == nil) != wantSuccess {
				t.Fatalf("success=%v, want=%v, err=%v", err == nil, wantSuccess, err)
			}
			if !wantSuccess {
				wantReason := "处理器"
				if scenario == "checksum-mismatch" {
					wantReason = "SHA-256"
				}
				if err == nil || !strings.Contains(err.Error(), wantReason) {
					t.Fatalf("rejection bypassed requirement/checksum gate: %v", err)
				}
			}
			path := filepath.Join(cache, m.ID, m.Version, "manifest.json")
			if wantSuccess {
				stored, err := os.ReadFile(path)
				if err != nil || string(stored) != string(raw) {
					t.Fatal("verified manifest not preserved", err)
				}
			} else if _, err := os.Lstat(path); !os.IsNotExist(err) {
				t.Fatal("rejected manifest entered install cache", err)
			}
		})
	}
}
