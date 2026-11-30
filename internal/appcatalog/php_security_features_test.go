package appcatalog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPHPSecurityPackageAdmissionBindsBranchRevisionAndBothCapabilities(t *testing.T) {
	for _, branch := range []struct{ id, version string }{{"php-82", "8.2.35"}, {"php-83", "8.3.36"}, {"php-84", "8.4.27"}, {"php-85", "8.5.12"}} {
		for _, revision := range []string{"compat1", "compat2"} {
			valid := Manifest{ID: branch.id, Version: branch.version + "-" + revision,
				Delivery:              Delivery{Provider: "runtime", Target: "php-" + branch.version, ManageRoute: "runtimes"},
				RequiredPanelFeatures: []string{PHPSecurity20261021Feature}}
			if revision == "compat2" {
				valid.RequiredPanelFeatures = append(valid.RequiredPanelFeatures, PHPBoundedNativeBuildFeature)
			}
			if err := validatePanelRequirements(valid, func(string) bool { return true }); err != nil {
				t.Fatal(branch, revision, err)
			}
			for _, available := range []func(string) bool{nil, func(string) bool { return false }} {
				if err := validatePanelRequirements(valid, available); err == nil || !strings.Contains(err.Error(), "请先升级面板") {
					t.Fatal("unaccepted native recipe advertised as an installable package", branch, revision, err)
				}
			}
			if err := validatePanelRequirements(valid, panelFeatureAvailable); (err == nil) != (runtime.GOOS == "linux") {
				t.Fatal("compiled PHP handler availability differs from the programme platform", branch, revision, err)
			}
			for _, scenario := range []string{"missing", "duplicate", "extra", "foreign-id", "foreign-target-without-feature", "old-label", "future-patch", "future-revision", "provider", "route", "target", "other-branch", "bounded-only", "security-only"} {
				if scenario == "security-only" && revision == "compat1" {
					continue
				}
				t.Run(branch.id+"/"+revision+"/"+scenario, func(t *testing.T) {
					m := valid
					m.RequiredPanelFeatures = append([]string{}, valid.RequiredPanelFeatures...)
					switch scenario {
					case "missing":
						m.RequiredPanelFeatures = nil
					case "duplicate":
						m.RequiredPanelFeatures = append(m.RequiredPanelFeatures, PHPSecurity20261021Feature)
					case "extra":
						m.RequiredPanelFeatures = append(m.RequiredPanelFeatures, WAFBoundHealthFeature)
					case "foreign-id":
						m.ID = "other"
					case "foreign-target-without-feature":
						m.ID, m.Version, m.RequiredPanelFeatures = "other", "1.0.0", nil
					case "old-label":
						m.Version = "1.0.0"
					case "future-patch":
						m.Version = "8.5.99-compat2"
					case "future-revision":
						m.Version = branch.version + "-compat3"
					case "provider":
						m.Delivery.Provider = "panel-module"
					case "route":
						m.Delivery.ManageRoute = "sites"
					case "target":
						m.Delivery.Target = "php-8.5.10"
					case "other-branch":
						m.ID = "php-81"
					case "bounded-only":
						m.RequiredPanelFeatures = []string{PHPBoundedNativeBuildFeature}
					case "security-only":
						m.RequiredPanelFeatures = []string{PHPSecurity20261021Feature}
					}
					if err := validatePanelRequirements(m, func(string) bool { return true }); err == nil {
						t.Fatal("unrelated source or package borrowed compiled authority", scenario)
					}
				})
			}
			if revision == "compat2" {
				if err := validatePanelRequirements(valid, func(f string) bool { return f == PHPSecurity20261021Feature }); err == nil || !strings.Contains(err.Error(), PHPBoundedNativeBuildFeature) {
					t.Fatal("old security-only handler accepted the bounded-build revision", err)
				}
				valid.RequiredPanelFeatures[0], valid.RequiredPanelFeatures[1] = valid.RequiredPanelFeatures[1], valid.RequiredPanelFeatures[0]
				if err := validatePanelRequirements(valid, func(string) bool { return true }); err != nil {
					t.Fatal("set order changed authority", err)
				}
			}
		}
	}
}

func TestPHPNewPackageFullBytesCannotBypassUnacceptedNativeCapability(t *testing.T) {
	for _, scenario := range []string{"correct-checksum-disabled-handler", "changed-requirements-wrong-checksum", "missing-requirements-correct-checksum"} {
		t.Run(scenario, func(t *testing.T) {
			m := Manifest{SchemaVersion: 1, ID: "php-85", Name: "PHP 8.5", Category: "deployment", Version: "8.5.12-compat2", Summary: "Exact fixed PHP source with bounded build admission", Stage: "ready", Risk: "maintained",
				Delivery: Delivery{Provider: "runtime", Target: "php-8.5.12", ManageRoute: "runtimes"}, Capabilities: []string{"install"},
				RequiredPanelFeatures: []string{PHPSecurity20261021Feature, PHPBoundedNativeBuildFeature}}
			original, _ := json.Marshal(m)
			digest := sha256.Sum256(original)
			if scenario != "correct-checksum-disabled-handler" {
				m.RequiredPanelFeatures = nil
			}
			raw, _ := json.Marshal(m)
			if scenario == "missing-requirements-correct-checksum" {
				digest = sha256.Sum256(raw)
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(raw) }))
			defer server.Close()
			client, err := New(server.URL, []byte(defaultPublicKey), server.Client())
			if err != nil {
				t.Fatal(err)
			}
			item := CatalogItem{ID: m.ID, Name: m.Name, Category: m.Category, Version: m.Version, Summary: m.Summary, Stage: m.Stage, Risk: m.Risk,
				Provider: m.Delivery.Provider, Target: m.Delivery.Target, ManageRoute: m.Delivery.ManageRoute, Capabilities: m.Capabilities,
				PackageURL: server.URL + "/dist/apps/" + m.ID + "/" + m.Version + "/manifest.json", SHA256: hex.EncodeToString(digest[:])}
			if _, err = client.FetchManifest(context.Background(), item, filepath.Join(t.TempDir(), "packages")); scenario == "correct-checksum-disabled-handler" && runtime.GOOS == "linux" {
				if err != nil {
					t.Fatal("exact fixed package rejected by the compiled Linux handlers", err)
				}
			} else if err == nil {
				t.Fatal("invalid package or unsupported programme platform was admitted")
			} else if scenario == "changed-requirements-wrong-checksum" && !strings.Contains(err.Error(), "SHA-256") {
				t.Fatal("checksum verification was bypassed", err)
			} else if scenario == "correct-checksum-disabled-handler" && !strings.Contains(err.Error(), PHPSecurity20261021Feature) {
				t.Fatal("fixed package did not reach the unavailable handler gate", err)
			}
		})
	}
}

func TestPHPSecurityAdmissionPreservesHistoricalSourcePackages(t *testing.T) {
	for _, branch := range []struct{ id, version string }{{"php-82", "8.2.33"}, {"php-83", "8.3.33"}, {"php-84", "8.4.25"}, {"php-85", "8.5.10"}} {
		for _, suffix := range []string{"", "-compat1"} {
			m := Manifest{ID: branch.id, Version: branch.version + suffix, Delivery: Delivery{Provider: "runtime", Target: "php-" + branch.version, ManageRoute: "runtimes"}}
			if err := validatePanelRequirements(m, nil); err != nil {
				t.Fatal("historical fixed identity changed", branch, err)
			}
			m.RequiredPanelFeatures = []string{PHPBoundedNativeBuildFeature}
			if err := validatePanelRequirements(m, func(string) bool { return true }); err == nil {
				t.Fatal("historical source was silently promoted to the new build recipe")
			}
		}
	}
}

func TestPHPSecurityNovemberRequiresExactNewSourceHandler(t *testing.T) {
	for _, branch := range []struct{ id, version string }{
		{"php-82", "8.2.36"}, {"php-83", "8.3.37"},
		{"php-84", "8.4.28"}, {"php-85", "8.5.13"},
	} {
		t.Run(branch.id, func(t *testing.T) {
			valid := Manifest{
				ID: branch.id, Version: branch.version + "-compat1",
				Delivery:              Delivery{Provider: "runtime", Target: "php-" + branch.version, ManageRoute: "runtimes"},
				RequiredPanelFeatures: []string{PHPSecurity20261119Feature},
			}
			available := func(feature string) bool { return feature == PHPSecurity20261119Feature }
			if err := validatePanelRequirements(valid, available); err != nil {
				t.Fatal(err)
			}
			compiled := CheckPanelRequirements(valid)
			ready := (branch.id == "php-84" || branch.id == "php-85") && runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")
			if ready && compiled != nil {
				t.Fatal("the native-verified PHP build must be available", compiled)
			}
			if !ready && (compiled == nil || !strings.Contains(compiled.Error(), PHPSecurity20261119Feature)) {
				t.Fatal("the new rebuild handler must await native validation", compiled)
			}
			for _, mutate := range []func(*Manifest){
				func(m *Manifest) { m.ID = "php-81" },
				func(m *Manifest) { m.Delivery.Target = "php-8.4.27" },
				func(m *Manifest) { m.Version = branch.version + "-compat2" },
				func(m *Manifest) { m.RequiredPanelFeatures = nil },
				func(m *Manifest) { m.RequiredPanelFeatures = []string{PHPSecurity20261021Feature} },
				func(m *Manifest) { m.Delivery.ManageRoute = "sites" },
			} {
				invalid := valid
				mutate(&invalid)
				if err := validatePanelRequirements(invalid, available); err == nil {
					t.Fatal("invalid package accepted", invalid)
				}
			}
		})
	}
}
