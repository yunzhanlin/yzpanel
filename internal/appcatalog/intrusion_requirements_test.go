package appcatalog

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"runtime"
	"strings"
	"testing"
)

//go:embed testdata/intrusion-published-1.1.0.json
var intrusionPublishedManifest []byte

func TestIntrusionOriginalPublishedManifestBindsPublicIDToInternalTarget(t *testing.T) {
	// Original checksum-bound manifest from the installed verified catalog
	// cache, not a hand-written response or a compatibility expansion.
	raw := intrusionPublishedManifest
	digest := sha256.Sum256(raw)
	if hex.EncodeToString(digest[:]) != "63df83f7a31237cfdf810d3374b379032f609d9c97b2c77eaa5fde174b31a112" {
		t.Fatal("original published manifest changed")
	}
	var manifest Manifest
	if json.Unmarshal(raw, &manifest) != nil || manifest.ID != "anti-intrusion" || manifest.Delivery.Target != "intrusion-prevention" {
		t.Fatal("published identity not preserved")
	}
	if err := validatePanelRequirements(manifest, func(feature string) bool { return feature == IntrusionJournalFeature }); err != nil {
		t.Fatal("published public ID rejected despite declared handler", err)
	}
	err := CheckPanelRequirements(manifest)
	if runtime.GOOS == "linux" {
		if err != nil {
			t.Fatal("compiled Linux handler rejected its exact published identity", err)
		}
	} else if err == nil || !strings.Contains(err.Error(), "面板处理器不支持 "+IntrusionJournalFeature) {
		t.Fatal("unsupported programme platform admitted the native package", err)
	}
}

func TestIntrusionSignedRequirementCannotAuthorizeForeignOrAliasedHandlers(t *testing.T) {
	manifest := func() Manifest {
		return Manifest{ID: "anti-intrusion", Version: "1.1.0", Delivery: Delivery{Provider: "panel-module", Target: "intrusion-prevention", ManageRoute: "security"}, RequiredPanelFeatures: []string{IntrusionJournalFeature}}
	}
	available := func(s string) bool { return s == IntrusionJournalFeature }
	if err := validatePanelRequirements(manifest(), available); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		edit func(*Manifest)
	}{
		{"missing", func(m *Manifest) { m.RequiredPanelFeatures = nil }},
		{"duplicate", func(m *Manifest) { m.RequiredPanelFeatures = append(m.RequiredPanelFeatures, IntrusionJournalFeature) }},
		{"alias", func(m *Manifest) { m.Version = "1.1.0-dev" }},
		{"future", func(m *Manifest) { m.Version = "1.2.0" }},
		{"future-missing", func(m *Manifest) { m.Version = "1.2.0"; m.RequiredPanelFeatures = nil }},
		{"internal-id-alias", func(m *Manifest) { m.ID = "intrusion-prevention" }},
		{"foreign-app", func(m *Manifest) { m.ID = "sample-app"; m.Delivery.Target = m.ID }},
		{"foreign-target", func(m *Manifest) { m.Delivery.Target = "nginx-waf" }},
		{"foreign-route", func(m *Manifest) { m.Delivery.ManageRoute = "files" }},
		{"foreign-provider", func(m *Manifest) { m.Delivery.Provider = "runtime" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := manifest()
			tc.edit(&m)
			if validatePanelRequirements(m, available) == nil {
				t.Fatal("signed requirement escaped fixed app contract")
			}
		})
	}
	if validatePanelRequirements(manifest(), func(string) bool { return false }) == nil {
		t.Fatal("unavailable handler accepted")
	}
}
