//go:build linux

package executor

import (
	"context"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"testing"
)

func TestAnalyticsComparisonUnversionedInstallRetainsPreviousCapability(t *testing.T) {
	s, _ := sharedNginxWriterFixture(t, false)
	// Establish the real managed log format and loaded-worker readiness probe.
	// Bare agent text is not a valid installed Nginx configuration.
	if err := s.enableAnalyticsLogs(t.Context()); err != nil {
		t.Fatal(err)
	}
	s.Config.Run = func(context.Context, string, ...string) (string, error) {
		t.Fatal("verified existing log format must not be rewritten or reloaded")
		return "", nil
	}
	const id = "website-analytics"
	if err := s.appModuleLifecycle(t.Context(), id, "install", nil, func(string) {}); err != nil {
		t.Fatal(err)
	}
	record, err := s.moduleInstalledRecord(id)
	if err != nil || record["version"] != core.AnalyticsQueryContextAppVersion {
		t.Fatalf("legacy installation advanced to a signed-only capability: %v, %v", record, err)
	}
	path := filepath.Join(s.moduleDir(id), "installed.json")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.appModuleLifecycle(t.Context(), id, "install", nil, func(string) {}); err == nil {
		t.Fatal("reinstalling the application overwrote its verified record")
	}
	current, err := os.ReadFile(path)
	if err != nil || string(current) != string(original) {
		t.Fatal("original installation record was changed", err)
	}
}
