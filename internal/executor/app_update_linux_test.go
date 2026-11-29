//go:build linux

package executor

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestAppUpdatePreservesSettingsBaselineHistoryAndInstallTime(t *testing.T) {
	svc, _, _ := appReliabilityFixture(t)
	id := "files-sync"
	path := filepath.Join(svc.moduleDir(id), "installed.json")
	before := map[string]any{"id": id, "version": "1.0", "settings": map[string]any{"interval": float64(600), "excludes": []any{"private"}, "custom_state": "keep"}, "installed_at": "2026-01-01T00:00:00Z"}
	if err := moduleWrite(path, before); err != nil {
		t.Fatal(err)
	}
	preserved := map[string]string{
		"baseline.json": "user-data", "sync-state.json": "user-data",
		"history.json": "[]", "last-report.json": `{"time":"2026-01-01T00:00:00Z","action":"sync","result":{"retained":true}}`,
	}
	for file, contents := range preserved {
		if err := os.WriteFile(filepath.Join(svc.moduleDir(id), file), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := svc.updateSoftware(context.Background(), id, "99.0.0", func(string) {}); err == nil {
		t.Fatal("missing implementation allowed")
	}
	if err := svc.updateSoftware(context.Background(), id, "1.1.0", func(string) {}); err != nil {
		t.Fatal(err)
	}
	var after map[string]any
	if err := moduleRead(path, &after); err != nil {
		t.Fatal(err)
	}
	if after["version"] != "1.1.0" || after["updated_at"] == "" || after["installed_at"] != before["installed_at"] || !reflect.DeepEqual(after["settings"], before["settings"]) {
		t.Fatal("update erased application state", after)
	}
	for file, contents := range preserved {
		b, err := os.ReadFile(filepath.Join(svc.moduleDir(id), file))
		if err != nil || string(b) != contents {
			t.Fatal("update altered history/baseline", file, err)
		}
	}
	if err := svc.updateSoftware(context.Background(), id, "1.0", func(string) {}); err == nil {
		t.Fatal("downgrade allowed")
	}
	if err := svc.updateSoftware(context.Background(), "task-manager", "1.1.0", func(string) {}); err == nil {
		t.Fatal("uninstalled module marked updated")
	}
}
