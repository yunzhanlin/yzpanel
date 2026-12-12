//go:build linux

package executor

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"local/panel/internal/core"
	"local/panel/internal/loadbalancestream"
)

func TestLoadBalanceStreamStatusPrivateRecordsCannotAdoptHostInstallation(t *testing.T) {
	for _, systemRoot := range []string{"/", t.TempDir()} {
		for _, raw := range []string{
			`{"id":"load-balance","version":"1.9.0","installation_id":"0123456789abcdef0123456789abcdef","settings":{}}`,
			`{"id":"load-balance","version":"1.9.0","settings":{}}`,
			`{"id":"load-balance","version":"1.9.0","installation_id":"0123456789abcdef0123456789abcdef","id":"load-balance"}`,
			`{"id":"load-balance","version":"99.0.0","installation_id":"0123456789abcdef0123456789abcdef"}`,
		} {
			calls := 0
			s := New(Config{SystemRoot: systemRoot, SecurityDir: filepath.Join(t.TempDir(), "security"),
				Run: func(context.Context, string, ...string) (string, error) {
					calls++
					return "", errors.New("external effects forbidden in private status fixture")
				}})
			path := filepath.Join(s.moduleDir("load-balance"), "installed.json")
			if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, handled := s.loadBalanceStreamAppStatus(context.Background()); handled {
				t.Fatal("private configured root reached the fixed native host status reader")
			}
			ctx := context.Background()
			inventory := s.softwareInventoryStatus(ctx, "load-balance")
			if !inventory.StateUnknown || inventory.Installed || inventory.Healthy || inventory.HealthPending || inventory.InstallationID != "" {
				t.Fatal("inventory accepted a copy of the native installation", inventory)
			}
			status := s.appModuleStatus(ctx, "load-balance")
			if !status.StateUnknown || status.Installed || status.Healthy || status.Version != "" || status.InstallationID != "" || s.moduleInstalled("load-balance") || s.moduleActionInstalled(ctx, "load-balance") {
				t.Fatal("copied native version/epoch became an installation", status)
			}
			if _, err := s.moduleHistory("load-balance", core.AppModuleInput{}); err == nil {
				t.Fatal("a copied native version gained access to legacy history")
			}
			for _, action := range []string{"install", "configure", "uninstall"} {
				if err := s.appModuleLifecycle(context.Background(), "load-balance", action, nil, func(string) {}); err == nil {
					t.Fatal("native status weakened legacy lifecycle refusal", action)
				}
			}
			after, err := os.Lstat(path)
			actual, readErr := os.ReadFile(path)
			if err != nil || readErr != nil || !geoStoreStableInfo(before, after) || string(actual) != raw || calls != 0 {
				t.Fatal("status/refusal mutated the fixture or executed a command")
			}
		}
	}
}

func TestLoadBalanceStreamStatusPreservesGenericLegacyAndAbsence(t *testing.T) {
	s := New(Config{SecurityDir: filepath.Join(t.TempDir(), "security")})
	path := filepath.Join(s.moduleDir("load-balance"), "installed.json")
	for _, version := range []string{"", "1.6.0", "1.8.5"} {
		value := map[string]any{"id": "load-balance", "settings": map[string]any{}, "installed_at": core.Now()}
		if version != "" {
			value["version"] = version
		}
		if err := moduleWrite(path, value); err != nil {
			t.Fatal(err)
		}
		if _, handled := s.loadBalanceStreamAppStatus(context.Background()); handled {
			t.Fatal("legacy record was reinterpreted as a native installation")
		}
		status := s.appModuleStatus(context.Background(), "load-balance")
		want := version
		if want == "" {
			want = "1.0"
		}
		if status.StateUnknown || !status.Installed || status.Version != want || status.InstallationID != "" || !s.moduleActionInstalled(context.Background(), "load-balance") {
			t.Fatal("legacy known installation/version changed", status)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	status := s.appModuleStatus(context.Background(), "load-balance")
	if status.StateUnknown || status.Installed || status.Healthy || status.Version != "" {
		t.Fatal("known legacy absence changed", status)
	}
}

func TestLoadBalanceStreamAppHealthRequiresRestoringOnlyRetainedEntries(t *testing.T) {
	removed := loadbalancestream.Entry{Removed: true}
	retained := loadbalancestream.Entry{}
	for _, tc := range []struct {
		name    string
		state   string
		entries []loadbalancestream.Entry
		healthy bool
	}{
		{"cold boot with only removed entries", "cold-boot-ready", []loadbalancestream.Entry{removed, removed}, true},
		{"cold boot with one retained entry", "cold-boot-ready", []loadbalancestream.Entry{removed, retained}, false},
		{"unverified state with only removed entries", "degraded", []loadbalancestream.Entry{removed}, false},
		{"busy workspace", "busy-or-unknown", nil, false},
		{"verified empty installation", "empty", nil, true},
		{"verified running configuration", "running", []loadbalancestream.Entry{retained}, true},
		{"verified stopped configuration", "stopped", []loadbalancestream.Entry{removed}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := core.LoadBalanceStreamWorkspace{State: tc.state, Entries: tc.entries}
			if got := streamWorkspaceAppHealthy(w); got != tc.healthy {
				t.Errorf("health for %s = %v, want %v", tc.state, got, tc.healthy)
			}
		})
	}
}
