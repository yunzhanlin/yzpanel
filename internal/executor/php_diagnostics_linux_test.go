//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

func TestPHPPoolDiagnosticsNativeBinding(t *testing.T) {
	if os.Geteuid() != 0 || os.Getenv("PANEL_QA_PHP_DIAGNOSTICS") != "1" {
		t.Skip("requires owned AMD64 fixture for the root-only PHP binding")
	}
	t.Setenv("TMPDIR", "/run")
	config := core.DefaultPHPSettings()
	config.ProcessManager = "dynamic"
	site := core.Site{ID: core.ID(), PHPVersionID: "php-8.4.27"}
	site.Settings.PHP = &config
	id := core.PHPInstanceID(site)
	state, unit := "active", poolUnit(site)
	commands, journals := 0, 0
	group := poolControlGroup(site)
	s := testService(t, func(ctx context.Context, binary string, args ...string) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		commands++
		switch {
		case binary == "/usr/bin/systemctl" && len(args) == 3 && args[0] == "show" && args[1] == unit:
			return fmt.Sprintf("Id=%s\nLoadState=loaded\nActiveState=%s\nSubState=running\nControlGroup=%s\nTasksCurrent=0\nMemoryCurrent=2048\nCPUUsageNSec=18446744073709551615\n", unit, state, group), nil
		case binary == "/usr/bin/journalctl" && len(args) == 5 && args[0] == "--unit="+unit:
			journals++
			return "service fixture log", nil
		default:
			t.Fatal("unexpected native command", binary, args)
			return "", nil
		}
	})
	path := s.systemPath(phpConfigRoot + "/bindings")
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(path, site.ID+".json")
	binding, _ := json.Marshal(site)
	if err := os.WriteFile(file, binding, 0600); err != nil {
		t.Fatal(err)
	}
	report, err := s.samplePHPPool(t.Context(), id, true, true, false)
	if err != nil || report.State != "running" || report.SiteID != site.ID || report.ReleaseID != site.PHPVersionID ||
		report.Metrics.Tasks == nil || *report.Metrics.Tasks != 0 || report.Metrics.MemoryBytes == nil || *report.Metrics.MemoryBytes != 2048 ||
		report.Metrics.CPUNanoseconds != nil || report.Journal != "service fixture log" || journals != 1 {
		t.Fatalf("invalid live sample %#v %v", report, err)
	}
	if report, err := s.samplePHPPool(t.Context(), id, false, true, false); err != nil ||
		report.Journal != "" || report.JournalState != "restricted" || journals != 1 || report.SlowLogState != "disabled" {
		t.Fatal("slow-only request read the service journal or lost the slow log state", report, err)
	}
	if report, err := s.samplePHPPool(t.Context(), id, true, false, false); err != nil ||
		report.Journal != "service fixture log" || journals != 2 || report.SlowLogState != "restricted" {
		t.Fatal("journal-only request unexpectedly read the slow log", report, err)
	}
	configDir := s.systemPath(phpConfigRoot + "/" + id)
	if err := os.MkdirAll(configDir, 0700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(configDir, "fpm.conf")
	configText := phpPoolConfiguration(site, filepath.Join(s.Config.SitesDir, site.ID))
	if err := os.WriteFile(configPath, []byte(configText), 0640); err != nil {
		t.Fatal(err)
	}
	if report, err := s.samplePHPPool(t.Context(), id, false, false, true); err != nil ||
		report.FPMConfig != configText || report.FPMConfigState != "ready" || journals != 2 {
		t.Fatal("expected exactly the checked configuration and no journal read", report.FPMConfigState, err)
	}
	if err := os.WriteFile(configPath, []byte(configText+"; external setting\n"), 0640); err != nil {
		t.Fatal(err)
	}
	if report, err := s.samplePHPPool(t.Context(), id, false, false, true); err != nil ||
		report.FPMConfig != "" || report.FPMConfigState != "differs" {
		t.Fatal("foreign configuration content was treated as managed", report.FPMConfigState, err)
	}
	if err := os.Rename(configPath, configPath+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(configPath+".original", configPath); err != nil {
		t.Fatal(err)
	}
	if report, err := s.samplePHPPool(t.Context(), id, false, false, true); err != nil ||
		report.FPMConfig != "" || report.FPMConfigState != "unavailable" {
		t.Fatal("linked configuration was used", report.FPMConfigState, err)
	}
	group = "/unexpected"
	if report, err := s.samplePHPPool(t.Context(), id, false, false, false); err != nil || report.State != "unknown" || report.Metrics.MemoryBytes != nil || journals != 2 {
		t.Fatal("mismatched service was treated as the managed pool", report, err)
	}
	group, state = poolControlGroup(site), "inactive"
	if report, err := s.samplePHPPool(t.Context(), id, false, false, false); err != nil || report.State != "stopped" || report.Metrics.Tasks != nil || journals != 2 {
		t.Fatal("stopped state carried running counters", report, err)
	}
	before := commands
	if _, err := s.samplePHPPool(t.Context(), strings.Replace(id, "8.4.27", "8.3.28", 1), true, true, false); err == nil || commands != before {
		t.Fatal("misbound instance reached systemd")
	}
	if err := os.Rename(file, file+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(file+".original", file); err != nil {
		t.Fatal(err)
	}
	if _, err := s.samplePHPPool(t.Context(), id, true, true, false); err == nil || commands != before {
		t.Fatal("symlink binding reached systemd")
	}
}

func TestPHPPoolDiagnosticsReadsExistingLivePool(t *testing.T) {
	instance := os.Getenv("PANEL_QA_PHP_LIVE_POOL")
	if instance == "" || os.Geteuid() != 0 {
		t.Skip("requires an explicitly selected installed PHP-FPM fixture")
	}
	service := testService(t, RunCommand)
	service.Config.SystemRoot = "/"
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	report, err := service.samplePHPPool(ctx, instance, true, true, false)
	if err != nil || report.InstanceID != instance || report.State != "running" || report.JournalState != "ready" {
		t.Fatalf("PHP-FPM live pool read failed: state=%q journal_state=%q error=%v", report.State, report.JournalState, err)
	}
	if report.Metrics.Tasks == nil || *report.Metrics.Tasks == 0 || report.Metrics.MemoryBytes == nil || *report.Metrics.MemoryBytes == 0 {
		t.Fatal("live PHP-FPM service did not report actual task and memory counters")
	}
	t.Log("real active PHP-FPM unit, nonzero task and memory counters, readable journal")
}
