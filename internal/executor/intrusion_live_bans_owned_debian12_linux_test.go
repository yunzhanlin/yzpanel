//go:build linux

package executor

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Explicitly owned original-host observation. There is no PID adapter, SET,
// package installation, action reload, service restart or authentication probe.
func TestOwnedM486Debian12LiveBanReadOnly(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M486_LIVE_BANS") != "debian12-original-host-readonly" {
		t.Skip("explicitly owned Debian12 original-host read-only acceptance only")
	}
	host, err := os.Hostname()
	boot, bootErr := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || bootErr != nil || host != "lima-panel-legacy664-m410-debian12" || strings.TrimSpace(string(boot)) != "1bf54ad4-e0de-4942-aa06-a231a8e0c3ac" || os.Geteuid() != 0 {
		t.Fatal("owned original-host identity not verified")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	s := New(Config{})
	run, inspect := s.Config.Run, s.Config.Inspect
	runCalls, inspectionCalls := 0, 0
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		allowed := name == "/usr/bin/systemctl" && slices.Equal(args, []string{"show", "fail2ban.service", "--property=MainPID,ActiveState"}) ||
			name == "/usr/bin/python3" && len(args) == 5 && slices.Equal(args[:4], []string{"-I", "-B", "-c", intrusionReadOnlyBatchScript})
		if !allowed {
			t.Fatal("unexpected original-host command", name)
		}
		runCalls++
		return run(ctx, name, args...)
	}
	s.Config.Inspect = func(ctx context.Context, name string, args ...string) (string, error) {
		if name != "/usr/bin/python3" || len(args) != 6 || !slices.Equal(args[:4], []string{"-I", "-B", "-c", intrusionReadOnlyBatchScript}) || args[5] != "ban-timing" {
			t.Fatal("unexpected original-host inspection", name)
		}
		inspectionCalls++
		return inspect(ctx, name, args...)
	}
	raw, err := s.Config.Run(ctx, "/usr/bin/systemctl", "show", "fail2ban.service", "--property=MainPID,ActiveState")
	if err != nil {
		t.Fatal("original service identity unavailable", err)
	}
	pid, err := intrusionFail2banProcess(raw)
	if err != nil {
		t.Fatal(err)
	}
	session := s.intrusionReadOnlySession(ctx)
	start, err := session("/usr/bin/fail2ban-client", "get", "sshd", "process-start")
	if err != nil {
		t.Fatal("original bounded batch unavailable", err)
	}
	start = strings.TrimSuffix(start, "\n")
	before, err := session("/usr/bin/fail2ban-client", "get", "sshd", "banip")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := s.readIntrusionLiveBans(ctx, pid, start)
	if err != nil || rows == nil || inspectionCalls != 1 {
		t.Fatal("original process timing observation not completed", err, inspectionCalls)
	}
	after, err := session("/usr/bin/fail2ban-client", "get", "sshd", "banip")
	if err != nil || before != after {
		t.Fatal("live address set changed during read-only observation", err)
	}
	addresses := strings.Fields(before)
	if len(rows) != len(addresses) {
		t.Fatal("timing and independent batch address scopes differ")
	}
	for _, row := range rows {
		if !slices.Contains(addresses, row.Address.String()) {
			t.Fatal("timing observed an address outside original batch")
		}
	}
	end, err := s.Config.Run(ctx, "/usr/bin/systemctl", "show", "fail2ban.service", "--property=MainPID,ActiveState")
	if err != nil || end != raw {
		t.Fatal("original service process changed", err)
	}
	encoded, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	proof := map[string]any{"passed": true, "actual_daemon": true, "PID": pid, "process_start": start, "ban_count": len(rows), "observed_rows_SHA256": fmt.Sprintf("%x", sha256.Sum256(encoded)), "run_calls": runCalls, "inspection_calls": inspectionCalls, "normal_installed_acceptance": false}
	encoded, _ = json.Marshal(proof)
	t.Log("actual original-host live-ban read:", string(encoded))
}

// A different, newly owned fixture exercises nonempty real wire replies after
// real SSH failures. It never replays the completed backend-transition fixture.
func TestOwnedM486Debian12PrivateLiveTiming(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M486_LIVE_TIMING") != "debian12-private-live-timing-readonly" {
		t.Skip("explicit private Debian12 live-timing observation only")
	}
	base := "/var/lib/panel-m399-qa/m486-native-live-timing-v1"
	host, hostErr := os.Hostname()
	boot, bootErr := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if hostErr != nil || bootErr != nil || host != "lima-panel-cleanup-m399-debian12" || strings.TrimSpace(string(boot)) != "85bf00d0-f2cb-4233-aa9b-4a0438efec02" || os.Geteuid() != 0 || os.Getenv("PANEL_OWNED_M486_BASE") != base {
		t.Fatal("private source identity not verified")
	}
	for _, ns := range []string{"net", "pid", "mnt"} {
		current, err := os.Readlink("/proc/self/ns/" + ns)
		if err != nil || current == os.Getenv("PANEL_OWNED_M486_HOST_"+strings.ToUpper(ns)) || os.Getenv("PANEL_OWNED_M486_HOST_"+strings.ToUpper(ns)) == "" {
			t.Fatal("private namespace not independently bound", ns)
		}
	}
	pid, start := os.Getenv("PANEL_OWNED_M486_F2B_PID"), os.Getenv("PANEL_OWNED_M486_F2B_START")
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	s := New(Config{})
	s.Config.Run = func(context.Context, string, ...string) (string, error) {
		t.Fatal("live timing attempted an ordinary command or service adapter")
		return "", nil
	}
	inspect := s.Config.Inspect
	calls := 0
	s.Config.Inspect = func(ctx context.Context, name string, args ...string) (string, error) {
		if name != "/usr/bin/python3" || !slices.Equal(args, []string{"-I", "-B", "-c", intrusionReadOnlyBatchScript, pid, "ban-timing"}) {
			t.Fatal("nonfixed private live timing inspection")
		}
		calls++
		return inspect(ctx, name, args...)
	}
	rows, err := s.readIntrusionLiveBans(ctx, pid, start)
	expected := os.Getenv("PANEL_OWNED_M486_TIMING_EXPECTED")
	if err != nil || len(rows) != 1 || rows[0].Address.String() != "127.0.0.3" || rows[0].Duration != 600 || rows[0].Address.String()+" \t"+rows[0].StartLabel+" + 600 = "+rows[0].EndLabel != expected || calls != 1 {
		t.Fatal("actual primitive wire did not preserve original nonempty timing", err, calls)
	}
	// A different expected process lifetime is rejected after the real socket
	// handshake; it cannot become an accepted observation of the old process.
	if _, err := s.readIntrusionLiveBans(ctx, pid, start+"0"); err == nil || calls != 2 {
		t.Fatal("different expected process lifetime was accepted", err, calls)
	}
	encoded, _ := json.Marshal(rows)
	proof := map[string]any{"passed": true, "actual_daemon": true, "PID": pid, "process_start": start, "ban_count": len(rows), "observed_rows_SHA256": fmt.Sprintf("%x", sha256.Sum256(encoded)), "inspection_calls": calls, "wrong_expected_lifetime_rejected": true, "no_PID_adapter": true, "normal_installed_acceptance": false}
	encoded, err = json.MarshalIndent(proof, "", "  ")
	if err != nil || os.WriteFile(filepath.Join(base, "native-go-result.json"), append(encoded, '\n'), 0600) != nil {
		t.Fatal("private live timing receipt incomplete", err)
	}
}
