//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"local/panel/internal/core"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func TestHardeningStatusCollectsCompleteSortedReadonlyValues(t *testing.T) {
	for _, profile := range []string{"baseline", "strict"} {
		t.Run(profile, func(t *testing.T) {
			s, _ := hardeningTestService(t)
			values := hardeningValues(profile)
			keys := hardeningKeys(values)
			calls := []string{}
			s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
				if name != "/usr/sbin/sysctl" || len(args) != 2 || args[0] != "-n" {
					t.Fatalf("read-only status attempted a mutation: %s %v", name, args)
				}
				if _, ok := ctx.Deadline(); !ok {
					t.Fatal("unbounded status read")
				}
				calls = append(calls, args[1])
				return values[args[1]] + "\n", nil
			}
			if status := s.softwareStatus(context.Background(), "system-hardening"); status.Installed || status.HardeningChecks != nil || len(calls) != 0 {
				t.Fatal("uninstalled software invented a saved baseline", status, calls)
			}
			manifest := softwareManifest{ID: "system-hardening", Version: "1.0", Settings: map[string]any{"profile": profile}, Previous: map[string]string{"private_original": "must-not-leave-installation-record"}}
			if err := s.writeSoftwareManifest(manifest); err != nil {
				t.Fatal(err)
			}
			path := s.softwareManifestPath(manifest.ID)
			before, _ := os.ReadFile(path)
			beforeInfo, _ := os.Stat(path)
			status := s.softwareStatus(context.Background(), manifest.ID)
			if !status.Installed || !status.Enabled || !status.Healthy || status.HardeningChecks == nil || status.HardeningChecks.CheckedAt == "" || status.HardeningChecks.Profile != profile {
				t.Fatalf("healthy installed profile lost: %+v", status)
			}
			want := 13
			if profile == "strict" {
				want = 15
			}
			if len(status.HardeningChecks.Items) != want || !reflect.DeepEqual(calls, keys) {
				t.Fatalf("allowlist was incomplete or unstable: %v", calls)
			}
			for i, row := range status.HardeningChecks.Items {
				if row.Key != keys[i] || row.Expected != values[row.Key] || row.Actual == nil || *row.Actual != row.Expected || row.State != "match" {
					t.Fatalf("actual value lost, including valid zero: %+v", row)
				}
			}
			public, err := json.Marshal(status)
			if err != nil || bytes.Contains(public, []byte("private_original")) || bytes.Contains(public, []byte("must-not-leave-installation-record")) {
				t.Fatal("installation originals leaked into public checks")
			}
			after, _ := os.ReadFile(path)
			afterInfo, _ := os.Stat(path)
			if !bytes.Equal(before, after) || !os.SameFile(beforeInfo, afterInfo) || beforeInfo.Mode() != afterInfo.Mode() || !beforeInfo.ModTime().Equal(afterInfo.ModTime()) {
				t.Fatal("status read changed installation evidence")
			}
		})
	}
}

func TestHardeningStatusKeepsMismatchReadFailureAndUnknownSeparate(t *testing.T) {
	s, _ := hardeningTestService(t)
	values := hardeningValues("strict")
	keys := hardeningKeys(values)
	calls := []string{}
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name != "/usr/sbin/sysctl" || len(args) != 2 || args[0] != "-n" {
			t.Fatal("status may only read managed sysctls", name, args)
		}
		key := args[1]
		calls = append(calls, key)
		switch key {
		case keys[0]:
			return "7", nil
		case keys[1]:
			return values[key], errors.New("private command output must not become public")
		case keys[2]:
			return "", nil
		case keys[3]:
			return "4294967296", nil
		case keys[4]:
			return "sensitive unexpected output", nil
		default:
			return values[key], nil
		}
	}
	if err := s.writeSoftwareManifest(softwareManifest{ID: "system-hardening", Version: "1.0", Settings: map[string]any{"profile": "strict"}}); err != nil {
		t.Fatal(err)
	}
	status := s.softwareStatus(context.Background(), "system-hardening")
	if status.Healthy || len(calls) != len(keys) || status.HardeningChecks == nil {
		t.Fatal("status stopped at the first failure or claimed success", status, calls)
	}
	rows := status.HardeningChecks.Items
	for i, state := range []string{"mismatch", "read_error", "unknown", "unknown", "unknown"} {
		if rows[i].State != state || (i > 0 && rows[i].Actual != nil) {
			t.Fatalf("unverified value became a known value: %+v", rows[i])
		}
	}
	if *rows[0].Actual != "7" || rows[len(rows)-1].State != "match" {
		t.Fatal("complete sample did not retain actual mismatch and final healthy value")
	}
}

func TestHardeningStatusCancellationAndInvalidProfileNeverGuess(t *testing.T) {
	s, _ := hardeningTestService(t)
	calls := 0
	s.Config.Run = func(context.Context, string, ...string) (string, error) {
		calls++
		t.Fatal("cancelled or invalid profile must not execute a command")
		return "", nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	checks := s.inspectHardening(ctx, "baseline")
	if len(checks.Items) != 13 || checks.CheckedAt == "" {
		t.Fatal("cancelled sample omitted managed rows", checks)
	}
	for _, row := range checks.Items {
		if row.State != "unknown" || row.Actual != nil {
			t.Fatal("cancelled sample claimed a current value", row)
		}
	}
	for _, profile := range []string{"", "future", "strict\nsecret"} {
		checks = s.inspectHardening(context.Background(), profile)
		if checks.Profile != "" || len(checks.Items) != 0 || checks.Detail == "" || checks.CheckedAt == "" {
			t.Fatal("invalid profile silently became baseline", checks)
		}
	}
	if calls != 0 {
		t.Fatal("unexpected command", calls)
	}
}

func TestHardeningStatusCancellationDuringReadKeepsCompletedValues(t *testing.T) {
	s, _ := hardeningTestService(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	keys := hardeningKeys(hardeningValues("baseline"))
	calls := 0
	s.Config.Run = func(_ context.Context, name string, args ...string) (string, error) {
		if name != "/usr/sbin/sysctl" || len(args) != 2 || args[0] != "-n" || args[1] != keys[0] {
			t.Fatal("cancelled status continued commands", name, args)
		}
		calls++
		cancel()
		return hardeningValues("baseline")[keys[0]], nil
	}
	checks := s.inspectHardening(ctx, "baseline")
	if calls != 1 || len(checks.Items) != 13 || checks.Items[0].State != "match" || checks.Items[0].Actual == nil {
		t.Fatal("completed reading was lost or more commands ran", calls, checks)
	}
	for _, row := range checks.Items[1:] {
		if row.State != "unknown" || row.Actual != nil {
			t.Fatal("unread cancelled parameter became a value", row)
		}
	}
}

func TestHardeningStatusRecoveryProtectionStillOverridesMatchingValues(t *testing.T) {
	s, _ := hardeningTestService(t)
	values := hardeningValues("baseline")
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		if name != "/usr/sbin/sysctl" || len(args) != 2 || args[0] != "-n" {
			t.Fatal("status unexpectedly mutated system", name, args)
		}
		return values[args[1]], nil
	}
	if err := s.writeSoftwareManifest(softwareManifest{ID: "system-hardening", Version: "1.0", Settings: map[string]any{"profile": "baseline"}}); err != nil {
		t.Fatal(err)
	}
	status := s.softwareStatus(context.Background(), "system-hardening")
	if !status.Healthy || status.HardeningChecks == nil {
		t.Fatal("matching fixture invalid", status)
	}
	applySecurityRecoveryStatus(&status, core.SecurityRecoveryPage{State: "pending", Blocked: true, Detail: "待恢复"})
	if status.Healthy || status.Recovery == nil || !status.Recovery.Blocked || !slices.ContainsFunc(status.HardeningChecks.Items, func(row core.HardeningCheck) bool { return row.State == "match" && row.Actual != nil }) {
		t.Fatal("matching rows bypassed recovery protection", status)
	}
	status = s.softwareStatus(context.Background(), "intrusion-prevention")
	if status.HardeningChecks != nil {
		t.Fatal("unrelated software was given hardening rows")
	}
}

func TestHardeningStatusNativeReadonlyKernel(t *testing.T) {
	if os.Getenv("PANEL_QA_REAL_HARDENING_CHECKS") != "1" {
		t.Skip("explicit read-only native hardening observation not requested")
	}
	allowed := hardeningValues("strict")
	s := &Service{Config: Config{Run: func(ctx context.Context, name string, args ...string) (string, error) {
		if name != "/usr/sbin/sysctl" || len(args) != 2 || args[0] != "-n" {
			t.Fatal("native observation attempted a mutation", name, args)
		}
		if _, ok := allowed[args[1]]; !ok {
			t.Fatal("native observation left the managed allowlist", args)
		}
		return RunCommand(ctx, name, args...)
	}}}
	for _, profile := range []string{"baseline", "strict"} {
		checks := s.inspectHardening(context.Background(), profile)
		if len(checks.Items) != len(hardeningValues(profile)) || checks.Detail != "" {
			t.Fatal("native sample incomplete", checks)
		}
		matched, mismatched := 0, 0
		for _, row := range checks.Items {
			// A separate direct kernel read verifies the displayed observation;
			// it does not require the host to have applied this profile.
			raw, err := os.ReadFile(filepath.Join("/proc/sys", strings.ReplaceAll(row.Key, ".", "/")))
			if err != nil {
				if row.Actual != nil || row.State != "read_error" {
					t.Fatal("missing native parameter was claimed known", row)
				}
				continue
			}
			if row.Actual == nil || *row.Actual != strings.TrimSpace(string(raw)) {
				t.Fatal("native current value did not match the kernel", row)
			}
			if *row.Actual == row.Expected {
				matched++
				if row.State != "match" {
					t.Fatal("native match mislabeled", row)
				}
			} else {
				mismatched++
				if row.State != "mismatch" {
					t.Fatal("native deviation mislabeled", row)
				}
			}
		}
		t.Logf("readonly profile=%s rows=%d matched=%d mismatched=%d", profile, len(checks.Items), matched, mismatched)
	}
}
