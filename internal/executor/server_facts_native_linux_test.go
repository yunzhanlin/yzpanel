//go:build linux

package executor

import (
	"context"
	"local/panel/internal/core"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// Explicitly opt in on the selected Debian acceptance host. These checks only
// read kernel/daemon facts; no Jail, ban, configuration or service is changed.
func TestNativeReadOnlyServerFacts(t *testing.T) {
	if os.Getenv("PANEL_QA_REAL_MONITOR") != "1" {
		t.Skip("real Linux acceptance host not selected")
	}
	t.Run("CPU", func(t *testing.T) {
		before := time.Now().Add(-time.Second)
		v := sampleCPUInfo("/proc/cpuinfo")
		at, err := time.Parse(time.RFC3339, v.SampledAt)
		if err != nil || at.Before(before) || at.After(time.Now()) || v.LogicalCores != runtime.NumCPU() || v.LogicalCores < 1 {
			t.Fatal(v, err)
		}
		if v.FrequencyMHz != nil && (v.FrequencySource != "proc_cpuinfo" || math.IsNaN(*v.FrequencyMHz) || *v.FrequencyMHz <= 0 || *v.FrequencyMHz > 100000) {
			t.Fatal(v)
		}
		t.Logf("kernel CPU sample: cores=%d frequency_mhz=%v source=%s", v.LogicalCores, v.FrequencyMHz, v.FrequencySource)
		path := filepath.Join(t.TempDir(), "cpuinfo")
		if err := os.WriteFile(path, []byte("processor: 0\nmodel name: CPU @ 4.00GHz\n"), 0600); err != nil {
			t.Fatal(err)
		}
		for _, file := range []string{path, path + "-missing"} {
			unknown := sampleCPUInfo(file)
			if unknown.LogicalCores != runtime.NumCPU() || unknown.FrequencyMHz != nil || unknown.FrequencySource != "" {
				t.Fatal("missing frequency fabricated", unknown)
			}
		}
	})
	t.Run("SSH-Jail", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		s := testService(t, RunCommand)
		before := map[string]int64{}
		for _, field := range []string{"maxretry", "findtime", "bantime"} {
			raw, err := RunCommand(ctx, "fail2ban-client", "get", "sshd", field)
			if err != nil {
				t.Fatal("selected host SSH Jail is not readable", err)
			}
			n, err := checkedFail2banPolicyNumber(raw, -1)
			if err != nil {
				t.Fatal(err)
			}
			before[field] = *n
		}
		j := core.Fail2banJail{Name: "sshd"}
		s.readSSHJailPolicy(ctx, &j)
		if j.PolicyDetail != "" || j.MaxRetry == nil || j.FindTimeSeconds == nil || j.BanTimeSeconds == nil || *j.MaxRetry != before["maxretry"] || *j.FindTimeSeconds != before["findtime"] || *j.BanTimeSeconds != before["bantime"] {
			t.Fatal("daemon policy lost", j)
		}
		t.Logf("actual sshd policy: maxretry=%d findtime=%d bantime=%d", *j.MaxRetry, *j.FindTimeSeconds, *j.BanTimeSeconds)
	})
}

// Explicit latency injection exercises real daemon reads without changing its
// Jail, ban list or configuration. This is a source test, not an installed API.
func TestNativeSSHJailPolicySequentialStartupLatency(t *testing.T) {
	if os.Getenv("PANEL_QA_REAL_MONITOR") != "1" {
		t.Skip("real Linux acceptance host not selected")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	before := map[string]int64{}
	for _, field := range []string{"maxretry", "findtime", "bantime"} {
		raw, err := RunCommand(ctx, "fail2ban-client", "get", "sshd", field)
		if err != nil {
			t.Fatal(err)
		}
		n, err := checkedFail2banPolicyNumber(raw, -1)
		if err != nil {
			t.Fatal(err)
		}
		before[field] = *n
	}
	s := testService(t, func(command context.Context, name string, args ...string) (string, error) {
		timer := time.NewTimer(700 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-command.Done():
			return "", command.Err()
		case <-timer.C:
			return RunCommand(command, name, args...)
		}
	})
	j := core.Fail2banJail{Name: "sshd"}
	s.readSSHJailPolicy(ctx, &j)
	if j.PolicyDetail != "" || j.MaxRetry == nil || j.FindTimeSeconds == nil || j.BanTimeSeconds == nil || *j.MaxRetry != before["maxretry"] || *j.FindTimeSeconds != before["findtime"] || *j.BanTimeSeconds != before["bantime"] {
		t.Fatal("sequential real daemon reads lost values", j)
	}
	t.Logf("real daemon with explicit 700ms/read latency: maxretry=%d findtime=%d bantime=%d", *j.MaxRetry, *j.FindTimeSeconds, *j.BanTimeSeconds)
}
