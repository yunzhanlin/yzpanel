//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

// Qualify the NEW QA machine without widening the older opt-in guards. This
// invokes real read-only preparation/kernel readers. Its private daemon PID
// adapter is explicit and is not a normal installed service qualification.
func TestOwnedM493Debian12BackendReadiness(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M493_NATIVE") != "debian12-private-backend-readiness" {
		t.Skip("explicit owned new-machine qualification only")
	}
	const base = "/var/lib/panel-m493-qa/native-readiness-v1"
	host, err := os.Hostname()
	boot, bootErr := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || bootErr != nil || os.Geteuid() != 0 || host != "lima-panel-backend-m493-debian12" || string(boot) != "3ae4fe33-de61-4a02-8021-b042a1a88257\n" || os.Getenv("PANEL_OWNED_M493_BASE") != base {
		t.Fatal("new private machine/root/boot/base not bound")
	}
	for _, ns := range []string{"net", "pid", "mnt"} {
		current, e := os.Readlink("/proc/self/ns/" + ns)
		original := os.Getenv("PANEL_OWNED_M493_HOST_" + strings.ToUpper(ns))
		if e != nil || original == "" || current == original {
			t.Fatal("independent namespace not bound", ns)
		}
	}
	pid, start := os.Getenv("PANEL_OWNED_M493_F2B_PID"), os.Getenv("PANEL_OWNED_M493_F2B_START")
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), intrusionJobContextKey{}, core.ID()), 70*time.Second)
	defer cancel()
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(base, "security"), StateDir: filepath.Join(base, "state"), SitesDir: filepath.Join(base, "sites"), ConfDir: filepath.Join(base, "conf")})
	run := s.Config.Run
	calls := 0
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		calls++
		if name == "/usr/bin/systemctl" && strings.Join(args, " ") == "show fail2ban.service --property=MainPID,ActiveState" {
			return "MainPID=" + pid + "\nActiveState=active\n", nil
		}
		return run(ctx, name, args...)
	}
	lock, err := s.intrusionMutationLockContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	p, raw, err := s.prepareIntrusionBackendPlan(ctx, lock)
	if err != nil {
		t.Fatal(err)
	}
	kernel, err := s.readIntrusionBackendKernel(ctx, lock, p, raw)
	if err != nil || len(kernel.CurrentTiming.Bans) != 2 || kernel.CurrentTiming.PID != pid || kernel.CurrentTiming.ProcessStart != start {
		t.Fatal("new machine actual paired kernel/timing", err)
	}
	before := calls
	_, again, err := s.prepareIntrusionBackendPlan(ctx, lock)
	if err != nil || !bytes.Equal(raw, again) || before != calls {
		t.Fatal("original plan was sampled again or changed", err)
	}
	if _, _, err = s.intrusionBackendGuardPending(); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("read-only preparation published an execution guard", err)
	}
	proof := map[string]any{"passed": true, "job": p.ID, "preparation_SHA256": hardeningJournalDigest(raw), "kernel": kernel,
		"same_plan_read_without_commands": true, "execution_guard_absent": true, "private_systemctl_PID_adapter": true,
		"normal_installed_acceptance": false, "backend_migration": false, "full_P0_passed": false}
	data, err := json.MarshalIndent(proof, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(base, "native-go-result.json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := f.Write(append(data, '\n'))
	if err = f.Close(); err != nil || writeErr != nil {
		t.Fatal(err, writeErr)
	}
}
