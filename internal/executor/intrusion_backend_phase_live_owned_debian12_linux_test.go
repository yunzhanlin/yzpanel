//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

// Actual mixed-state READ qualification in a new private namespace. The
// mutation producer remains the previously audited test-only protocol probe;
// neither it nor its PID adapter is a normal installation/controller path.
func TestOwnedM492Debian12PhaseLive(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M492_NATIVE") != "debian12-private-phase-live" {
		t.Skip("explicit owned private phase observation only")
	}
	base := "/var/lib/panel-m399-qa/m492-native-phase-live-v1"
	if os.Getenv("PANEL_OWNED_M486_BASE") == "/var/lib/panel-m399-qa/m492-native-phase-live-v2" {
		base = "/var/lib/panel-m399-qa/m492-native-phase-live-v2"
	}
	if os.Getenv("PANEL_OWNED_M486_BASE") == "/var/lib/panel-m399-qa/m492-native-phase-live-v3" {
		base = "/var/lib/panel-m399-qa/m492-native-phase-live-v3"
	}
	if os.Getenv("PANEL_OWNED_M486_BASE") == "/var/lib/panel-m399-qa/m492-native-phase-live-v4" {
		base = "/var/lib/panel-m399-qa/m492-native-phase-live-v4"
	}
	host, err := os.Hostname()
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || e != nil || host != "lima-panel-cleanup-m399-debian12" || string(boot) != "85bf00d0-f2cb-4233-aa9b-4a0438efec02\n" || os.Geteuid() != 0 || os.Getenv("PANEL_OWNED_M486_BASE") != base {
		t.Fatal("private machine/boot/root not bound")
	}
	for _, ns := range []string{"net", "pid", "mnt"} {
		current, e := os.Readlink("/proc/self/ns/" + ns)
		original := os.Getenv("PANEL_OWNED_M486_HOST_" + strings.ToUpper(ns))
		if e != nil || original == "" || original == current {
			t.Fatal("private original namespace not bound", ns)
		}
	}
	pid, start := os.Getenv("PANEL_OWNED_M486_F2B_PID"), os.Getenv("PANEL_OWNED_M486_F2B_START")
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), intrusionJobContextKey{}, core.ID()), 85*time.Second)
	defer cancel()
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(base, "security"), StateDir: filepath.Join(base, "state"), SitesDir: filepath.Join(base, "sites"), ConfDir: filepath.Join(base, "conf")})
	run := s.Config.Run
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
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
	p, prepared, err := s.prepareIntrusionBackendPlan(ctx, lock)
	if err != nil {
		t.Fatal(err)
	}
	kernel, err := s.readIntrusionBackendKernel(ctx, lock, p, prepared)
	if err != nil || len(kernel.CurrentTiming.Bans) != 2 {
		t.Fatal("actual original paired state", err)
	}
	g := intrusionBackendGuard{Format: 1, Kind: "legacy-iptables-to-nftables", ID: p.ID, Attempt: core.ID(), StartedAt: core.Now(), Preparation: prepared, Kernel: kernel}
	raw, err := s.intrusionBackendGuardStore(lock, g)
	if err != nil {
		t.Fatal(err)
	}
	proof := map[string]any{"passed": false, "internal_job": g.ID, "attempt": g.Attempt, "guard_SHA256": hardeningJournalDigest(raw), "read_only_phase_component": true, "normal_product_controller": false, "normal_installed_acceptance": false, "independent_firewall_recovery": false, "private_systemctl_PID_adapter": true}
	checks := []string{}
	check := func(phase string) {
		t.Helper()
		ob, e := s.readIntrusionBackendPhase(ctx, lock, g, raw, phase)
		if e != nil || len(ob.Live.Timing.Bans) != 2 || ob.Live.Actions.PID != pid || ob.Live.Actions.ProcessStart != start {
			t.Fatal("actual complete phase failed", phase, e)
		}
		data, e := json.MarshalIndent(ob, "", "  ")
		if e != nil {
			t.Fatal(e)
		}
		f, e := os.OpenFile(filepath.Join(base, "live-phase-"+phase+"-"+core.ID()+".json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		_, e = f.Write(append(data, '\n'))
		ce := f.Close()
		if e != nil || ce != nil {
			t.Fatal(e, ce)
		}
		checks = append(checks, phase)
	}
	check("staged") // Actual old-only runtime and positively absent target.
	values, err := intrusionStockActionValues(p.TargetPolicy, "nft", "<known/chain>")
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(values)
	for _, step := range []string{"stage", "transfer", "retire"} {
		if err = s.intrusionBackendIntentStore(lock, g, raw, step); err != nil {
			t.Fatal(err)
		}
		result, e := RunCommand(ctx, "/usr/bin/python3", "-I", "-B", "-c", intrusionProcessIdentityScript+"\n"+intrusionM490PrivateTransition, pid, start, step, string(encoded))
		if e != nil {
			t.Fatal("private phase producer", step, e)
		}
		if err = os.WriteFile(filepath.Join(base, "transition-"+step+".json"), []byte(result), 0600); err != nil {
			t.Fatal(err)
		}
		phase := map[string]string{"stage": "staged", "transfer": "covered", "retire": "retired"}[step]
		check(phase)
		if step == "transfer" {
			// Real non-target change, confined to this network namespace. No
			// accepted-success read may hide it even though all bans still exist.
			if _, e = RunCommand(ctx, "/usr/sbin/nft", "add", "table", "inet", "panel_m492_probe"); e != nil {
				t.Fatal(e)
			}
			_, refused := s.readIntrusionBackendPhase(ctx, lock, g, raw, "covered")
			if _, e = RunCommand(ctx, "/usr/sbin/nft", "delete", "table", "inet", "panel_m492_probe"); e != nil {
				t.Fatal(e)
			}
			if refused == nil {
				t.Fatal("actual non-target kernel change accepted")
			}
			proof["actual_non_target_table_refused"] = true
			check("covered")
		}
	}
	if err = s.intrusionBackendIntentStore(lock, g, raw, "persist"); err != nil {
		t.Fatal(err)
	}
	factory := "/etc/fail2ban/jail.d/" + intrusionFactoryBaseName
	old, err := os.ReadFile(factory)
	if err != nil || !bytes.Equal(old, p.Observation.FactoryFile.Data) {
		t.Fatal("private original factory changed", err)
	}
	if err = os.WriteFile(factory, p.TargetFactoryFile.Data, 0644); err != nil {
		t.Fatal(err)
	}
	check("persisted")
	_, again, err := s.intrusionBackendGuardPending()
	if err != nil || !bytes.Equal(raw, again) {
		t.Fatal("original guard changed", err)
	}
	proof["passed"], proof["phases"], proof["original_guard_unchanged"] = true, checks, true
	data, err := json.MarshalIndent(proof, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(base, "native-go-result.json"), append(data, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}
