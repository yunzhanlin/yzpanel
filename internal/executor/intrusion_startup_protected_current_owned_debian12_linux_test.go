//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"
)

const intrusionM530QA = "/var/lib/panel-m511-qa/m530-native-v1"

func intrusionM530Machine() error {
	host, he := os.Hostname()
	boot, be := os.ReadFile("/proc/sys/kernel/random/boot_id")
	machine, me := os.ReadFile("/etc/machine-id")
	exe, ee := os.Executable()
	if he != nil || be != nil || me != nil || ee != nil || host != "lima-panel-managed-m511-debian12" || string(boot) != "48b4deef-8f1b-4fdb-ad83-9b5bc0eca1c9\n" || hardeningJournalDigest(machine) != "f72c3abdc2a1e446189f56bc55e5dbdec662b3ea00d8fa8d702ffc8fe5945792" || exe != intrusionM530QA+"/executor.test" || os.Geteuid() != 0 {
		return fmt.Errorf("fixed M530 machine/boot/program")
	}
	return nil
}

func intrusionM530Observer() int {
	fail := func(e any) int { fmt.Fprintln(os.Stderr, e); return 1 }
	if intrusionM530Machine() != nil || len(os.Args) != 3 {
		return fail("fixed M530 observer scope")
	}
	id, attempt, e := intrusionBackendRecoveryKeyParts(os.Args[2])
	if e != nil {
		return fail(e)
	}
	program, e := intrusionBackendProgramRead(intrusionM530QA+"/executor.test", false)
	if e != nil {
		return fail(e)
	}
	s := New(Config{SystemRoot: "/", SecurityDir: intrusionM530QA + "/security"})
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	validate := func(ctx context.Context, a intrusionBackendArm) error {
		if a.Guard.Format != 2 || a.Guard.Protection == nil {
			return fmt.Errorf("M530 requires explicit protection")
		}
		if e := s.requireIntrusionBackendObserverUnit(ctx, a); e != nil {
			return e
		}
		live, e := s.Config.Run(ctx, "/usr/bin/systemctl", "show", intrusionBackendObserverUnit(id, attempt), "--property="+intrusionBackendObserverPropertiesFor(a.Guard))
		if e != nil {
			return e
		}
		root, e := os.OpenRoot(s.Config.SecurityDir)
		if e != nil {
			return e
		}
		defer root.Close()
		return intrusionBackendExclusiveWrite(root, "m530-observer-live-unit.txt", []byte(live))
	}
	result, e := s.observeIntrusionBackendAt(ctx, id, attempt, program, validate)
	if e != nil {
		return fail(e)
	}
	if e = json.NewEncoder(os.Stdout).Encode(result); e != nil {
		return fail(e)
	}
	if result.State != "not_published" {
		return 2
	}
	return 0
}

func TestOwnedM530ProtectedStartupKilledProducer(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M530_STARTUP") != "debian12-declared-original-protection-and-independent-recovery" {
		t.Skip("explicit fixed owned protected startup only")
	}
	if e := intrusionM530Machine(); e != nil {
		t.Fatal(e)
	}
	s := New(Config{SystemRoot: "/", SecurityDir: intrusionM530QA + "/security", StateDir: intrusionM530QA + "/state", SitesDir: intrusionM530QA + "/sites", ConfDir: intrusionM530QA + "/conf"})
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, intrusionJobContextKey{}, "53535353535353535353535353535353")
	lock, e := s.intrusionMutationLockContext(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	program, e := intrusionBackendProgramRead(intrusionM530QA+"/executor.test", false)
	if e != nil {
		t.Fatal(e)
	}
	out, e := s.prepareProtectedIntrusionStartupAt(ctx, lock, program)
	if e != nil {
		t.Fatal("real protected prepare/arm/GuardStore", e)
	}
	if len(out.Guard.Kernel.CurrentTiming.Bans) != 0 {
		t.Fatal("this first integrated case requires actual empty source bans")
	}
	root, e := os.OpenRoot(intrusionM530QA)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	save := func(name string, v any) {
		raw, e := intrusionBackendGuardEncode(v)
		if e != nil {
			t.Fatal(e)
		}
		if e = intrusionBackendExclusiveWrite(root, name, raw); e != nil {
			t.Fatal(e)
		}
	}
	save("prepared.json", map[string]any{"ID": out.Guard.ID, "Attempt": out.Guard.Attempt, "guard_sha256": hardeningJournalDigest(out.Raw), "contract": out.Guard.Protection, "actual_guard_and_timer": true})
	lease, e := s.openIntrusionStartupLease(ctx, lock, out.Guard, out.Raw, out.Guard.Protection.Control)
	if e != nil {
		t.Fatal("real authenticated original lease", e)
	}
	defer lease.Close()
	proof, e := lease.ProtectOriginal(ctx)
	if e != nil {
		t.Fatal("live lease single protection create", e)
	}
	if !proof.Table.Present || !proof.Table.MarkerMatched || len(lease.last.Rows) != 0 {
		t.Fatal("original empty protected table proof differs")
	}
	if _, e = lease.ProtectOriginal(ctx); e == nil {
		t.Fatal("original capture/create replayed")
	}
	if e = s.intrusionStartupProtectionFileRetractionAdmission(ctx, out.Guard); e == nil {
		t.Fatal("files-only caller ignored present native protection")
	}
	save("protected-ready.json", map[string]any{"PID": os.Getpid(), "spec": lease.spec, "frame": lease.last, "table": out.Guard.Protection.Table, "native_proof": proof, "second_create_denied": true, "files_only_with_present_protection_denied": true, "service_switch": false, "full_P0_passed": false})
	// Parent verifies this exact original program/PID/start and then SIGKILLs it.
	// The real original timer/observer, not a QA deletion callback, owns cleanup.
	select {}
}
