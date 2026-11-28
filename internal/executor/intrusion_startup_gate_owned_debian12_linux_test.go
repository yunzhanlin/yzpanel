//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"testing"
	"time"

	"local/panel/internal/core"
)

const intrusionM523QA = "/var/lib/panel-m511-qa/m523-native-v1"

func intrusionM523Machine() error {
	host, he := os.Hostname()
	boot, be := os.ReadFile("/proc/sys/kernel/random/boot_id")
	exe, ee := os.Executable()
	machine, me := os.ReadFile("/etc/machine-id")
	if he != nil || be != nil || ee != nil || me != nil || host != "lima-panel-managed-m511-debian12" || string(boot) != "48b4deef-8f1b-4fdb-ad83-9b5bc0eca1c9\n" || hardeningJournalDigest(machine) != "f72c3abdc2a1e446189f56bc55e5dbdec662b3ea00d8fa8d702ffc8fe5945792" || exe != intrusionM523QA+"/executor.test" || os.Geteuid() != 0 {
		return fmt.Errorf("fixed M523 machine/boot/program")
	}
	return nil
}

func intrusionM523Observer() int {
	fail := func(err any) int { fmt.Fprintln(os.Stderr, err); return 1 }
	if intrusionM523Machine() != nil || len(os.Args) != 3 {
		return fail("fixed M523 observer scope")
	}
	id, attempt, err := intrusionBackendRecoveryKeyParts(os.Args[2])
	if err != nil {
		return fail(err)
	}
	program, err := intrusionBackendProgramRead(intrusionM523QA+"/executor.test", false)
	if err != nil {
		return fail(err)
	}
	s := New(Config{SystemRoot: "/", SecurityDir: intrusionM523QA + "/security"})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	validate := func(ctx context.Context, a intrusionBackendArm) error {
		if err := s.requireIntrusionBackendObserverUnit(ctx, a); err != nil {
			return err
		}
		live, err := s.Config.Run(ctx, "/usr/bin/systemctl", "show", intrusionBackendObserverUnit(id, attempt), "--property="+intrusionBackendObserverPropertiesFor(a.Guard))
		if err != nil {
			return err
		}
		root, err := os.OpenRoot(s.Config.SecurityDir)
		if err != nil {
			return err
		}
		defer root.Close()
		return intrusionBackendExclusiveWrite(root, "m523-observer-live-unit.txt", []byte(live))
	}
	out, err := s.observeIntrusionBackendAt(ctx, id, attempt, program, validate)
	if err != nil {
		return fail(err)
	}
	if err = json.NewEncoder(os.Stdout).Encode(out); err != nil {
		return fail(err)
	}
	if out.State != "not_published" {
		return 2
	}
	return 0
}

func TestOwnedM523OriginalStartupNonemptyLease(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M523_STARTUP") != "debian12-original-startup-live-tickets" {
		t.Skip("fixed owned normal original nonempty gate")
	}
	if err := intrusionM523Machine(); err != nil {
		t.Fatal(err)
	}
	s := New(Config{SystemRoot: "/", SecurityDir: intrusionM523QA + "/security", StateDir: intrusionM523QA + "/state", SitesDir: intrusionM523QA + "/sites", ConfDir: intrusionM523QA + "/conf"})
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), intrusionJobContextKey{}, core.ID()), 85*time.Second)
	defer cancel()
	lock, err := s.intrusionMutationLockContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	program, err := intrusionBackendProgramRead(intrusionM523QA+"/executor.test", false)
	if err != nil {
		t.Fatal(err)
	}
	out, err := s.prepareIntrusionStartupAt(ctx, lock, program)
	if err != nil {
		t.Fatal("normal Startup preparation", err)
	}
	if len(out.Guard.Kernel.CurrentTiming.Bans) != 1 {
		t.Fatal("actual one ban required")
	}
	root, err := os.OpenRoot(intrusionM523QA)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	save := func(name string, value any) {
		raw, err := intrusionBackendGuardEncode(value)
		if err != nil {
			t.Fatal(err)
		}
		if err = intrusionBackendExclusiveWrite(root, name, raw); err != nil {
			t.Fatal(err)
		}
	}
	save("prepared.json", map[string]any{"ID": out.Guard.ID, "Attempt": out.Guard.Attempt, "guard_sha256": hardeningJournalDigest(out.Raw), "actual_normal_GuardStore": true, "scope": "real original daemon and real SSH ban; private journal/context and test CLI; no restart or native protection writer"})
	lease, err := s.openIntrusionStartupLease(ctx, lock, out.Guard, out.Raw, core.ID())
	if err != nil {
		t.Fatal("actual original startup gate", err)
	}
	defer lease.Close()
	capture, err := lease.Capture(ctx)
	if err != nil {
		t.Fatal("actual current capture", err)
	}
	if len(capture.Frame.Rows) != 1 || capture.Frame.Rows[0].IP != "127.0.0.91" || capture.Frame.Rows[0].Duration != 600 || capture.Frame.Rows[0].End != capture.Frame.Rows[0].Start+600 || !capture.Frame.Rows[0].Banned {
		t.Fatal("actual source ticket differs", capture.Frame.Rows)
	}
	save("lease-ready.json", map[string]any{"PID": os.Getpid(), "spec": lease.spec, "frame": capture.Frame})
	until := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Lstat(intrusionM523QA + "/lease-observed.json"); err == nil {
			break
		}
		if time.Now().After(until) {
			t.Fatal("owned parent did not observe held lease")
		}
		time.Sleep(20 * time.Millisecond)
	}
	before, _, err := intrusionRejoinRead(lease.record, "snapshot.json", "snapshot", 256<<10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = lease.Capture(ctx); err == nil {
		t.Fatal("original capture refreshed")
	}
	after, _, err := intrusionRejoinRead(lease.record, "snapshot.json", "snapshot", 256<<10)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatal("capture changed", err)
	}
	time.Sleep(time.Second)
	if err = lease.Check(ctx); err != nil {
		t.Fatal("current ticket changed while held", err)
	}
	if !reflect.DeepEqual(capture.Frame.Rows, lease.last.Rows) {
		t.Fatal("ticket object or exact time changed")
	}
	save("held-proof.json", map[string]any{"passed": true, "control": lease.spec.Control, "module_sha256": lease.intent.ModuleSHA256, "frame": lease.last, "static": capture.Static, "same_original_objects_and_precise_start_end": true, "snapshot_immutable_on_repeat": true, "native_mutation_authorized": false})
	if err = lease.Close(); err != nil {
		t.Fatal(err)
	}
	var current intrusionBackendObservation
	var observed error
	for i := 0; i < 8; i++ {
		current, observed = s.observeIntrusionBackend(ctx)
		if observed == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	p, err := intrusionBackendPlanDecode(out.Guard.Preparation, out.Guard.ID)
	if err != nil || observed != nil || !intrusionRejoinedStaticEqual(p.Observation, current) || !reflect.DeepEqual(current.Timing, capture.Frame.Wire) {
		t.Fatal("original service after release", err, observed)
	}
	manager, err := s.readIntrusionRejoinManager(ctx, current)
	if err != nil || manager != out.Guard.Startup.Manager {
		t.Fatal("original daemon changed", err)
	}
	if s.intrusionStartupFilesRequireClosed() == nil {
		t.Fatal("coordinator history silently closed whole startup")
	}
	save("release-proof.json", map[string]any{"passed": true, "original_manager": manager, "original_wire": current.Timing, "coordinator_removed_observed": true, "no_service_restart_or_ticket_reconstruction": true, "whole_guard_closed": false})
}
