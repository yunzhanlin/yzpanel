//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"

	"local/panel/internal/core"
)

const intrusionM532RetryQA = "/var/lib/panel-m511-qa/m532-native-v2"

func intrusionM532RetryMachine() error {
	host, he := os.Hostname()
	boot, be := os.ReadFile("/proc/sys/kernel/random/boot_id")
	machine, me := os.ReadFile("/etc/machine-id")
	exe, ee := os.Executable()
	if he != nil || be != nil || me != nil || ee != nil || host != "lima-panel-managed-m511-debian12" || string(boot) != "48b4deef-8f1b-4fdb-ad83-9b5bc0eca1c9\n" || hardeningJournalDigest(machine) != "f72c3abdc2a1e446189f56bc55e5dbdec662b3ea00d8fa8d702ffc8fe5945792" || exe != intrusionM532RetryQA+"/executor.test" || os.Geteuid() != 0 {
		return fmt.Errorf("fixed M532Retry machine/boot/program")
	}
	return nil
}

func intrusionM532RetryObserver() int {
	fail := func(e any) int { fmt.Fprintln(os.Stderr, e); return 1 }
	if intrusionM532RetryMachine() != nil || len(os.Args) != 3 {
		return fail("fixed M532Retry observer scope")
	}
	id, attempt, e := intrusionBackendRecoveryKeyParts(os.Args[2])
	if e != nil {
		return fail(e)
	}
	program, e := intrusionBackendProgramRead(intrusionM532RetryQA+"/executor.test", false)
	if e != nil {
		return fail(e)
	}
	s := New(Config{SystemRoot: "/", SecurityDir: intrusionM532RetryQA + "/security"})
	trace, e := os.OpenFile(intrusionM532RetryQA+"/security/m532-observer-command-times.jsonl", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return fail(e)
	}
	defer trace.Close()
	encoder := json.NewEncoder(trace)
	sequence := 0
	origin := time.Now()
	record := func(v map[string]any) error {
		sequence++
		if sequence > 128 {
			return fmt.Errorf("private command timing capacity")
		}
		v["sequence"] = sequence
		v["elapsed_ns"] = time.Since(origin).Nanoseconds()
		v["at"] = time.Now().UTC().Format(time.RFC3339Nano)
		return encoder.Encode(v)
	}
	wrap := func(kind string, next func(context.Context, string, ...string) (string, error)) func(context.Context, string, ...string) (string, error) {
		return func(ctx context.Context, name string, args ...string) (string, error) {
			start := time.Now()
			out, err := next(ctx, name, args...)
			argraw, _ := json.Marshal(args)
			entry := map[string]any{"kind": kind, "program": name, "arguments_sha256": core.Hash(string(argraw)), "duration_ns": time.Since(start).Nanoseconds(), "output_sha256": core.Hash(out)}
			if err != nil {
				entry["error"] = err.Error()
			}
			if e := record(entry); e != nil {
				return out, e
			}
			return out, err
		}
	}
	s.Config.Run = wrap("run", s.Config.Run)
	s.Config.Inspect = wrap("inspect", s.Config.Inspect)
	if e = record(map[string]any{"kind": "observer_begin", "context_seconds": 30}); e != nil {
		return fail(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	validate := func(ctx context.Context, a intrusionBackendArm) error {
		if a.Guard.Format != 2 || a.Guard.Protection == nil {
			return fmt.Errorf("M532Retry requires explicit protection")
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
		return intrusionBackendExclusiveWrite(root, "m532-observer-live-unit.txt", []byte(live))
	}
	result, e := s.observeIntrusionBackendAt(ctx, id, attempt, program, validate)
	entry := map[string]any{"kind": "observer_return", "state": result.State}
	if e != nil {
		entry["error"] = e.Error()
	}
	if te := record(entry); te != nil {
		return fail(te)
	}
	if te := trace.Sync(); te != nil {
		return fail(te)
	}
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

func TestOwnedM532RetryProtectedStartupKilledProducer(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M532Retry_STARTUP") != "debian12-declared-original-protection-and-independent-recovery" {
		t.Skip("explicit fixed owned protected startup only")
	}
	if e := intrusionM532RetryMachine(); e != nil {
		t.Fatal(e)
	}
	s := New(Config{SystemRoot: "/", SecurityDir: intrusionM532RetryQA + "/security", StateDir: intrusionM532RetryQA + "/state", SitesDir: intrusionM532RetryQA + "/sites", ConfDir: intrusionM532RetryQA + "/conf"})
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, intrusionJobContextKey{}, "57575757575757575757575757575757")
	lock, e := s.intrusionMutationLockContext(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	program, e := intrusionBackendProgramRead(intrusionM532RetryQA+"/executor.test", false)
	if e != nil {
		t.Fatal(e)
	}
	out, e := s.prepareProtectedIntrusionStartupAt(ctx, lock, program)
	if e != nil {
		t.Fatal("real protected prepare/arm/GuardStore", e)
	}
	if len(out.Guard.Kernel.CurrentTiming.Bans) != 1 {
		t.Fatal("this explicit real SSH case requires one actual source ban")
	}
	root, e := os.OpenRoot(intrusionM532RetryQA)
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
	if !proof.Table.Present || !proof.Table.MarkerMatched || len(lease.last.Rows) != 1 || lease.last.Rows[0].IP != "127.0.0.97" || lease.last.Rows[0].Duration != 600 || lease.last.Rows[0].End != lease.last.Rows[0].Start+600 || !lease.last.Rows[0].Banned {
		t.Fatal("original real SSH ticket differs")
	}
	save("protected-ready.json", map[string]any{"PID": os.Getpid(), "spec": lease.spec, "frame": lease.last, "table": out.Guard.Protection.Table, "native_proof": proof, "service_switch": false, "full_P0_passed": false})
	// Parent verifies this exact original program/PID/start and then SIGKILLs it.
	// The real original timer/observer, not a QA deletion callback, owns cleanup.
	select {}
}

func TestOwnedM532RetryReadOnlyPrerequisite(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M532Retry_STARTUP") != "debian12-declared-original-protection-and-independent-recovery" {
		t.Skip("fixed owned prerequisite only")
	}
	if e := intrusionM532RetryMachine(); e != nil {
		t.Fatal(e)
	}
	program, e := intrusionBackendProgramRead(intrusionM532RetryQA+"/executor.test", false)
	if e != nil {
		t.Fatal(e)
	}
	s := New(Config{SystemRoot: "/", SecurityDir: intrusionM532RetryQA + "/security"})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stock, e := s.readIntrusionStartupStock(ctx)
	if e != nil {
		t.Fatal(e)
	}
	root, e := os.OpenRoot(intrusionM532RetryQA)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	raw, e := intrusionBackendGuardEncode(map[string]any{"passed": true, "PID": os.Getpid(), "program": program, "manager": stock.Manager, "at": core.Now(), "read_only_stock_admission": true})
	if e != nil {
		t.Fatal(e)
	}
	if e = intrusionBackendExclusiveWrite(root, "prerequisite-proof.json", raw); e != nil {
		t.Fatal(e)
	}
}
