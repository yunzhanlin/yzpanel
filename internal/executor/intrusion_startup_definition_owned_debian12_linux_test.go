//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

const intrusionM534QA = "/var/lib/panel-m511-qa/m534-native-v1"
const intrusionM534RetryQA = "/var/lib/panel-m511-qa/m534-native-v2"
const intrusionM534ThirdQA = "/var/lib/panel-m511-qa/m534-native-v3"
const intrusionM534FourthQA = "/var/lib/panel-m511-qa/m534-native-v4"
const intrusionM538QA = "/var/lib/panel-m511-qa/m538-native-v1"
const intrusionM544QA = "/var/lib/panel-m511-qa/m544-native-v2"
const intrusionM547QA = "/var/lib/panel-m511-qa/m547-native-v1"
const intrusionM534OriginalBoot = "48b4deef-8f1b-4fdb-ad83-9b5bc0eca1c9\n"
const intrusionM534RecoveredBoot = "eddc3c84-86ac-4b6b-82b5-7c9cd898fc8d\n"

type intrusionM534Scope struct {
	base, job, ip string
}

func intrusionM534Machine() (intrusionM534Scope, error) {
	host, he := os.Hostname()
	boot, be := os.ReadFile("/proc/sys/kernel/random/boot_id")
	machine, me := os.ReadFile("/etc/machine-id")
	exe, ee := os.Executable()
	if he != nil || be != nil || me != nil || ee != nil || host != "lima-panel-managed-m511-debian12" || hardeningJournalDigest(machine) != "f72c3abdc2a1e446189f56bc55e5dbdec662b3ea00d8fa8d702ffc8fe5945792" || os.Geteuid() != 0 {
		return intrusionM534Scope{}, fmt.Errorf("fixed M534 machine/boot/program")
	}
	if exe == intrusionM534FourthQA+"/executor.test" && string(boot) == intrusionM534RecoveredBoot {
		return intrusionM534Scope{intrusionM534FourthQA, "63636363636363636363636363636363", "127.0.0.109"}, nil
	}
	if exe == intrusionM538QA+"/executor.test" && string(boot) == intrusionM534RecoveredBoot {
		return intrusionM534Scope{intrusionM538QA, "67676767676767676767676767676767", "127.0.0.111"}, nil
	}
	if exe == intrusionM544QA+"/executor.test" && string(boot) == intrusionM534RecoveredBoot {
		return intrusionM534Scope{intrusionM544QA, "6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a", "127.0.0.115"}, nil
	}
	if exe == intrusionM547QA+"/executor.test" && string(boot) == intrusionM534RecoveredBoot {
		return intrusionM534Scope{intrusionM547QA, "6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b", "127.0.0.117"}, nil
	}
	if string(boot) != intrusionM534OriginalBoot {
		return intrusionM534Scope{}, fmt.Errorf("fixed M534 original boot")
	}
	switch exe {
	case intrusionM534QA + "/executor.test":
		return intrusionM534Scope{intrusionM534QA, "60606060606060606060606060606060", "127.0.0.103"}, nil
	case intrusionM534RetryQA + "/executor.test":
		return intrusionM534Scope{intrusionM534RetryQA, "61616161616161616161616161616161", "127.0.0.105"}, nil
	case intrusionM534ThirdQA + "/executor.test":
		return intrusionM534Scope{intrusionM534ThirdQA, "62626262626262626262626262626262", "127.0.0.107"}, nil
	default:
		return intrusionM534Scope{}, fmt.Errorf("fixed M534 program")
	}
}

func intrusionM534Observer() int {
	fail := func(e any) int { fmt.Fprintln(os.Stderr, e); return 1 }
	scope, err := intrusionM534Machine()
	if err != nil || len(os.Args) != 3 {
		return fail("fixed M534 observer scope")
	}
	id, attempt, e := intrusionBackendRecoveryKeyParts(os.Args[2])
	if e != nil {
		return fail(e)
	}
	program, e := intrusionBackendProgramRead(scope.base+"/executor.test", false)
	if e != nil {
		return fail(e)
	}
	s := New(Config{SystemRoot: "/", SecurityDir: scope.base + "/security"})
	trace, e := os.OpenFile(scope.base+"/security/m534-observer-command-times.jsonl", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return fail(e)
	}
	defer trace.Close()
	encoder := json.NewEncoder(trace)
	sequence := 0
	traceLimit := 256
	if scope.base == intrusionM547QA {
		traceLimit = 512
	}
	origin := time.Now()
	record := func(v map[string]any) error {
		sequence++
		// Definition restoration samples both the original unit and manager.
		// This is a bounded test telemetry limit, not a time or write budget.
		if sequence > traceLimit {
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
			if scope.base != intrusionM547QA && kind == "run" && name == "/usr/bin/busctl" && len(args) == 6 && args[0] == "--system" &&
				args[1] == "call" && args[3] == intrusionStartupSystemdManager &&
				args[4] == intrusionStartupSystemd+".Manager" && args[5] == "Reload" && err == nil && out == "" {
				// The real request already completed. Drop only its successful
				// reply on this fixed test observer path, before the ledger.
				entry["qa_drop_restore_reply_after_real_return"] = true
				err = fmt.Errorf("owned QA discarded the real restore reply")
			}
			if err != nil {
				message := err.Error()
				entry["error"] = message[:min(len(message), 1024)]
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
			return fmt.Errorf("M534 requires explicit protection")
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
		return intrusionBackendExclusiveWrite(root, "m534-observer-live-unit.txt", []byte(live))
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

func TestOwnedM534ProtectedStartupKilledProducer(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M534_STARTUP") != "debian12-declared-original-protection-and-independent-recovery" {
		t.Skip("explicit fixed owned protected startup only")
	}
	scope, e := intrusionM534Machine()
	if e != nil {
		t.Fatal(e)
	}
	s := New(Config{SystemRoot: "/", SecurityDir: scope.base + "/security", StateDir: scope.base + "/state", SitesDir: scope.base + "/sites", ConfDir: scope.base + "/conf"})
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Second)
	defer cancel()
	ctx = context.WithValue(ctx, intrusionJobContextKey{}, scope.job)
	lock, e := s.intrusionMutationLockContext(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	program, e := intrusionBackendProgramRead(scope.base+"/executor.test", false)
	if e != nil {
		t.Fatal(e)
	}
	startupFormat := 1
	if scope.base == intrusionM538QA {
		startupFormat = 2
	} else if scope.base == intrusionM544QA || scope.base == intrusionM547QA {
		startupFormat = 3
	}
	out, e := s.prepareIntrusionStartupModeAt(ctx, lock, program, true, startupFormat)
	if e != nil {
		t.Fatal("real protected prepare/arm/GuardStore", e)
	}
	if len(out.Guard.Kernel.CurrentTiming.Bans) != 1 {
		t.Fatal("this explicit real SSH case requires one actual source ban")
	}
	root, e := os.OpenRoot(scope.base)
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
	if (scope.base == intrusionM534FourthQA || scope.base == intrusionM538QA || startupFormat == 3) && (lease.executable == nil || lease.executable.program != program) {
		t.Fatal("running worker did not pin the actual ext4 executable")
	}
	proof, e := lease.ProtectOriginal(ctx)
	if e != nil {
		t.Fatal("live lease single protection create", e)
	}
	if !proof.Table.Present || !proof.Table.MarkerMatched || len(lease.last.Rows) != 1 || lease.last.Rows[0].IP != scope.ip || lease.last.Rows[0].Duration != 600 || lease.last.Rows[0].End != lease.last.Rows[0].Start+600 || !lease.last.Rows[0].Banned {
		t.Fatal("original real SSH ticket differs")
	}
	started := time.Now()
	checksBefore := lease.checks
	if scope.base == intrusionM547QA {
		save("protected-ready.json", map[string]any{"PID": os.Getpid(), "spec": lease.spec, "frame": lease.last,
			"table": out.Guard.Protection.Table, "native_proof": proof, "service_switch": false, "full_P0_passed": false})
		run := s.Config.Run
		calls := 0
		s.Config.Run = func(ctx context.Context, command string, args ...string) (string, error) {
			if command != "/usr/bin/busctl" || len(args) < 7 || args[6] != "TryRestartUnit" {
				return run(ctx, command, args...)
			}
			if calls != 0 || len(args) != 10 || args[0] != "--system" || args[1] != "--json=short" ||
				args[2] != "call" || !intrusionStartupBusOwnerPattern.MatchString(args[3]) || args[4] != intrusionStartupSystemdManager ||
				args[5] != intrusionStartupSystemd+".Manager" || args[7] != "ss" || args[8] != "fail2ban.service" || args[9] != "fail" {
				return "", errors.New("owned QA permits one exact TryRestartUnit")
			}
			calls++
			reply, err := run(ctx, command, args...)
			observed := map[string]any{"count": calls, "owner": args[3], "reply": reply}
			if err != nil {
				observed["error"] = err.Error()
			}
			save("actual-restart-reply.json", observed)
			return reply, err
		}
		e = lease.publishAndLoadProtectedStartupFiles(ctx)
		dispatch := map[string]any{"calls": calls, "lease_checks": lease.checks, "elapsed_ns": time.Since(started).Nanoseconds()}
		if e != nil {
			dispatch["error"] = e.Error()
		}
		save("dispatch-outcome.json", dispatch)
		if e != nil || calls != 1 {
			t.Fatal("owned managed replacement dispatch", e, dispatch)
		}
		return
	}
	m544Cut := errors.New("owned QA discarded real post-arm GetUnit reply")
	if scope.base == intrusionM544QA {
		base := filepath.Dir(out.Guard.Startup.handoffDirectory())
		run := s.Config.Run
		jobReads := 0
		s.Config.Run = func(ctx context.Context, command string, args ...string) (string, error) {
			if command != "/usr/bin/busctl" || len(args) < 7 || args[2] != "call" ||
				args[4] != intrusionStartupSystemdManager || args[5] != intrusionStartupSystemd+".Manager" {
				return run(ctx, command, args...)
			}
			if args[6] == "TryRestartUnit" {
				return "", errors.New("owned QA must never send TryRestartUnit")
			}
			reply, err := run(ctx, command, args...)
			if args[6] != "GetUnit" || len(args) != 9 || args[8] != "fail2ban.service" || err != nil {
				return reply, err
			}
			if _, err := os.Lstat(filepath.Join(base, intrusionStartupStopLeaf)); err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return reply, nil
				}
				return "", err
			}
			jobReads++
			if jobReads == 2 {
				if _, err = os.Lstat(filepath.Join(base, "handoff", intrusionStartupRestartLeaf)); !errors.Is(err, os.ErrNotExist) {
					return "", errors.New("owned QA expected positively absent dispatch intent")
				}
				// Raw real busctl response arrived after the successful stop
				// arm. Refuse it here, before any actual restart dispatch.
				save("post-arm-cut.json", map[string]any{"reply": reply, "stop_job_reads": jobReads, "lease_checks": lease.checks,
					"before_restart_intent": true, "attempt": out.Guard.Attempt})
				return "", m544Cut
			}
			return reply, err
		}
	}
	e = lease.publishAndLoadProtectedStartupFiles(ctx)
	if scope.base == intrusionM544QA {
		if e == nil || !strings.Contains(e.Error(), "启动替换未取得原systemd服务对象") {
			t.Fatalf("expected real post-arm observation cut, got %v (checks=%d, publication=%s)", e, lease.checks, time.Since(started))
		}
	} else if e != nil {
		t.Fatalf("joint startup definition load: %v (checks=%d, publication=%s)", e, lease.checks, time.Since(started))
	}
	published := make(map[string]intrusionRejoinPin, 2)
	for _, name := range []string{"launcher", "service-dropin"} {
		path, expected, e := intrusionStartupFileTarget(out.Guard, name)
		if e != nil {
			t.Fatal(e)
		}
		parent, e := intrusionBackendProgramParent(filepath.Dir("/" + path))
		if e != nil {
			t.Fatal(e)
		}
		_, pin, e := intrusionStartupReadTarget(parent, filepath.Base(path))
		parent.Close()
		if e != nil || !intrusionStartupOwnedPin(pin, expected) {
			t.Fatal("published actual file", name, e)
		}
		published["/"+path] = pin
	}
	save("published-files.json", map[string]any{"pins": published, "lease_checks_before": checksBefore, "lease_checks_after": lease.checks, "elapsed_ns": time.Since(started).Nanoseconds(), "loaded_definition_no_restart": true})
	view, e := s.readIntrusionStartupDefinitionRuntime(ctx, out.Guard)
	if e != nil || view.Kind != "owned" || view.Dirty {
		t.Fatal("expected loaded definition and original process", e)
	}
	save("loaded-proof.json", map[string]any{"properties": view.Raw, "same_manager": out.Guard.Startup.Manager, "kind": view.Kind})
	save("protected-ready.json", map[string]any{"PID": os.Getpid(), "spec": lease.spec, "frame": lease.last, "table": out.Guard.Protection.Table, "native_proof": proof, "service_switch": false, "full_P0_passed": false})
	// Parent verifies this exact original program/PID/start and then SIGKILLs it.
	// The real original timer/observer, not a QA deletion callback, owns cleanup.
	select {}
}

func TestOwnedM534ReadOnlyPrerequisite(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M534_STARTUP") != "debian12-declared-original-protection-and-independent-recovery" {
		t.Skip("fixed owned prerequisite only")
	}
	scope, e := intrusionM534Machine()
	if e != nil {
		t.Fatal(e)
	}
	program, e := intrusionBackendProgramRead(scope.base+"/executor.test", false)
	if e != nil {
		t.Fatal(e)
	}
	s := New(Config{SystemRoot: "/", SecurityDir: scope.base + "/security"})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	stock, e := s.readIntrusionStartupStock(ctx)
	if e != nil {
		t.Fatal(e)
	}
	root, e := os.OpenRoot(scope.base)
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
