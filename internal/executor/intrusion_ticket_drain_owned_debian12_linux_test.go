//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

const intrusionM497QA = "/var/lib/panel-m493-qa/native-ticket-drain-v4"

type intrusionM497ObserverInput struct {
	ID, Attempt, ProgramSHA256, GuardSHA256 string
}

func intrusionM497Machine() error {
	host, e := os.Hostname()
	boot, be := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil || be != nil || host != "lima-panel-backend-m493-debian12" || string(boot) != "3ae4fe33-de61-4a02-8021-b042a1a88257\n" || os.Geteuid() != 0 {
		return fmt.Errorf("exact private M497 QA machine/boot required")
	}
	return nil
}

// Test executable only: fixed machine, fixed original input and fixed root.
// The production binary has no QA root selector or fault/observer bypass.
func intrusionM497Observer() int { return intrusionOwnedBackendObserver(intrusionM497QA) }

func intrusionOwnedBackendObserver(base string) int {
	fail := func(err any) int { fmt.Fprintln(os.Stderr, err); return 1 }
	if intrusionM497Machine() != nil || len(os.Args) != 3 {
		return fail("private observer machine/arguments")
	}
	id, attempt, err := intrusionBackendRecoveryKeyParts(os.Args[2])
	if err != nil {
		return fail(err)
	}
	program, err := intrusionBackendProgramRead(filepath.Join(base, "executor.test"), false)
	if err != nil {
		return fail(err)
	}
	root, err := intrusionBackendProgramParent(base)
	if err != nil {
		return fail(err)
	}
	defer root.Close()
	record, err := hardeningReadBackupLimit(root, "observer-input.json", filepath.Join(base, "observer-input.json"), true, 8192)
	var in intrusionM497ObserverInput
	if err != nil || !record.existed || record.mode != 0600 || decodeIntrusionV2JSON(record.data, &in) != nil || in.ID != id || in.Attempt != attempt || in.ProgramSHA256 != program.SHA256 || !intrusionBackendDigestValid(in.GuardSHA256) {
		return fail("private original observer input invalid")
	}
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(base, "security")})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	validate := func(ctx context.Context, a intrusionBackendArm) error {
		if a.GuardSHA256 != in.GuardSHA256 {
			return fmt.Errorf("private original guard changed")
		}
		if e := s.requireIntrusionBackendObserverUnit(ctx, a); e != nil {
			return e
		}
		live, e := s.Config.Run(ctx, "/usr/bin/systemctl", "show", intrusionBackendObserverUnit(id, attempt), "--property="+intrusionBackendObserverServiceProperties)
		if e != nil {
			return e
		}
		security, e := os.OpenRoot(s.Config.SecurityDir)
		if e != nil {
			return e
		}
		defer security.Close()
		return intrusionBackendExclusiveWrite(security, "m497-observer-live-unit.txt", []byte(live))
	}
	r, err := s.observeIntrusionBackendAt(ctx, id, attempt, program, validate)
	if err != nil {
		return fail(err)
	}
	if err = json.NewEncoder(os.Stdout).Encode(r); err != nil {
		return fail(err)
	}
	if r.State == "not_published" {
		return 0
	}
	return 2
}

func TestOwnedM497Debian12InFlightProducer(t *testing.T) {
	intrusionOwnedInFlightProducer(t, intrusionM497QA)
}

func intrusionOwnedInFlightProducer(t *testing.T, base string) {
	if os.Getenv("PANEL_OWNED_M497_NATIVE") != "debian12-private-original-inflight" {
		t.Skip("explicit fixed private QA producer only")
	}
	if err := intrusionM497Machine(); err != nil {
		t.Fatal(err)
	}
	for _, ns := range []string{"net", "pid", "mnt"} {
		actual, err := os.Readlink("/proc/self/ns/" + ns)
		old := os.Getenv("PANEL_OWNED_M497_HOST_" + strings.ToUpper(ns))
		if err != nil || old == "" || actual == old {
			t.Fatal("private original namespace required", ns)
		}
	}
	path, err := os.Executable()
	if err != nil || path != filepath.Join(base, "executor.test") {
		t.Fatal("fixed private program path", err)
	}
	program, err := intrusionBackendProgramRead(path, false)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), intrusionJobContextKey{}, core.ID()), 85*time.Second)
	defer cancel()
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(base, "security"), StateDir: filepath.Join(base, "state"), SitesDir: filepath.Join(base, "sites"), ConfDir: filepath.Join(base, "conf")})
	pid, start := os.Getenv("PANEL_OWNED_M497_F2B_PID"), os.Getenv("PANEL_OWNED_M497_F2B_START")
	run := s.Config.Run
	s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
		// Explicit private PID adapter only; timer/service replies are REAL.
		if name == "/usr/bin/systemctl" && strings.Join(args, " ") == "show fail2ban.service --property=MainPID,ActiveState" {
			return "MainPID=" + pid + "\nActiveState=active\n", nil
		}
		if name == "/usr/bin/systemd-run" || name == "/usr/bin/systemctl" && len(args) == 3 && args[0] == "show" && strings.HasPrefix(args[1], "panel-intrusion-backend-observe-") {
			// Test-only CLOSED protocol transport to this QA parent. Parent
			// independently derives the one exact arm command and two exact
			// show commands from its original input, validates this producer
			// PID/start/program, and latches a single start before dispatch.
			// No caller-selected command/unit/root or fabricated reply.
			conn, err := net.DialTimeout("unix", filepath.Join(base, "systemd-gate.sock"), time.Second)
			if err != nil {
				return "", err
			}
			defer conn.Close()
			deadline := time.Now().Add(10 * time.Second)
			if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
				deadline = d
			}
			if err = conn.SetDeadline(deadline); err != nil {
				return "", err
			}
			if err = json.NewEncoder(conn).Encode(struct {
				Name string
				Args []string
			}{name, args}); err != nil {
				return "", err
			}
			data, err := io.ReadAll(io.LimitReader(conn, (64<<10)+1))
			var reply struct{ Out, Error string }
			if err != nil || len(data) > 64<<10 || json.Unmarshal(data, &reply) != nil {
				return "", fmt.Errorf("closed private systemd transport unknown: %v", err)
			}
			if reply.Error != "" {
				return reply.Out, fmt.Errorf("closed private systemd transport: %s", reply.Error)
			}
			return reply.Out, nil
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
		t.Fatal("actual original bans/kernel", err)
	}
	g := intrusionBackendGuard{Format: 1, Kind: "legacy-iptables-to-nftables", ID: p.ID, Attempt: core.ID(), StartedAt: core.Now(), Preparation: prepared, Kernel: kernel}
	raw, err := intrusionBackendGuardEncode(g)
	if err != nil {
		t.Fatal(err)
	}
	q, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	in, err := intrusionBackendGuardEncode(intrusionM497ObserverInput{g.ID, g.Attempt, program.SHA256, hardeningJournalDigest(raw)})
	if err != nil || intrusionBackendExclusiveWrite(q, "observer-input.json", in) != nil {
		t.Fatal("original fixed observer input", err)
	}
	if _, err = s.armIntrusionBackendObserver(ctx, lock, g, program); err != nil {
		t.Fatal("actual original arm", err)
	}
	if _, err = s.intrusionBackendGuardStore(lock, g); err != nil {
		t.Fatal(err)
	}
	if err = s.intrusionBackendIntentStore(lock, g, raw, "stage"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.publishIntrusionTicketAction(ctx, lock, g, raw); err != nil {
		t.Fatal("original lease-bound publication", err)
	}
	module := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g), "ticket-action.py")
	call := func(phase string) (string, error) {
		return RunCommand(ctx, "/usr/bin/python3", "-I", "-B", "-c", intrusionProcessIdentityScript+"\n"+intrusionM494TicketProbe, pid, start, phase, module)
	}
	if out, e := call("stage"); e != nil {
		t.Fatal("actual stage", e, out)
	}
	if err = s.intrusionBackendIntentStore(lock, g, raw, "transfer"); err != nil {
		t.Fatal(err)
	}
	ready, err := intrusionBackendGuardEncode(map[string]string{"ID": g.ID, "Attempt": g.Attempt, "module": module, "guard_sha256": hardeningJournalDigest(raw)})
	if err != nil || intrusionBackendExclusiveWrite(q, "dispatch-ready.json", ready) != nil {
		t.Fatal("dispatch-ready", err)
	}
	until := time.Now().Add(5 * time.Second)
	for {
		if data, e := q.ReadFile("dispatch-go"); e == nil && string(data) == "original-once\n" {
			break
		}
		if time.Now().After(until) {
			t.Fatal("original orchestrator dispatch handshake")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Parent kills exactly this original producer while the real daemon holds
	// the SH lease and a permission event. A late response is not resubmitted.
	out, err := call("handoff")
	t.Fatalf("original producer survived owned SIGKILL boundary: %v %s", err, out)
}
