//go:build linux

package executor

import (
	"bufio"
	"context"
	_ "embed"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

const intrusionM515QA = "/var/lib/panel-m511-qa/m515-normal-static-v3"

//go:embed testdata/m515-current-gate-rpc.py
var intrusionM515GateRPC string

// Fixed compiled normal-service qualification only. This is not exposed by
// the resident Root or HTTP. No native orphan dispatch or global completion.
func TestOwnedM515NormalCurrentStaticAndDeadlineProducer(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M515_STATIC") != "debian12-normal-current-static" {
		t.Skip("fixed normal static qualification")
	}
	host, e := os.Hostname()
	boot, b := os.ReadFile("/proc/sys/kernel/random/boot_id")
	exe, x := os.Executable()
	if e != nil || b != nil || x != nil || host != "lima-panel-managed-m511-debian12" || string(boot) != intrusionM511ManagerBoot+"\n" || exe != filepath.Join(intrusionM515QA, "executor.test") || os.Geteuid() != 0 || intrusionTargetNetNS() != 4026531840 {
		t.Fatal("fixed normal identity")
	}
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(intrusionM512QA, "security")})
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Second)
	defer cancel() // two separate <=30s leases; original observer unchanged
	lock, e := s.intrusionMutationLockContext(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer lock.Close()
	g, raw, e := s.intrusionBackendGuardPending()
	if e != nil {
		t.Fatal(e)
	}
	if e = s.intrusionBackendGuardRequire(lock, g, raw); e != nil {
		t.Fatal(e)
	}
	boundary, e := s.readIntrusionBackendRecoveryRecords(ctx, lock, g, raw, func(module *os.Root, binding intrusionTicketBinding) (intrusionBackendPhaseObservation, *intrusionTargetOriginEvidence, error) {
		_, e := s.readIntrusionRejoinHistory(module, g, raw)
		return intrusionBackendPhaseObservation{}, nil, e
	})
	if e != nil {
		t.Fatal(e)
	}
	defer boundary.Close()
	current, e := s.observeIntrusionBackend(ctx)
	if e != nil || len(current.Timing.Bans) != 1 || !strings.HasPrefix(current.Timing.Bans[0], "127.0.0.9 \t") {
		t.Fatal("actual nonempty SSH ban precondition", e, current.Timing)
	}
	manager, e := s.readIntrusionRejoinManager(ctx, current)
	if e != nil {
		t.Fatal(e)
	}
	program, e := intrusionBackendProgramRead(exe, false)
	if e != nil {
		t.Fatal(e)
	}
	stat, e := os.ReadFile("/proc/self/stat")
	if e != nil {
		t.Fatal(e)
	}
	workerStart := strings.Fields(string(stat)[strings.LastIndex(string(stat), ") ")+2:])[19]
	p, e := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if e != nil {
		t.Fatal(e)
	}
	var originals []intrusionCurrentTicket
	var modules []string
	for round := 0; round < 2; round++ {
		var clock unix.Timespec
		if e = unix.ClockGettime(unix.CLOCK_BOOTTIME, &clock); e != nil {
			t.Fatal(e)
		}
		spec := intrusionCurrentGateSpec{Format: 2, ID: g.ID, Attempt: g.Attempt, Control: core.ID(), GuardSHA256: hardeningJournalDigest(raw), Boot: p.BootID, SecurityDir: s.Config.SecurityDir, Manager: manager, Version: current.Legacy.Version, Legacy: current.Legacy.Recipe, WorkerPID: strconv.Itoa(os.Getpid()), WorkerStart: workerStart, Worker: program, NetNS: intrusionTargetNetNS(), IssuedBoottimeNS: clock.Nano(), DeadlineBoottimeNS: clock.Nano() + intrusionCurrentGateLifetimeNS}
		module, binding, e := renderIntrusionCurrentGate(g, raw, current, spec)
		if e != nil {
			t.Fatal(e)
		}
		listener, e := net.ListenUnix("unix", &net.UnixAddr{Name: "@" + intrusionCurrentGateAddress(g, spec.Control), Net: "unix"})
		if e != nil {
			t.Fatal(e)
		}
		listener.SetDeadline(time.Now().Add(8 * time.Second))
		control, old, e := s.prepareIntrusionCurrentControl(ctx, lock, g, raw, current, spec, &boundary)
		if e != nil || old != nil || control == nil {
			t.Fatal("durable new original control", e, old)
		}
		defer control.Close()
		path := control.intent.ModulePath
		replies := map[string]string{}
		for _, phase := range []string{"stage", "begin"} {
			if e = control.before(phase); e != nil {
				t.Fatal(e)
			}
			out, e := RunCommand(ctx, "/usr/bin/python3", "-I", "-B", "-c", intrusionProcessIdentityScript+"\n"+intrusionM515GateRPC, current.Legacy.PID, current.Legacy.ProcessStart, phase, path)
			if e != nil {
				t.Fatal(phase, e, out)
			}
			if e = control.after(phase, out); e != nil {
				t.Fatal(e)
			}
			replies[phase] = out
		}
		conn, e := listener.AcceptUnix()
		listener.Close()
		if e != nil {
			t.Fatal(e)
		}
		fd, e := conn.SyscallConn()
		if e != nil {
			t.Fatal(e)
		}
		var credential *unix.Ucred
		var peerErr error
		if e = fd.Control(func(fd uintptr) {
			credential, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		}); e != nil || peerErr != nil || credential == nil || strconv.Itoa(int(credential.Pid)) != manager.PID || credential.Uid != 0 || credential.Gid != 0 {
			t.Fatal("normal peer", e, peerErr)
		}
		scanner := bufio.NewScanner(conn)
		scanner.Buffer(make([]byte, 1024), 256<<10)
		read := func(phase string) intrusionCurrentFrame {
			t.Helper()
			conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			if !scanner.Scan() {
				t.Fatal("frame", scanner.Err())
			}
			var now unix.Timespec
			unix.ClockGettime(unix.CLOCK_BOOTTIME, &now)
			frame, e := intrusionCurrentFrameDecode(append([]byte{}, scanner.Bytes()...), spec, core.Hash(string(module)), phase, now.Nano())
			if e != nil {
				t.Fatal(e, string(scanner.Bytes()))
			}
			return frame
		}
		ready := read("ready")
		if len(ready.Rows) != 1 || ready.Rows[0].IP != "127.0.0.9" {
			t.Fatal("actual current ticket")
		}
		if round == 0 {
			originals = ready.Rows
		} else if !reflect.DeepEqual(originals, ready.Rows) {
			t.Fatal("original actual ticket identity or lifetime changed")
		}
		ob, proof, e := s.observeIntrusionCurrentLocked(ctx, spec, core.Hash(string(module)), ready)
		if e != nil || !intrusionRejoinedStaticEqual(p.Observation, ob) || !reflect.DeepEqual(current, ob) {
			t.Fatal("complete static under actual two locks", e)
		}
		if _, e = conn.Write([]byte("{\"operation\":\"check\"}\n")); e != nil {
			t.Fatal(e)
		}
		checked := read("checked")
		if !reflect.DeepEqual(ready.Rows, checked.Rows) || !reflect.DeepEqual(ready.Wire, checked.Wire) {
			t.Fatal("actual timing drift")
		}
		// Actual GET of helper identity above must belong to THIS SourceFileLoader
		// module, not the earlier round's globals.
		modules = append(modules, path)
		if len(modules) == 2 && filepath.Base(modules[0]) == filepath.Base(modules[1]) {
			t.Fatal("shared loader basename")
		}
		evidence := map[string]any{"round": round, "spec": spec, "module_path": path, "module_SHA256": core.Hash(string(module)), "binding_SHA256": core.Hash(string(binding)), "ready": ready, "checked": checked, "static_proof": proof, "full_observation": ob, "RPC_replies": replies, "durable_original_control_intent": control.intent, "no_native_mutation": true, "not_Core_API_or_global_recovery": true}
		intrusionM507Save(t, intrusionM515QA, "round-"+strconv.Itoa(round)+"-ready.json", evidence)
		if round == 0 {
			if _, e = conn.Write([]byte("{\"operation\":\"release\"}\n")); e != nil {
				t.Fatal(e)
			}
		}
		conn.SetReadDeadline(time.Now().Add(35 * time.Second))
		one := make([]byte, 1)
		n, e := conn.Read(one)
		conn.Close()
		if n != 0 || e == nil {
			t.Fatal("gate did not close", n, e)
		}
		var ended unix.Timespec
		unix.ClockGettime(unix.CLOCK_BOOTTIME, &ended)
		if round == 1 && ended.Nano() < spec.DeadlineBoottimeNS {
			t.Fatal("fixed natural30 deadline ended early")
		}
		if e = s.requireIntrusionCurrentPrior(g, control); e != nil {
			t.Fatal(e)
		}
		// Ordinary getters only AFTER release. One inspection may race the exact
		// mapping removal; bounded read observations do not reissue any mutation.
		until := time.Now().Add(3 * time.Second)
		for {
			out, e := s.Config.Inspect(ctx, "/usr/bin/python3", "-I", "-B", "-c", intrusionReadOnlyBatchScript, manager.PID, "legacy-action")
			if e == nil {
				v, e := intrusionLegacyActionDecode([]byte(out), manager.PID, manager.Start)
				if e == nil && reflect.DeepEqual(v, current.Legacy) {
					break
				}
			}
			if time.Now().After(until) {
				t.Fatal("original mapping not restored", e)
			}
			time.Sleep(20 * time.Millisecond)
		}
		again, e := s.observeIntrusionBackend(ctx)
		if e != nil || !reflect.DeepEqual(again, current) {
			t.Fatal("original live bans/config after lease", e)
		}
		m, e := s.readIntrusionRejoinManager(ctx, again)
		if e != nil || m != manager {
			t.Fatal("actual manager changed", e)
		}
		evidence["ended_boottime_ns"] = ended.Nano()
		evidence["original_ticket_lifetime_preserved"] = true
		evidence["same_real_manager_after"] = m
		originalStatus, e := readIntrusionRejoinStatus(control.record, g, raw, spec.Control)
		if e != nil || len(originalStatus.CurrentControlRecords) != 5 {
			t.Fatal("original current records", e, originalStatus)
		}
		// Exact existing control path is observe-only; no daemon/kernel reads.
		originalRun, originalInspect := s.Config.Run, s.Config.Inspect
		s.Config.Run = func(context.Context, string, ...string) (string, error) {
			t.Fatal("same original control attempted Run")
			return "", nil
		}
		s.Config.Inspect = func(context.Context, string, ...string) (string, error) {
			t.Fatal("same original control attempted Inspect")
			return "", nil
		}
		status, e := s.repairIntrusionLegacyRejoined(ctx, lock, g, raw, spec.Control)
		s.Config.Run, s.Config.Inspect = originalRun, originalInspect
		if e != nil || !reflect.DeepEqual(status, originalStatus) || status.MutationSentThisCall || status.OriginalGuardReleased {
			t.Fatal("same original control replay", e, status)
		}
		evidence["same_control_original_only_no_RPC_kernel"] = status
		intrusionM507Save(t, intrusionM515QA, "round-"+strconv.Itoa(round)+"-finished.json", evidence)
	}
	intrusionM507Save(t, intrusionM515QA, "producer-result.json", map[string]any{"passed": true, "rounds": 2, "modules": modules, "original_tickets": originals, "original_guard_SHA256": hardeningJournalDigest(raw), "natural30s_deadline_without_worker_death": true, "ordinary_parser_stays_strict": true, "full_static_under_actual_locks": true, "full_P0_passed": false, "normal_product_recovery_passed": false})
}
