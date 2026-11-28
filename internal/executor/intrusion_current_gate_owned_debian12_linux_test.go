//go:build linux

package executor

import (
	"bufio"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

const intrusionM514QA = "/var/lib/panel-m511-qa/m514-normal-current-gate-v1"

//go:embed testdata/m514-current-gate-rpc.py
var intrusionM514GateRPC string

type intrusionM514Frame struct {
	Format       int                  `json:"format"`
	ID           string               `json:"id"`
	Attempt      string               `json:"attempt"`
	Control      string               `json:"control"`
	GuardSHA256  string               `json:"guard_sha256"`
	ModuleSHA256 string               `json:"module_sha256"`
	Phase        string               `json:"phase"`
	Deadline     int64                `json:"deadline_boottime_ns"`
	NetNS        uint64               `json:"netns"`
	PID          string               `json:"pid"`
	Start        string               `json:"start"`
	Rows         []json.RawMessage    `json:"rows"`
	Wire         intrusionLiveBanWire `json:"wire"`
}

// Compiled private normal-service producer only. It holds no kernel mutation
// authority and deliberately stays connected for an external actual SIGKILL.
// The original M512 guard and observer executable are never replaced.
func TestOwnedM514NormalCurrentLeaseProducer(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M514_GATE") != "debian12-normal-current-lease" {
		t.Skip("fixed normal current lease producer")
	}
	host, e := os.Hostname()
	boot, b := os.ReadFile("/proc/sys/kernel/random/boot_id")
	exe, x := os.Executable()
	ns, n := os.Readlink("/proc/self/ns/net")
	if e != nil || b != nil || x != nil || n != nil || os.Geteuid() != 0 || host != "lima-panel-managed-m511-debian12" || string(boot) != intrusionM511ManagerBoot+"\n" || exe != filepath.Join(intrusionM514QA, "executor.test") || ns != "net:[4026531840]" {
		t.Fatal("fixed normal machine/program/namespace")
	}
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(intrusionM512QA, "security")})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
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
	if _, e = s.intrusionOriginalProcessGone(g.Kernel.CurrentTiming.PID, g.Kernel.CurrentTiming.ProcessStart); e != nil {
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
	if e != nil {
		t.Fatal(e)
	}
	if len(current.Timing.Bans) != 0 {
		t.Fatal("new normal zero-ban gate precondition changed")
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
	cut := strings.LastIndex(string(stat), ") ")
	if cut < 0 {
		t.Fatal("own process stat")
	}
	fields := strings.Fields(string(stat)[cut+2:])
	if len(fields) <= 19 || !intrusionProcessTicksValid(fields[19]) {
		t.Fatal("own process lifetime")
	}
	workerStart := fields[19]
	var clock unix.Timespec
	if e = unix.ClockGettime(unix.CLOCK_BOOTTIME, &clock); e != nil {
		t.Fatal(e)
	}
	p, e := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if e != nil {
		t.Fatal(e)
	}
	spec := intrusionCurrentGateSpec{Format: 1, ID: g.ID, Attempt: g.Attempt, Control: core.ID(), GuardSHA256: hardeningJournalDigest(raw), Boot: p.BootID, SecurityDir: s.Config.SecurityDir, Manager: manager, Version: current.Legacy.Version, Legacy: current.Legacy.Recipe, WorkerPID: strconv.Itoa(os.Getpid()), WorkerStart: workerStart, Worker: program, NetNS: intrusionTargetNetNS(), IssuedBoottimeNS: clock.Nano(), DeadlineBoottimeNS: clock.Nano() + intrusionCurrentGateLifetimeNS}
	module, binding, e := renderIntrusionCurrentGate(g, raw, current, spec)
	if e != nil {
		t.Fatal(e)
	}
	listener, e := net.ListenUnix("unix", &net.UnixAddr{Name: "@" + intrusionCurrentGateAddress(g, spec.Control), Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	defer listener.Close()
	listener.SetDeadline(time.Now().Add(8 * time.Second))
	root, e := s.intrusionJournalRoot()
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	dir, _, e := intrusionBackendOpenPrivate(root, intrusionCurrentGateDirectory, true)
	if e != nil {
		t.Fatal(e)
	}
	defer dir.Close()
	op, _, e := intrusionBackendOpenPrivate(dir, intrusionBackendOperationName(g), true)
	if e != nil {
		t.Fatal(e)
	}
	defer op.Close()
	control, created, e := intrusionBackendOpenPrivate(op, spec.Control, true)
	if e != nil || !created {
		t.Fatal("fresh private gate control", e)
	}
	defer control.Close()
	specRaw, _ := json.MarshalIndent(spec, "", "  ")
	if e = intrusionBackendExclusiveWrite(control, "lease-spec.json", append(specRaw, '\n')); e != nil {
		t.Fatal(e)
	}
	if e = intrusionBackendExclusiveWrite(control, "current-action.py", module); e != nil {
		t.Fatal(e)
	}
	if e = intrusionBackendExclusiveWrite(control, "binding.json", binding); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(s.Config.SecurityDir, intrusionCurrentGateDirectory, intrusionBackendOperationName(g), spec.Control, "current-action.py")
	// Only fixed test commands, using the same actual socket peer identity guard.
	replies := map[string]string{}
	for _, phase := range []string{"stage", "begin"} {
		out, e := RunCommand(ctx, "/usr/bin/python3", "-I", "-B", "-c", intrusionProcessIdentityScript+"\n"+intrusionM514GateRPC, current.Legacy.PID, current.Legacy.ProcessStart, phase, path)
		if e != nil {
			t.Fatal("actual normal gate RPC", phase, e, out)
		}
		replies[phase] = out
	}
	conn, e := listener.AcceptUnix()
	if e != nil {
		t.Fatal(e)
	}
	defer conn.Close()
	fd, e := conn.SyscallConn()
	if e != nil {
		t.Fatal(e)
	}
	var credential *unix.Ucred
	var peerErr error
	if e = fd.Control(func(fd uintptr) {
		credential, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); e != nil || peerErr != nil || credential == nil || strconv.Itoa(int(credential.Pid)) != manager.PID || credential.Uid != 0 || credential.Gid != 0 {
		t.Fatal("actual normal gate peer", e, peerErr)
	}
	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 1024), 256<<10)
	read := func(phase string) intrusionM514Frame {
		t.Helper()
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		if !scanner.Scan() {
			t.Fatal("current gate frame", scanner.Err())
		}
		var frame intrusionM514Frame
		data := append([]byte{}, scanner.Bytes()...)
		if decodeIntrusionV2JSON(data, &frame) != nil || frame.Format != 1 || frame.ID != g.ID || frame.Attempt != g.Attempt || frame.Control != spec.Control || frame.GuardSHA256 != spec.GuardSHA256 || frame.ModuleSHA256 != core.Hash(string(module)) || frame.Phase != phase || frame.NetNS != spec.NetNS || frame.PID != manager.PID || frame.Start != manager.Start || frame.Deadline != spec.DeadlineBoottimeNS || frame.Rows == nil || frame.Wire.Bans == nil {
			t.Fatal("current gate frame not bound", string(data))
		}
		wireRaw, wireErr := json.Marshal(frame.Wire)
		if wireErr != nil {
			t.Fatal(wireErr)
		}
		if _, e := intrusionLiveBansDecode(wireRaw, manager.PID, manager.Start); e != nil {
			t.Fatal(e)
		}
		return frame
	}
	ready := read("ready")
	if len(ready.Rows) != 0 || len(ready.Wire.Bans) != 0 {
		t.Fatal("normal gate changed original current-empty precondition")
	}
	if _, e = conn.Write([]byte("{\"operation\":\"check\"}\n")); e != nil {
		t.Fatal(e)
	}
	checked := read("checked")
	out := map[string]any{"ready": true, "normal_root_producer": os.Getpid(), "start_ticks": workerStart, "program_SHA256": program.SHA256, "original_job": g.ID, "original_attempt": g.Attempt, "original_guard_SHA256": spec.GuardSHA256, "control": spec.Control, "spec": spec, "module_SHA256": core.Hash(string(module)), "binding_SHA256": core.Hash(string(binding)), "control_path": filepath.Dir(path), "actual_normal_peer_PID": credential.Pid, "ready_frame": ready, "checked_frame": checked, "actual_RPC_replies": replies, "normal_systemd_no_adapter": true, "no_kernel_mutation": true, "global_terminal_written": false, "full_P0_passed": false}
	intrusionM507Save(t, intrusionM514QA, "normal-gate-ready.json", out)
	// External owned parent will kill THIS original producer. No test hook or
	// public bypass is added to the resident program for this signal.
	conn.SetReadDeadline(time.Now().Add(25 * time.Second))
	buffer := make([]byte, 1)
	_, e = conn.Read(buffer)
	t.Fatal(fmt.Sprintf("normal current gate producer survived expected original SIGKILL: %v", e))
}
