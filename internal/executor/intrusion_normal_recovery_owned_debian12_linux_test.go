//go:build linux

package executor

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"local/panel/internal/core"
)

const intrusionM512QA = "/var/lib/panel-m511-qa/m512-normal-control-v1"

func intrusionM512Machine() error {
	host, e := os.Hostname()
	boot, b := os.ReadFile("/proc/sys/kernel/random/boot_id")
	exe, x := os.Executable()
	ns, n := os.Readlink("/proc/self/ns/net")
	if e != nil || b != nil || x != nil || n != nil || host != "lima-panel-managed-m511-debian12" || string(boot) != intrusionM511ManagerBoot+"\n" || exe != filepath.Join(intrusionM512QA, "executor.test") || os.Geteuid() != 0 || ns != "net:[4026531840]" {
		return fmt.Errorf("fixed normal M512 host/boot/program/network namespace")
	}
	return nil
}
func intrusionM512Optin(t *testing.T) {
	t.Helper()
	if os.Getenv("PANEL_OWNED_M512_NATIVE") != "debian12-normal-original-recovery" {
		t.Skip("fixed owned normal original recovery")
	}
	if e := intrusionM512Machine(); e != nil {
		t.Fatal(e)
	}
}
func intrusionM512Service(t *testing.T) (*Service, *os.File, intrusionBackendGuard, []byte) {
	t.Helper()
	intrusionM512Optin(t)
	s := New(Config{SystemRoot: "/", SecurityDir: filepath.Join(intrusionM512QA, "security")})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	lock, e := s.intrusionMutationLockContext(ctx)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { lock.Close() })
	g, raw, e := s.intrusionBackendGuardPending()
	if e != nil {
		t.Fatal(e)
	}
	return s, lock, g, raw
}
func intrusionM512Save(t *testing.T, leaf string, v any) {
	t.Helper()
	intrusionM507Save(t, intrusionM512QA, leaf, v)
}
func intrusionM512Observer() int {
	base := intrusionM512QA
	fail := func(err any) int { fmt.Fprintln(os.Stderr, err); return 1 }
	if intrusionM512Machine() != nil || len(os.Args) != 3 {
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
		return intrusionBackendExclusiveWrite(security, "m512-observer-live-unit.txt", []byte(live))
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

func TestOwnedM512NormalStageProducer(t *testing.T) {
	intrusionM512Optin(t)
	base := intrusionM512QA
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
	pid, start := p.Observation.Legacy.PID, p.Observation.Legacy.ProcessStart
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

func TestOwnedM512NormalOldDaemonDeath(t *testing.T) {
	s, lock, g, raw := intrusionM512Service(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	_, e := s.cleanupIntrusionTarget(ctx, lock, g, raw)
	cancel()
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel = context.WithTimeout(context.Background(), 30*time.Second)
	o, operationErr := s.detachIntrusionTarget(ctx, lock, g, raw)
	o.Close()
	cancel()
	if operationErr == nil {
		t.Fatal("old actual daemon completed despite SIGKILL")
	}
	state, e := s.intrusionOriginalProcessGone(g.Kernel.CurrentTiming.PID, g.Kernel.CurrentTiming.ProcessStart)
	if e != nil {
		t.Fatal(e)
	}
	module := filepath.Join(s.Config.SecurityDir, intrusionBackendTicketDirectory, intrusionBackendOperationName(g))
	data, e := os.ReadFile(filepath.Join(module, "target-detach.result.json"))
	if e != nil || len(data) != 0 {
		t.Fatal("original empty result changed", e)
	}
	intrusionM512Save(t, "old-daemon-result.json", map[string]any{"passed": true, "job": g.ID, "attempt": g.Attempt, "original_PID": g.Kernel.CurrentTiming.PID, "original_start": g.Kernel.CurrentTiming.ProcessStart, "original_operation_error": operationErr.Error(), "old_identity_state": state, "single_direct_detach_call_in_test": true, "original_result_SHA256": hardeningJournalDigest(data), "normal_systemd_no_adapter": true, "Core_API": false})
}

type intrusionM512ControlInput struct{ ID, Attempt, Control, GuardSHA256, ProgramSHA256 string }

func TestOwnedM512NormalRecoveryCut(t *testing.T) {
	s, lock, g, raw := intrusionM512Service(t)
	control := core.ID()
	exe, _ := os.Executable()
	program, e := intrusionBackendProgramRead(exe, false)
	if e != nil {
		t.Fatal(e)
	}
	in := intrusionM512ControlInput{g.ID, g.Attempt, control, hardeningJournalDigest(raw), program.SHA256}
	intrusionM512Save(t, "recovery-ready.json", in)
	until := time.Now().Add(5 * time.Second)
	for {
		data, e := os.ReadFile(filepath.Join(intrusionM512QA, "recovery-go"))
		if e == nil && string(data) == "original-control-once\n" {
			break
		}
		if time.Now().After(until) {
			t.Fatal("own cut orchestrator readiness")
		}
		time.Sleep(20 * time.Millisecond)
	}
	result, e := s.repairIntrusionLegacyRejoined(context.Background(), lock, g, raw, control)
	t.Fatalf("recovery producer survived owned checkpoint cut: %s %v", result.State, e)
}
func TestOwnedM512NormalRecoveryContinue(t *testing.T) {
	s, lock, g, raw := intrusionM512Service(t)
	data, e := os.ReadFile(filepath.Join(intrusionM512QA, "recovery-ready.json"))
	var in intrusionM512ControlInput
	if e != nil || len(data) > 8192 || decodeIntrusionV2JSON(data, &in) != nil || in.ID != g.ID || in.Attempt != g.Attempt || in.GuardSHA256 != hardeningJournalDigest(raw) || !core.ValidID(in.Control) {
		t.Fatal("original control input", e)
	}
	root, e := s.intrusionRejoinRoot(g, false)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	before, e := intrusionRejoinInventory(root, "")
	if e != nil {
		t.Fatal(e)
	}
	run, inspect := s.Config.Run, s.Config.Inspect
	calls := 0
	s.Config.Run = func(context.Context, string, ...string) (string, error) {
		calls++
		t.Fatal("same original control replayed RPC")
		return "", nil
	}
	s.Config.Inspect = s.Config.Run
	for i := 0; i < 2; i++ {
		old, e := s.repairIntrusionLegacyRejoined(context.Background(), lock, g, raw, in.Control)
		if e != nil || old.State != "checkpoint_prepared_requires_new_explicit_control" || old.Checkpoint == nil || old.Dispatch != nil || old.Result != nil || old.MutationSentThisCall || calls != 0 {
			t.Fatal("old checkpoint not preserved as explicit unknown", old.State, e)
		}
	}
	s.Config.Run, s.Config.Inspect = run, inspect
	again, e := intrusionRejoinInventory(root, "")
	if e != nil || !reflect.DeepEqual(before, again) {
		t.Fatal("same control refreshed raw metadata", e)
	}
	fresh, e := s.repairIntrusionLegacyRejoined(context.Background(), lock, g, raw, core.ID())
	if e != nil {
		t.Fatal("actual normal manager default repair", e)
	}
	if fresh.Result == nil || !fresh.Result.NativeCommitConfirmed || !fresh.MutationSentThisCall || fresh.Result.OriginalResultState != "partial_unknown" || fresh.OriginalGuardReleased || fresh.GlobalTerminalWritten || len(fresh.Checkpoint.PriorPins) != 4 {
		t.Fatal("normal repair lost prior or old unknown", fresh.State)
	}
	o, e := s.observeIntrusionBackendRejoined(context.Background(), lock, g, raw)
	if e != nil {
		t.Fatal("normal strict rejoined", e)
	}
	defer o.Close()
	if o.MutationAuthorized || o.HistoricalDetachConfirmed || o.Original.Result != nil || o.Original.ResultState != "partial_unknown" || o.CurrentKernel.TargetPresent {
		t.Fatal("history or old target changed")
	}
	prior, e := intrusionRejoinInventory(root, fresh.Checkpoint.ControlID)
	if e != nil || !reflect.DeepEqual(prior, before) {
		t.Fatal("later control rewrote old cut history", e)
	}
	// Actual normal service identity is now independently verified by the same
	// fixed default reader used during repair, no constructed manager callback.
	manager, e := s.readIntrusionRejoinManager(context.Background(), o.Current)
	if e != nil || manager != fresh.Result.Manager {
		t.Fatal("actual manager changed", e)
	}
	blocked := map[string]bool{}
	for _, pair := range [][2]string{{"tcp4", "127.0.0.3"}, {"tcp6", "2001:db8::3"}} {
		destination := "127.0.0.1:22"
		if pair[0] == "tcp6" {
			destination = "[::1]:22"
		}
		dial := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(pair[1])}}
		conn, e := dial.Dial(pair[0], destination)
		if e == nil {
			conn.Close()
			t.Fatal("banned source connected after repair", pair[0])
		}
		blocked[pair[0]] = true
	}
	intrusionM512Save(t, "normal-recovery-result.json", map[string]any{"passed": true, "job": g.ID, "attempt": g.Attempt, "cut_control": in.Control, "repair": fresh, "strict_rejoined": o, "actual_manager": manager, "normal_systemd_no_adapter": true, "same_control_reads": 2, "same_control_RPCs": calls, "cut_control_original_metadata_unchanged": true, "old_empty_result_preserved_unknown": true, "both_TCP_sources_blocked_after_repair": blocked, "Core_API": false, "global_terminal_written": false, "full_P0_passed": false})
}
