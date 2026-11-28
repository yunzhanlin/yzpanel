//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

// Constructed filesystem/command-free fixture with original Debian packet
// shapes. Its timestamps are fixture identities, not natural ban evidence.
func intrusionBackendGuardFixture(t *testing.T) (*Service, *os.File, intrusionBackendGuard) {
	t.Helper()
	s, p := intrusionBackendFixture(t)
	p.StartedAt = core.Now()
	lock, err := s.intrusionMutationLock()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lock.Close() })
	raw, err := s.intrusionBackendPlanStore(lock, p)
	if err != nil {
		t.Fatal(err)
	}
	boot := s.systemPath("/proc/sys/kernel/random/boot_id")
	if err = os.MkdirAll(filepath.Dir(boot), 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(boot, []byte(p.BootID+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// Use one constructed model instant for the prepared record and guard.
	// Production time validation remains unchanged.
	g := intrusionBackendGuard{Format: 1, Kind: "legacy-iptables-to-nftables", ID: p.ID, Attempt: core.ID(), StartedAt: p.StartedAt, Preparation: raw, Kernel: intrusionBackendKernelObservation{SaveIPv4: bytes.Clone(intrusionLegacySave4), SaveIPv6: bytes.Clone(intrusionLegacySave6), NftRuleset: intrusionLegacyRulesetFixture(t), NftTables: []byte(`{"nftables":[{"table":{"family":"ip","name":"filter","handle":1}},{"table":{"family":"ip6","name":"filter","handle":1}}]}`), CurrentTiming: p.Observation.Timing}}
	g.Kernel.CurrentTiming.Bans = []string{"127.0.0.3 \t2026-11-05 06:00:00 + 600 = 2026-11-05 06:10:00", "2001:db8::3 \t2026-11-05 06:00:00 + 600 = 2026-11-05 06:10:00"}
	g, err = intrusionBackendGuardDerive(g)
	if err != nil {
		_, decodeErr := intrusionBackendPlanDecode(raw, p.ID)
		t.Fatalf("guard fixture: plan=%q guard=%q planSHA=%s decode=%v derive=%v", p.StartedAt, g.StartedAt, hardeningJournalDigest(raw), decodeErr, err)
	}
	s.Config.Run = func(context.Context, string, ...string) (string, error) {
		t.Fatal("guard dispatched runtime command")
		return "", nil
	}
	s.Config.Inspect = s.Config.Run
	return s, lock, g
}

func TestIntrusionBackendGuardSealsCurrentKernelAndIndependentAttempt(t *testing.T) {
	_, _, g := intrusionBackendGuardFixture(t)
	raw, err := intrusionBackendGuardEncode(g)
	if err != nil {
		t.Fatal(err)
	}
	got, err := intrusionBackendGuardDecode(raw)
	if err != nil || !reflect.DeepEqual(got, g) || len(g.Kernel.CurrentTiming.Bans) != 2 {
		t.Fatal("complete original guard rejected", err)
	}
	plan, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil || plan.MutationAuthorized || len(plan.Observation.Timing.Bans) != 0 {
		t.Fatal("prepared history became current ban authority", err)
	}
	for name, change := range map[string]func(*intrusionBackendGuard){
		"format":         func(g *intrusionBackendGuard) { g.Format++ },
		"kind":           func(g *intrusionBackendGuard) { g.Kind = "configure" },
		"path":           func(g *intrusionBackendGuard) { g.ID = "../escape" },
		"job-is-attempt": func(g *intrusionBackendGuard) { g.Attempt = g.ID },
		"bad-attempt":    func(g *intrusionBackendGuard) { g.Attempt = "attempt" },
		"earlier-time":   func(g *intrusionBackendGuard) { g.StartedAt = "2001-01-01T00:00:00Z" },
		"preparation":    func(g *intrusionBackendGuard) { g.Preparation = append(g.Preparation, ' ') },
		"old-timing":     func(g *intrusionBackendGuard) { g.Kernel.CurrentTiming.Bans = []string{} },
		"foreign-peer":   func(g *intrusionBackendGuard) { g.Kernel.CurrentTiming.PID = "42" },
		"lifetime":       func(g *intrusionBackendGuard) { g.Kernel.CurrentTiming.ProcessStart += "0" },
		"version":        func(g *intrusionBackendGuard) { g.Kernel.CurrentTiming.Version = "unknown" },
		"partial-save":   func(g *intrusionBackendGuard) { g.Kernel.SaveIPv4 = []byte("partial") },
		"partial-nft":    func(g *intrusionBackendGuard) { g.Kernel.NftRuleset = []byte(`{"nftables":[]}`) },
		"target-collision": func(g *intrusionBackendGuard) {
			g.Kernel.NftTables = []byte(`{"nftables":[{"table":{"family":"inet","name":"f2b-table","handle":1}}]}`)
		},
		"policy-digest":    func(g *intrusionBackendGuard) { g.Kernel.IPv4.PolicySHA256 = strings.Repeat("0", 64) },
		"ruleset-digest":   func(g *intrusionBackendGuard) { g.Kernel.RulesetSHA256 = strings.Repeat("0", 64) },
		"directory-digest": func(g *intrusionBackendGuard) { g.Kernel.DirectorySHA256 = strings.Repeat("0", 64) },
	} {
		t.Run(name, func(t *testing.T) {
			var changed intrusionBackendGuard
			if json.Unmarshal(raw, &changed) != nil {
				t.Fatal("clone")
			}
			change(&changed)
			bad, _ := intrusionBackendGuardEncode(changed)
			if _, err := intrusionBackendGuardDecode(bad); err == nil {
				t.Fatal("unbound execution evidence accepted")
			}
		})
	}
	if _, err = intrusionBackendGuardDecode(bytes.Repeat([]byte("x"), intrusionBackendGuardBytes+1)); err == nil {
		t.Fatal("capacity bypass")
	}
}

func TestIntrusionBackendGuardUsesExistingCrossModuleLatchAndExclusiveStore(t *testing.T) {
	for _, mode := range []os.FileMode{0700, 0750, 0755} {
		t.Run(mode.String(), func(t *testing.T) {
			s, lock, g := intrusionBackendGuardFixture(t)
			if err := os.Chmod(s.Config.SecurityDir, mode); err != nil {
				t.Fatal(err)
			}
			if _, err := s.intrusionBackendGuardStore(nil, g); err == nil {
				t.Fatal("unlocked publication")
			}
			raw, err := s.intrusionBackendGuardStore(lock, g)
			if err != nil {
				t.Fatal(err)
			}
			pending := filepath.Join(s.Config.SecurityDir, intrusionPendingName)
			before, _ := os.Lstat(pending)
			if before == nil || before.Mode().Perm() != 0600 {
				t.Fatal("private latch missing")
			}
			if s.intrusionPendingAdmission() == nil || s.intrusionJournalRequireClosed() == nil {
				t.Fatal("old admission ignored new guard")
			}
			if _, _, err := s.intrusionJournalPending(); err == nil || errors.Is(err, os.ErrNotExist) {
				t.Fatal("old controller interpreted guard as old plan or absence")
			}
			if err := s.intrusionBackendGuardRequire(lock, g, raw); err != nil {
				t.Fatal(err)
			}
			if _, err := s.intrusionBackendGuardStore(lock, g); err == nil {
				t.Fatal("same attempt replay")
			}
			if out, err := s.intrusionBackendIntentsRead(lock, g, raw); err != nil || len(out) != 0 {
				t.Fatal("initial history", err)
			}
			after, _ := os.Lstat(pending)
			current, _ := os.ReadFile(pending)
			shared, _ := os.Stat(s.Config.SecurityDir)
			if !intrusionUpgradeSame(before, after) || !bytes.Equal(current, raw) || shared.Mode().Perm() != mode {
				t.Fatal("read/replay repaired or refreshed guard/shared mode")
			}
		})
	}
}

func TestIntrusionBackendIntentNeverReplaysAmbiguousDispatch(t *testing.T) {
	s, lock, g := intrusionBackendGuardFixture(t)
	raw, err := s.intrusionBackendGuardStore(lock, g)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.intrusionBackendIntentStore(lock, g, raw, "transfer"); err == nil {
		t.Fatal("skipped stage")
	}
	if err := s.intrusionBackendIntentStore(lock, g, raw, "unknown"); err == nil {
		t.Fatal("unknown step")
	}
	for i, step := range intrusionBackendSteps {
		if err := s.intrusionBackendIntentStore(lock, g, raw, step); err != nil {
			t.Fatal(step, err)
		}
		path := filepath.Join(s.Config.SecurityDir, intrusionBackendOperations, intrusionBackendOperationName(g), intrusionBackendIntentName(i))
		before, _ := os.Lstat(path)
		saved, _ := os.ReadFile(path)
		if err := s.intrusionBackendIntentStore(lock, g, raw, step); err == nil {
			t.Fatal("ambiguous original step replayed", step)
		}
		current, err := s.intrusionBackendIntentsRead(lock, g, raw)
		after, _ := os.Lstat(path)
		again, _ := os.ReadFile(path)
		if err != nil || len(current) != i+1 || !intrusionUpgradeSame(before, after) || !bytes.Equal(saved, again) {
			t.Fatal("original evidence changed", step, err)
		}
	}
}

func TestIntrusionBackendOrphanHistoryKeepsCrossModuleAndUpgradeLatch(t *testing.T) {
	for _, kind := range []string{"directory", "empty", "fifo", "link", "partial"} {
		t.Run(kind, func(t *testing.T) {
			s, _, _ := intrusionBackendGuardFixture(t)
			path := filepath.Join(s.Config.SecurityDir, intrusionBackendOperations)
			var err error
			switch kind {
			case "directory":
				err = os.Mkdir(path, 0700)
			case "empty":
				err = os.WriteFile(path, nil, 0600)
			case "partial":
				err = os.WriteFile(path, []byte("original partial attempt"), 0600)
			case "fifo":
				err = unix.Mkfifo(path, 0600)
			case "link":
				err = os.Symlink(filepath.Join(s.Config.SecurityDir, "absent"), path)
			}
			if err != nil {
				t.Fatal(err)
			}
			before, _ := os.Lstat(path)
			if s.intrusionPendingAdmission() == nil || s.intrusionJournalRequireClosed() == nil {
				t.Fatal("orphan historical evidence ignored")
			}
			after, _ := os.Lstat(path)
			if !intrusionUpgradeSame(before, after) {
				t.Fatal("orphan history repaired")
			}
			// The standalone upgrade reader uses the fixed installation root,
			// separately from the constructed fixture's SecurityDir.
			anchor := s.systemPath("/etc/panel/security-apps")
			if err = os.MkdirAll(anchor, 0700); err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(anchor, intrusionBackendOperations), []byte("orphan"), 0600); err != nil {
				t.Fatal(err)
			}
			if checkIntrusionUpgradeBarrier(context.Background(), s.Config.SystemRoot) == nil {
				t.Fatal("upgrade ignored backend history")
			}
		})
	}
}

func TestIntrusionBackendFixedGuardReaderRetainsSeparateCapacityAndIdentity(t *testing.T) {
	base := t.TempDir()
	if err := os.Chmod(base, 0700); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	data := bytes.Repeat([]byte("x"), hardeningJournalBytes+1)
	if err = os.WriteFile(filepath.Join(base, "guard.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := intrusionBackendReadGuard(root, "guard.json")
	if err != nil || !got.existed || !bytes.Equal(got.data, data) {
		t.Fatal("separate complete-image reader rejected bounded bytes", err)
	}
	if _, err = hardeningReadBackupLimit(root, "guard.json", filepath.Join(base, "guard.json"), true, intrusionBackendGuardBytes); err == nil {
		t.Fatal("shared256KiB hardening contract was broadened")
	}
	if _, err = intrusionBackendReadGuard(root, "arbitrary.json"); err == nil {
		t.Fatal("arbitrary filename accepted")
	}
	if err = os.WriteFile(filepath.Join(base, "guard.json"), bytes.Repeat([]byte("x"), intrusionBackendGuardBytes+1), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = intrusionBackendReadGuard(root, "guard.json"); err == nil {
		t.Fatal("capacity exceeded")
	}
	if err = os.Remove(filepath.Join(base, "guard.json")); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink("absent", filepath.Join(base, "guard.json")); err != nil {
		t.Fatal(err)
	}
	if _, err = intrusionBackendReadGuard(root, "guard.json"); err == nil {
		t.Fatal("dangling guard treated as absent")
	}
}

func TestIntrusionBackendIntentRejectsPartialForeignAndReplacedEvidence(t *testing.T) {
	for _, kind := range []string{"partial", "unknown", "gap", "foreign-attempt", "foreign-digest", "link", "missing-copy", "changed-copy", "new-boot", "changed-preparation", "wrong-lock"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g := intrusionBackendGuardFixture(t)
			raw, err := s.intrusionBackendGuardStore(lock, g)
			if err != nil {
				t.Fatal(err)
			}
			base := filepath.Join(s.Config.SecurityDir, intrusionBackendOperations, intrusionBackendOperationName(g))
			path := filepath.Join(base, intrusionBackendIntentName(0))
			intent := intrusionBackendIntent{Format: 1, ID: g.ID, Attempt: g.Attempt, GuardSHA256: hardeningJournalDigest(raw), Step: "stage", At: core.Now()}
			switch kind {
			case "partial":
				err = os.WriteFile(path, []byte("partial original"), 0600)
			case "unknown":
				err = os.WriteFile(filepath.Join(base, "unknown.json"), []byte("unknown"), 0600)
			case "gap":
				intent.Step = "transfer"
				b, _ := intrusionBackendGuardEncode(intent)
				err = os.WriteFile(filepath.Join(base, intrusionBackendIntentName(1)), b, 0600)
			case "foreign-attempt":
				intent.Attempt = core.ID()
				b, _ := intrusionBackendGuardEncode(intent)
				err = os.WriteFile(path, b, 0600)
			case "foreign-digest":
				intent.GuardSHA256 = strings.Repeat("0", 64)
				b, _ := intrusionBackendGuardEncode(intent)
				err = os.WriteFile(path, b, 0600)
			case "link":
				err = os.Symlink(filepath.Join(base, "guard.json"), path)
			case "missing-copy":
				err = os.Remove(filepath.Join(base, "guard.json"))
			case "changed-copy":
				err = os.WriteFile(filepath.Join(base, "guard.json"), []byte("partial replacement"), 0600)
			case "new-boot":
				err = os.WriteFile(s.systemPath("/proc/sys/kernel/random/boot_id"), []byte("ffffffff-ffff-ffff-ffff-ffffffffffff\n"), 0600)
			case "changed-preparation":
				err = os.WriteFile(filepath.Join(s.Config.SecurityDir, intrusionBackendPlanDirectory, g.ID+".json"), []byte("partial"), 0600)
			case "wrong-lock":
				lock = nil
			}
			if err != nil {
				t.Fatal(err)
			}
			before, _ := os.ReadFile(filepath.Join(s.Config.SecurityDir, intrusionPendingName))
			if _, err = s.intrusionBackendIntentsRead(lock, g, raw); err == nil {
				t.Fatal("unknown evidence accepted")
			}
			if err = s.intrusionBackendIntentStore(lock, g, raw, "stage"); err == nil {
				t.Fatal("unknown evidence repaired")
			}
			after, _ := os.ReadFile(filepath.Join(s.Config.SecurityDir, intrusionPendingName))
			if !bytes.Equal(before, after) {
				t.Fatal("pending replaced")
			}
		})
	}
}

func intrusionBackendActionFixture(t *testing.T, calls *[]string, fail string) intrusionBackendTransactionActions {
	t.Helper()
	call := func(name string) error {
		*calls = append(*calls, name)
		if name == fail {
			return errors.New("explicit ambiguous failure")
		}
		return nil
	}
	return intrusionBackendTransactionActions{
		Arm: func(context.Context) error { return call("arm") }, Save: func() error { return call("save") },
		Boundary: func(_ context.Context, s string) error { return call("boundary:" + s) }, Intent: func(s string) error { return call("intent:" + s) },
		Stage: func(context.Context) error { return call("stage") }, Transfer: func(context.Context) error { return call("transfer") }, Retire: func(context.Context) error { return call("retire") }, Persist: func(context.Context) error { return call("persist") },
		Verify: func(context.Context) error { return call("verify") }, Commit: func() error { return call("commit") }, Disarm: func(context.Context) error { return call("disarm") },
	}
}

func TestIntrusionBackendTransactionDurableOrderingAndNoAutomaticReplay(t *testing.T) {
	wanted := []string{"boundary:before-arm", "arm", "save", "boundary:stage", "intent:stage", "stage", "boundary:transfer", "intent:transfer", "transfer", "boundary:retire", "intent:retire", "retire", "boundary:persist", "intent:persist", "persist", "verify", "commit", "disarm"}
	for _, fail := range append([]string{""}, wanted...) {
		t.Run("failure-"+fail, func(t *testing.T) {
			calls := []string{}
			a := intrusionBackendActionFixture(t, &calls, fail)
			err := executeIntrusionBackendTransaction(context.Background(), a)
			end := len(wanted)
			if fail != "" {
				end = slices.Index(wanted, fail) + 1
			}
			if (err != nil) != (fail != "") || !slices.Equal(calls, wanted[:end]) {
				t.Fatal("wrong ordering or replay/early disarm", calls, err)
			}
		})
	}
	calls := []string{}
	a := intrusionBackendActionFixture(t, &calls, "")
	a.Transfer = nil
	if executeIntrusionBackendTransaction(context.Background(), a) == nil || len(calls) != 0 {
		t.Fatal("incomplete recovery contract ran")
	}
	ctx, cancel := context.WithCancel(context.Background())
	calls = nil
	a = intrusionBackendActionFixture(t, &calls, "")
	a.Intent = func(s string) error { calls = append(calls, "intent:"+s); cancel(); return nil }
	if executeIntrusionBackendTransaction(ctx, a) == nil || !slices.Equal(calls, wanted[:5]) {
		t.Fatal("cancelled after intent dispatched command", calls)
	}
}

func TestIntrusionBackendGuardProducerDeathRetainsOriginalIntent(t *testing.T) {
	const child = "PANEL_PRIVATE_M489_GUARD_CHILD"
	if path := os.Getenv(child); path != "" {
		// Test-only subprocess. Never a resident flag, endpoint, fault hook or
		// a real system timer. It writes only its parent's constructed fixture.
		var in struct {
			SystemRoot, SecurityDir string
			Guard                   intrusionBackendGuard
		}
		data, err := os.ReadFile(path)
		if err != nil || len(data) > intrusionBackendGuardBytes || json.Unmarshal(data, &in) != nil || in.SystemRoot == "/" || !filepath.IsAbs(in.SecurityDir) || !strings.HasPrefix(in.SecurityDir, filepath.Dir(path)+"/") {
			t.Fatal("unbound private child")
		}
		s := New(Config{SystemRoot: in.SystemRoot, SecurityDir: in.SecurityDir})
		lock, err := s.intrusionMutationLock()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := s.intrusionBackendGuardStore(lock, in.Guard)
		if err != nil {
			t.Fatal(err)
		}
		if err = s.intrusionBackendIntentStore(lock, in.Guard, raw, "stage"); err != nil {
			t.Fatal(err)
		}
		_ = unix.Kill(os.Getpid(), unix.SIGKILL)
		t.Fatal("child did not die")
	}
	s, lock, g := intrusionBackendGuardFixture(t)
	lock.Close()
	path := filepath.Join(filepath.Dir(s.Config.SystemRoot), "m489-child-input.json")
	// Both fixture roots are under a trusted private temporary ancestor.
	ancestor := filepath.Dir(s.Config.SecurityDir)
	for !strings.HasPrefix(s.Config.SystemRoot, ancestor+"/") {
		ancestor = filepath.Dir(ancestor)
		if ancestor == "/" {
			t.Fatal("fixture roots not private siblings")
		}
	}
	path = filepath.Join(ancestor, "m489-child-input.json")
	in := struct {
		SystemRoot, SecurityDir string
		Guard                   intrusionBackendGuard
	}{s.Config.SystemRoot, s.Config.SecurityDir, g}
	data, _ := json.Marshal(in)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(program, "-test.run=^TestIntrusionBackendGuardProducerDeathRetainsOriginalIntent$", "-test.count=1")
	cmd.Env = append(os.Environ(), child+"="+path)
	output, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ProcessState.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("child not killed at durable boundary: %v %s", err, output)
	}
	lock, err = s.intrusionMutationLock()
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	stored, raw, err := s.intrusionBackendGuardPending()
	if err != nil || !reflect.DeepEqual(stored, g) {
		t.Fatal("original guard lost", err)
	}
	before, err := s.intrusionBackendIntentsRead(lock, g, raw)
	if err != nil || len(before) != 1 || before[0].Step != "stage" {
		t.Fatal("original intent lost", err)
	}
	if err = s.intrusionBackendIntentStore(lock, g, raw, "stage"); err == nil {
		t.Fatal("dead producer's uncertain command replayed")
	}
	if s.intrusionPendingAdmission() == nil {
		t.Fatal("producer death dropped cross-module latch")
	}
}
