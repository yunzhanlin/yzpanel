//go:build linux

package executor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestIntrusionStartupSteadyLifetime(t *testing.T) {
	ledger := intrusionStartupRestartLedger{
		Scope: intrusionStartupHandoffScope{BootID: "boot", NetNS: 1, OldInvocation: "before", Cgroup: "/system.slice/fail2ban.service"},
		Claim: intrusionStartupRestartClaim{BootID: "boot", NetNS: 1, PID: 500, Start: 200, InvocationID: "recipient"},
	}
	for _, tc := range []struct {
		name, pid, ticks, invocation, group string
		later, valid                        bool
	}{
		{"recipient", "500", "200", "recipient", ledger.Scope.Cgroup, false, true},
		{"later", "501", "201", "later", ledger.Scope.Cgroup, true, true},
		{"reused-number", "500", "201", "later", ledger.Scope.Cgroup, true, true},
		{"same-lifetime-other-invocation", "500", "200", "later", ledger.Scope.Cgroup, false, false},
		{"old-invocation", "502", "201", "before", ledger.Scope.Cgroup, false, false},
		{"original-claim-reused", "501", "201", "recipient", ledger.Scope.Cgroup, false, false},
		{"earlier-process", "501", "199", "other", ledger.Scope.Cgroup, false, false},
		{"other-cgroup", "501", "201", "later", "/system.slice/other.service", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			manager := intrusionRejoinManagerIdentity{PID: tc.pid, Start: tc.ticks, InvocationID: tc.invocation, ControlGroup: tc.group}
			later, err := intrusionStartupSteadyLifetime(manager, ledger)
			if later != tc.later || (err == nil) != tc.valid {
				t.Fatalf("lifetime admitted=%v later=%v: %v", err == nil, later, err)
			}
		})
	}
}

func TestOwnedM551ObserveOriginalSteadyProtection(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M551_HEALTH") != "debian12-original-m547-steady-health" {
		t.Skip("explicit fixed M547 archive and steady service only")
	}
	testOwnedOriginalStartupRecovery(t, "/var/lib/panel-m511-qa/m551-health-v1", false)
}

func TestOwnedM552RetireOriginalSteadyProtection(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M552_RETIRE") != "debian12-original-m547-retire-three-ledgers" {
		t.Skip("explicit fixed M547 original ledgers only")
	}
	testOwnedOriginalStartupRecovery(t, "/var/lib/panel-m511-qa/m552-retire-v1", true)
}

func TestOwnedM552ResumeRetiredSteadyProtection(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M552_RESUME") != "debian12-original-m547-resume-three-ledgers" {
		t.Skip("explicit fixed M547 already retired ledgers only")
	}
	testOwnedOriginalStartupRecovery(t, "/var/lib/panel-m511-qa/m552-resume-v2", true)
}

func TestOwnedM553CloseRetiredSteadyProtection(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M553_CLOSE") != "debian12-original-m547-close-retired-guard" {
		t.Skip("explicit fixed M547 retired original only")
	}
	testOwnedOriginalStartupRecovery(t, "/var/lib/panel-m511-qa/m553-close-v1", true)
}

func testOwnedOriginalStartupRecovery(t *testing.T, base string, retire bool) {
	t.Helper()
	host, he := os.Hostname()
	boot, be := os.ReadFile("/proc/sys/kernel/random/boot_id")
	machine, me := os.ReadFile("/etc/machine-id")
	exe, ee := os.Executable()
	if he != nil || be != nil || me != nil || ee != nil || host != "lima-panel-managed-m511-debian12" ||
		string(boot) != intrusionM534RecoveredBoot || hardeningJournalDigest(machine) != "f72c3abdc2a1e446189f56bc55e5dbdec662b3ea00d8fa8d702ffc8fe5945792" ||
		exe != base+"/executor.test" || os.Geteuid() != 0 {
		t.Fatal("fixed QA machine, boot and executable required")
	}
	s := New(Config{SystemRoot: "/", SecurityDir: intrusionM547QA + "/security"})
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	closing := base == "/var/lib/panel-m511-qa/m553-close-v1"
	stopAfterTerminal := closing
	closedReadOnly := false
	refused := false
	terminalPath := filepath.Join(s.Config.SecurityDir, intrusionStartupTerminals, "6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b.json")
	readOnly := func(next func(context.Context, string, ...string) (string, error)) func(context.Context, string, ...string) (string, error) {
		return func(ctx context.Context, program string, args ...string) (string, error) {
			if closedReadOnly {
				t.Errorf("closed history re-read executed %s", program)
				return "", errors.New("QA denied external command after guard closed")
			}
			if stopAfterTerminal {
				if _, err := os.Lstat(terminalPath); err == nil {
					refused = true
					return "", errors.New("QA stopped the continuation after durable terminal publication")
				} else if !errors.Is(err, os.ErrNotExist) {
					return "", err
				}
			}
			switch program {
			case "/usr/bin/systemctl":
				if len(args) >= 3 && args[0] == "show" && args[1] == "fail2ban.service" {
					return next(ctx, program, args...)
				}
			case "/usr/bin/busctl":
				if len(args) >= 3 && slices.Equal(args[:2], []string{"--system", "--json=short"}) &&
					(args[2] == "get-property" || args[2] == "call" && slices.Equal(args[3:], []string{
						"org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "GetNameOwner", "s", intrusionStartupSystemd,
					}) || args[2] == "call" && len(args) == 9 && intrusionStartupBusOwnerPattern.MatchString(args[3]) &&
						slices.Equal(args[4:], []string{intrusionStartupSystemdManager, intrusionStartupSystemd + ".Manager", "GetUnit", "s", "fail2ban.service"})) {
					return next(ctx, program, args...)
				}
			case "/usr/bin/python3":
				if len(args) >= 4 && slices.Equal(args[:3], []string{"-I", "-B", "-c"}) &&
					(args[3] == intrusionReadOnlyBatchScript || args[3] == intrusionConfigurationDumpScript) {
					return next(ctx, program, args...)
				}
			case "/usr/sbin/sshd":
				if slices.Equal(args, []string{"-T"}) {
					return next(ctx, program, args...)
				}
			case "/usr/bin/ss":
				if slices.Equal(args, []string{"-H", "-ltnp"}) {
					return next(ctx, program, args...)
				}
			case "/usr/sbin/iptables-save", "/usr/sbin/ip6tables-save":
				if len(args) == 0 || slices.Equal(args, []string{"-V"}) {
					return next(ctx, program, args...)
				}
			case "/usr/sbin/nft":
				if slices.Equal(args, []string{"-j", "list", "tables"}) || slices.Equal(args, []string{"-j", "list", "ruleset"}) {
					return next(ctx, program, args...)
				}
			}
			t.Errorf("unexpected external command during health observation: %s", program)
			return "", errors.New("QA denied non-observation command")
		}
	}
	s.Config.Run, s.Config.Inspect = readOnly(s.Config.Run), readOnly(s.Config.Inspect)
	lock, err := s.intrusionMutationLockContext(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	g, guard, err := s.intrusionBackendGuardPending()
	const guardSHA = "7ea9222d508971d9bdec3f45dc404580657b774242ea8ae03c0d5ac90970631a"
	const archiveSHA = "2fe9e2caa9bc8a9a80a34634cb61eac01742d66cdd78d5c22a063fec96019fcf"
	if err != nil || hardeningJournalDigest(guard) != guardSHA {
		t.Fatal("fixed original guard required", err)
	}
	archive, err := os.OpenRoot(filepath.Join(s.Config.SecurityDir, intrusionStartupArchiveDirectory))
	if err != nil {
		t.Fatal(err)
	}
	defer archive.Close()
	name := intrusionBackendOperationName(g) + ".json"
	_, before, err := intrusionRejoinRead(archive, name, name, intrusionStartupArchiveBytes)
	if err != nil || before.SHA256 != archiveSHA {
		t.Fatal("original M550 archive required", err)
	}
	if closing {
		initial := "70707070707070707070707070707070"
		handled, err := s.recoverIntrusionBackendOperation(ctx, lock, g.ID, guardSHA, initial, func(string) {})
		if !handled || err == nil || !refused {
			t.Fatalf("did not stop after publishing terminal: handled=%v refused=%v err=%v", handled, refused, err)
		}
		t.Log("durable terminal retained after the continuation was stopped")
		terminal, original, err := s.intrusionStartupTerminalRead(g.ID)
		if err != nil || terminal.RecoveryJobID != initial || s.intrusionPendingAdmission() == nil {
			t.Fatal("terminal published without keeping original guard", err)
		}
		lock.Close()
		stopAfterTerminal = false
		lock, err = s.intrusionMutationLockContext(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
		handled, err = s.recoverIntrusionBackendOperation(ctx, lock, g.ID, guardSHA, "71717171717171717171717171717171", func(message string) { t.Log(message) })
		if !handled || err != nil {
			t.Fatalf("original terminal did not close on explicit continuation: handled=%v err=%v", handled, err)
		}
		closedReadOnly = true
		handled, err = s.recoverIntrusionBackendOperation(ctx, lock, g.ID, guardSHA, "72727272727272727272727272727272", func(message string) { t.Log(message) })
		if !handled || err != nil {
			t.Fatalf("closed retry did not remain read-only: handled=%v err=%v", handled, err)
		}
		_, saved, err := s.intrusionStartupTerminalRead(g.ID)
		if err != nil || !bytes.Equal(saved, original) {
			t.Fatal("explicit continuation replaced original terminal", err)
		}
		_, after, err := intrusionRejoinRead(archive, name, name, intrusionStartupArchiveBytes)
		if err != nil || before != after {
			t.Fatal("closing changed the original archive", err)
		}
		history, err := s.intrusionBackendHistoryImageRead()
		if err != nil || intrusionBackendHistoryValidate(history) != nil {
			t.Fatal("closed original history did not pass read-only admission", err)
		}
		for _, leaf := range []string{
			intrusionStartupTerminals + "/" + g.ID + ".json",
			intrusionStartupArchiveDirectory + "/" + name,
			intrusionStartupRetiredDirectory + "/" + intrusionBackendOperationName(g) + "/intent.json",
			intrusionStartupTerminalOriginalPaths(intrusionBackendOperationName(g))[3],
		} {
			altered := intrusionBackendHistoryImage{Pins: maps.Clone(history.Pins), Data: maps.Clone(history.Data)}
			delete(altered.Pins, leaf)
			delete(altered.Data, leaf)
			if intrusionBackendHistoryValidate(altered) == nil {
				t.Fatal("closed history accepted missing evidence", leaf)
			}
		}
		rows, _, err := s.intrusionBackendWorkspaceHistory()
		if err != nil || len(rows) != 1 || rows[0].ID != g.ID || rows[0].State != intrusionStartupTerminalState {
			t.Fatal("closed original is not visible in workspace history", err)
		}
		t.Logf("original terminal and guard closure verified, SHA-256 %s", hardeningJournalDigest(saved))
		return
	}
	if retire {
		var prior map[string]os.FileInfo
		if base == "/var/lib/panel-m511-qa/m552-resume-v2" {
			prior = map[string]os.FileInfo{}
			original, err := os.OpenRoot(filepath.Join(s.Config.SecurityDir, intrusionStartupRetiredDirectory, intrusionBackendOperationName(g)))
			if err != nil {
				t.Fatal(err)
			}
			defer original.Close()
			for _, name := range append(intrusionStartupArchiveRoots[:], intrusionStartupRetirementIntentLeaf) {
				info, err := original.Lstat(name)
				if err != nil {
					t.Fatal("continuation needs all original retired records", err)
				}
				prior[name] = info
			}
		}
		recover := func(recoveryID string) string {
			var health intrusionStartupSteadyHealth
			verified, err := s.withIntrusionStartupReplacementArchive(ctx, lock, g, guard, func(a intrusionStartupArchivedReplacement) error {
				var err error
				health, err = s.observeIntrusionStartupSteadyHealth(ctx, g, a)
				return err
			})
			if err != nil || verified == nil {
				t.Fatal("current protection observation incomplete", err)
			}
			if err = s.retireIntrusionStartupArchive(ctx, lock, g, guard, *verified); err != nil {
				t.Fatal("original retirement incomplete", err)
			}
			return fmt.Sprintf("retirement observation %s: process %s, generation %d", recoveryID, health.Manager.PID, health.Generation)
		}
		t.Log(recover("6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e6e"))
		root, err := s.intrusionJournalRoot()
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		retired, err := intrusionStartupRetirementRoot(root, g, false)
		if err != nil {
			t.Fatal(err)
		}
		defer retired.Close()
		_, moved, err := intrusionStartupRetirementLocations(root, retired)
		if err != nil || moved != 3 {
			t.Fatal("original ledgers were not fully retired", moved, err)
		}
		lock.Close()
		lock, err = s.intrusionMutationLockContext(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Close()
		t.Log(recover("6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f"))
		_, moved, err = intrusionStartupRetirementLocations(root, retired)
		if err != nil || moved != 3 {
			t.Fatal("original ledger retirement changed on resume", moved, err)
		}
		for name, before := range prior {
			after, err := retired.Lstat(name)
			if err != nil || !intrusionCleanupRecordSame(before, after) {
				t.Fatal("continuation changed an already retired inode", name, err)
			}
		}
	} else {
		verified, err := s.withIntrusionStartupReplacementArchive(ctx, lock, g, guard, func(archived intrusionStartupArchivedReplacement) error {
			health, err := s.observeIntrusionStartupSteadyHealth(ctx, g, archived)
			if err == nil {
				t.Logf("process %s, generation %d, active bans %d", health.Manager.PID, health.Generation, health.ActiveBans)
			}
			return err
		})
		if err != nil || verified == nil {
			t.Fatal("current protection observation incomplete", err)
		}
	}
	_, after, err := intrusionRejoinRead(archive, name, name, intrusionStartupArchiveBytes)
	if err != nil || before != after {
		t.Fatal("current observation modified original archive", err)
	}
	_, guardAfter, err := s.intrusionBackendGuardPending()
	if err != nil || hardeningJournalDigest(guardAfter) != guardSHA {
		t.Fatal("current observation modified original guard", err)
	}
	t.Logf("archive inode %d", after.Inode)
}
