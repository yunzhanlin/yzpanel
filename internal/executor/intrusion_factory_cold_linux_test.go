//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"local/panel/internal/core"
)

// Real private files and a real pidfd to THIS test process, with constructed
// proc/systemd/F2B/kernel views. This is not a real Fail2ban service journey.
func intrusionColdFactoryFixture(t *testing.T) (*Service, *os.File, intrusionBackendGuard, []byte, intrusionBackendArm, *intrusionPhaseFixtureState, string) {
	t.Helper()
	s, plan := intrusionBackendFixture(t)
	pid := strconv.Itoa(os.Getpid())
	proc, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		t.Fatal(err)
	}
	ps, err := parseProcStat(os.Getpid(), string(proc), uint64(os.Getpagesize()))
	if err != nil {
		t.Fatal(err)
	}
	start := strconv.FormatUint(ps.StartTime, 10)
	plan.StartedAt = core.Now()
	plan.Observation.Legacy.PID, plan.Observation.Legacy.ProcessStart = pid, start
	plan.Observation.Timing.PID, plan.Observation.Timing.ProcessStart = pid, start
	plan, err = intrusionBackendPlanDerive(plan)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := s.intrusionMutationLock()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { lock.Close() })
	prepared, err := s.intrusionBackendPlanStore(lock, plan)
	if err != nil {
		t.Fatal(err)
	}
	put := func(name string, data []byte, mode os.FileMode) {
		t.Helper()
		p := s.systemPath(name)
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, mode); err != nil {
			t.Fatal(err)
		}
	}
	put("/proc/sys/kernel/random/boot_id", []byte(plan.BootID+"\n"), 0600)
	for _, name := range append([]string{intrusionStartupVendor}, intrusionStartupPrograms...) {
		data, mode := []byte("inert fixture, never executed\n"), os.FileMode(0755)
		if name == intrusionStartupVendor {
			data, mode = []byte(intrusionStartupVendorFixture), 0644
		}
		put("/"+name, data, mode)
	}
	for _, name := range []string{"launcher", "service-dropin"} {
		if err := os.MkdirAll(s.systemPath("/"+intrusionStartupTrash(name)), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(s.systemPath("/etc/systemd/system/fail2ban.service.d"), 0755); err != nil {
		t.Fatal(err)
	}
	put("/proc/"+pid+"/stat", proc, 0600)
	put("/proc/"+pid+"/cgroup", []byte("0::/system.slice/fail2ban.service\n"), 0600)
	put("/proc/"+pid+"/cmdline", []byte("/usr/bin/python3\x00/usr/bin/fail2ban-server\x00-xf\x00start\x00"), 0600)
	if err := os.MkdirAll(s.systemPath("/proc/"+pid+"/ns"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("net:["+strconv.FormatUint(intrusionTargetNetNS(), 10)+"]", s.systemPath("/proc/"+pid+"/ns/net")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(s.systemPath("/"+intrusionStartupPrograms[0]), s.systemPath("/proc/"+pid+"/exe")); err != nil {
		t.Fatal(err)
	}
	properties := intrusionStartupPropertiesFixture()
	properties["MainPID"] = pid
	properties["FragmentPath"] = "/usr/lib/systemd/system/fail2ban.service"
	manager := intrusionRejoinManagerIdentity{"fail2ban.service", pid, start, properties["InvocationID"], properties["ControlGroup"]}
	image, err := s.readIntrusionStartupImage()
	if err != nil {
		t.Fatal(err)
	}
	g := intrusionBackendGuard{Format: 1, Kind: "legacy-iptables-to-nftables", ID: plan.ID, Attempt: core.ID(), StartedAt: plan.StartedAt, Preparation: prepared,
		Kernel: intrusionBackendKernelObservation{SaveIPv4: bytes.Clone(intrusionLegacySave4), SaveIPv6: bytes.Clone(intrusionLegacySave6), NftRuleset: intrusionLegacyRulesetFixture(t), NftTables: []byte(`{"nftables":[{"table":{"family":"ip","name":"filter","handle":1}},{"table":{"family":"ip6","name":"filter","handle":1}}]}`), CurrentTiming: plan.Observation.Timing}}
	g.Kernel.CurrentTiming.Bans = []string{"127.0.0.3 \t2026-11-05 06:00:00 + 600 = 2026-11-05 06:10:00", "2001:db8::3 \t2026-11-05 06:00:00 + 600 = 2026-11-05 06:10:00"}
	g.Startup = &intrusionStartupPlan{Format: 4, HandoffRoot: s.Config.SecurityDir, ID: g.ID, Attempt: g.Attempt, PreparationSHA256: hardeningJournalDigest(prepared), BootID: plan.BootID, Manager: manager, Properties: properties, Before: image, Files: []hardeningJournalChange{{Name: "launcher"}, {Name: "service-dropin"}}}
	g = intrusionStartupProtectedFixtureGuard(t, g)
	now, err := intrusionCurrentClock()
	if err != nil {
		t.Fatal(err)
	}
	g.Protection.IssuedBoottimeNS, g.Protection.RecoveryDeadlineBoottimeNS, g.Protection.NetNS = now, now+intrusionStartupProtectionRecoveryNS, intrusionTargetNetNS()
	g, err = intrusionBackendGuardDerive(g)
	if err != nil {
		t.Fatal(err)
	}
	guard, err := intrusionBackendGuardEncode(g)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.reserveIntrusionColdFactory(g, guard); err != nil {
		t.Fatal(err)
	}
	_, _, _, _, state := intrusionPhaseUseFixture(t, s, lock, g, guard, "staged")
	state.Timing.Bans = slices.Clone(state.Timing.Bans)
	state.Actions.Actions, state.Actions.Recipes = []string{intrusionLegacyAction}, []intrusionActionRecipe{plan.Observation.Legacy.Recipe}
	_, _, _, _, projected := intrusionPhaseLiveFixture(t, "persisted")
	factory := s.systemPath("/etc/fail2ban/jail.d/" + intrusionFactoryBaseName)
	oldRun, oldInspect := s.Config.Run, s.Config.Inspect
	programPath := filepath.Join(s.Config.SystemRoot, "cold-observer-program")
	if err = os.WriteFile(programPath, []byte("inert observer fixture\n"), 0700); err != nil {
		t.Fatal(err)
	}
	program, err := intrusionBackendProgramRead(programPath, false)
	if err != nil {
		t.Fatal(err)
	}
	arm := intrusionBackendArm{Format: 1, ID: g.ID, Attempt: g.Attempt, CreatedAt: core.Now(), Program: program, GuardSHA256: hardeningJournalDigest(guard), Guard: g}
	s.Config.Inspect = func(ctx context.Context, command string, args ...string) (string, error) {
		if command == "/usr/bin/systemctl" {
			if slices.Equal(args, []string{"show", "fail2ban.service", "--all", intrusionStartupProperties}) {
				return intrusionStartupPropertiesRaw(properties), nil
			}
			if slices.Equal(args, []string{"show", "fail2ban.service", intrusionRejoinManagerProperties}) {
				return "Id=fail2ban.service\nMainPID=" + pid + "\nControlPID=0\nActiveState=active\nSubState=running\nInvocationID=" + manager.InvocationID + "\nControlGroup=" + manager.ControlGroup + "\n", nil
			}
		}
		return oldInspect(ctx, command, args...)
	}
	s.Config.Run = func(ctx context.Context, command string, args ...string) (string, error) {
		if command == "/usr/bin/systemctl" && len(args) == 3 && strings.HasPrefix(args[1], "panel-intrusion-backend-observe-") {
			if strings.HasSuffix(args[1], ".timer") {
				return "Id=" + args[1] + "\nActiveState=active\nSubState=waiting\nDropInPaths=\nUnit=" + intrusionBackendObserverUnit(g.ID, g.Attempt) + "\n", nil
			}
			fields := intrusionBackendObserverServiceFixture(s, arm)
			fields["CapabilityBoundingSet"], fields["SystemCallFilter"], fields["NetworkNamespacePath"] = "cap_dac_override cap_net_admin cap_sys_ptrace", "~ptrace process_vm_writev", "/proc/1/ns/net"
			paths, e := s.intrusionStartupObserverWritablePaths(g)
			if e != nil {
				return "", e
			}
			fields["ReadWritePaths"] = strings.Join(paths, " ")
			keys := []string{}
			for k := range fields {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			out := []string{}
			for _, k := range keys {
				out = append(out, k+"="+fields[k])
			}
			return strings.Join(out, "\n") + "\n", nil
		}
		if command == "/usr/bin/python3" {
			actual, e := os.ReadFile(factory)
			if e != nil {
				return "", e
			}
			state.Dump = bytes.Clone(plan.Observation.EffectiveDump)
			if bytes.Equal(actual, plan.TargetFactoryFile.Data) {
				state.Dump = projected.Dump
			}
		}
		return oldRun(ctx, command, args...)
	}
	root, _, err := s.intrusionBackendObserverRoot(g.ID, g.Attempt, true)
	if err != nil {
		t.Fatal(err)
	}
	armRaw, err := intrusionBackendArmEncode(arm)
	if err == nil {
		err = intrusionBackendExclusiveWrite(root, "arm.json", armRaw)
	}
	root.Close()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.intrusionBackendGuardStore(lock, g); err != nil {
		t.Fatal(err)
	}
	return s, lock, g, guard, arm, state, factory
}

func TestIntrusionColdFactoryTargetAndOriginalObserverRestore(t *testing.T) {
	s, lock, g, guard, arm, state, factory := intrusionColdFactoryFixture(t)
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
	before, _ := os.ReadFile(factory)
	if err := s.persistIntrusionColdTargetFactoryAt(ctx, lock, g, guard); err != nil {
		t.Fatal(err)
	}
	status, err := s.inspectIntrusionFactoryTransition(g, guard)
	if err != nil || status.State != "target" || !status.ForwardObserved || state.Snapshots != 6 {
		t.Fatal(status, state.Snapshots, err)
	}
	if _, err = os.Lstat(filepath.Join(s.Config.SecurityDir, intrusionStartupGateDirectory)); !os.IsNotExist(err) {
		t.Fatal("opened active lease", err)
	}
	root, _, err := s.intrusionBackendObserverRoot(g.ID, g.Attempt, false)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	fence, _ := intrusionBackendArmEncode(intrusionBackendObserverRecord{1, g.ID, g.Attempt, arm.GuardSHA256, arm.Program.SHA256, "fenced", core.Now()})
	if err = intrusionBackendExclusiveWrite(root, "fence.json", fence); err != nil {
		t.Fatal(err)
	}
	if err = s.restoreIntrusionColdFactoryAt(ctx, lock, arm, guard, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	status, err = s.inspectIntrusionFactoryTransition(g, guard)
	actual, _ := os.ReadFile(factory)
	if err != nil || status.State != "before" || !status.RecoveryObserved || status.RecoveryJobID != "" || status.ObserverArmSHA256 == "" || !bytes.Equal(actual, before) || state.Snapshots != 12 {
		t.Fatal(status, state.Snapshots, err)
	}
	prior := intrusionUpgradeInventory(t, s.Config.StateDir)
	if err = s.restoreIntrusionColdFactoryAt(ctx, lock, arm, guard, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(prior, intrusionUpgradeInventory(t, s.Config.StateDir)) {
		t.Fatal("readback refreshed restore records")
	}
	_, pending, err := s.intrusionBackendGuardPending()
	if err != nil || !bytes.Equal(pending, guard) || s.intrusionFactoryTransitionPending() == nil {
		t.Fatal("partial stage closed migration", err)
	}
}

func TestIntrusionColdFactoryRefusesTargetOrTicketDrift(t *testing.T) {
	for _, kind := range []string{"already-hot", "lost-v6", "ticket-drift", "extra-file"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, guard, _, state, factory := intrusionColdFactoryFixture(t)
			before, _ := os.ReadFile(factory)
			switch kind {
			case "already-hot":
				state.Actions.Actions = append(state.Actions.Actions, "nftables")
				p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
				if err != nil {
					t.Fatal(err)
				}
				var recipe intrusionActionRecipe
				if err = json.Unmarshal([]byte(intrusionActionRecipeFixture(t, p.TargetPolicy)), &recipe); err != nil {
					t.Fatal(err)
				}
				state.Actions.Recipes = append(state.Actions.Recipes, recipe)
			case "lost-v6":
				state.Save6 = bytes.ReplaceAll(state.Save6, []byte("2001:db8::3"), []byte("2001:db8::9"))
			case "ticket-drift":
				state.BeforeActions = func(n int) {
					if n == 3 {
						state.Timing.Bans[0] = strings.Replace(state.Timing.Bans[0], "06:00:00", "06:00:01", 1)
					}
				}
			case "extra-file":
				if err := os.WriteFile(filepath.Join(filepath.Dir(factory), "external.local"), []byte("[sshd]\n"), 0644); err != nil {
					t.Fatal(err)
				}
			}
			ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
			if err := s.persistIntrusionColdTargetFactoryAt(ctx, lock, g, guard); err == nil {
				t.Fatal("unsafe cold boundary accepted")
			}
			after, _ := os.ReadFile(factory)
			if !bytes.Equal(before, after) {
				t.Fatal("original changed before refusal")
			}
		})
	}
}

func intrusionColdFixtureFence(t *testing.T, s *Service, arm intrusionBackendArm) {
	t.Helper()
	r, _, err := s.intrusionBackendObserverRoot(arm.ID, arm.Attempt, false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	raw, err := intrusionBackendArmEncode(intrusionBackendObserverRecord{1, arm.ID, arm.Attempt, arm.GuardSHA256, arm.Program.SHA256, "fenced", core.Now()})
	if err == nil {
		err = intrusionBackendExclusiveWrite(r, "fence.json", raw)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestIntrusionColdFactoryObserverRejectsLateAndForeignRestore(t *testing.T) {
	for _, kind := range []string{"missing-fence", "active-gate", "foreign-file", "observer-identity"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, guard, arm, _, factory := intrusionColdFactoryFixture(t)
			ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
			if err := s.persistIntrusionColdTargetFactoryAt(ctx, lock, g, guard); err != nil {
				t.Fatal(err)
			}
			if kind != "missing-fence" {
				intrusionColdFixtureFence(t, s, arm)
			}
			validate := func(context.Context) error { return nil }
			switch kind {
			case "active-gate":
				r, err := s.intrusionJournalRoot()
				if err != nil {
					t.Fatal(err)
				}
				err = r.Mkdir(intrusionStartupGateDirectory, 0700)
				r.Close()
				if err != nil {
					t.Fatal(err)
				}
			case "foreign-file":
				if err := os.WriteFile(factory, []byte("# administrator change\n"), 0644); err != nil {
					t.Fatal(err)
				}
			case "observer-identity":
				validate = func(context.Context) error { return errors.New("not the original observer") }
			}
			before, _ := os.ReadFile(factory)
			records := intrusionUpgradeInventory(t, s.Config.StateDir)
			if err := s.restoreIntrusionColdFactoryAt(ctx, lock, arm, guard, validate); err == nil {
				t.Fatal("unsafe early recovery accepted", kind)
			}
			after, _ := os.ReadFile(factory)
			if !bytes.Equal(before, after) || !reflect.DeepEqual(records, intrusionUpgradeInventory(t, s.Config.StateDir)) {
				t.Fatal("refused recovery changed original evidence")
			}
		})
	}
}

func TestIntrusionColdFactoryReservationAndRestoredPinRemainOriginal(t *testing.T) {
	s, lock, g, guard, arm, _, factory := intrusionColdFactoryFixture(t)
	records := intrusionUpgradeInventory(t, s.Config.StateDir)
	if err := s.reserveIntrusionColdFactory(g, guard); err == nil {
		t.Fatal("reservation rebuilt")
	}
	if !reflect.DeepEqual(records, intrusionUpgradeInventory(t, s.Config.StateDir)) {
		t.Fatal("reservation refreshed")
	}
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
	if err := s.persistIntrusionColdTargetFactoryAt(ctx, lock, g, guard); err != nil {
		t.Fatal(err)
	}
	intrusionColdFixtureFence(t, s, arm)
	if err := s.restoreIntrusionColdFactoryAt(ctx, lock, arm, guard, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(factory)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(factory)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Rename(factory, factory+".administrator"); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(factory, data, info.Mode().Perm()); err != nil {
		t.Fatal(err)
	}
	// A restrictive test runner umask must not turn this same-mode identity
	// check into a different-mode foreign image (which is already refused).
	if err = os.Chmod(factory, info.Mode().Perm()); err != nil {
		t.Fatal(err)
	}
	other, err := os.Stat(factory)
	if err != nil || os.SameFile(info, other) {
		t.Fatal("replacement did not create a different actual inode", err)
	}
	if _, err = s.inspectIntrusionFactoryTransition(g, guard); err == nil || !strings.Contains(err.Error(), "原观察器恢复后的配置文件身份改变") {
		t.Fatal("same bytes with a foreign inode adopted", err)
	}
}

func TestIntrusionColdFactoryUnknownForwardKeepsItsHistoryOnRestore(t *testing.T) {
	s, lock, g, guard, arm, _, _ := intrusionColdFactoryFixture(t)
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
	interrupt := errors.New("constructed interruption after rename before observation")
	var timing *intrusionLiveBanWire
	err := s.transitionIntrusionFactory(ctx, lock, g, guard, "", func(ctx context.Context, state, stage string) error {
		if state == "target" {
			return interrupt
		}
		return s.checkIntrusionColdFactoryPhase(ctx, lock, g, guard, "cold-before", stage, &timing)
	})
	if !errors.Is(err, interrupt) {
		t.Fatal(err)
	}
	status, err := s.inspectIntrusionFactoryTransition(g, guard)
	if err != nil || status.State != "target" || !status.ForwardIntent || status.ForwardObserved {
		t.Fatal(status, err)
	}
	r, _, err := s.intrusionFactoryTransitionRoot(g, false)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	before, pin, err := intrusionRejoinRead(r, "forward.intent.json", "forward", 8192)
	if err != nil {
		t.Fatal(err)
	}
	intrusionColdFixtureFence(t, s, arm)
	if err = s.restoreIntrusionColdFactoryAt(ctx, lock, arm, guard, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	after, now, err := intrusionRejoinRead(r, "forward.intent.json", "forward", 8192)
	if err != nil || !bytes.Equal(before, after) || pin != now {
		t.Fatal("unknown forward history rewritten", err)
	}
	if _, err = r.Lstat("forward.observed.json"); !os.IsNotExist(err) {
		t.Fatal("invented forward success", err)
	}
}

func TestIntrusionFactoryPendingRejectsUnboundStateParent(t *testing.T) {
	for _, path := range []string{"", ".", "state", "/", "/var/lib/../panel-executor"} {
		s := New(Config{StateDir: path})
		if err := s.intrusionFactoryTransitionPending(); err == nil {
			t.Fatal("unbound state parent treated as absent", path)
		}
	}
}
