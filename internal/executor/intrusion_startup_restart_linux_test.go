//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

func TestIntrusionStartupRestartReply(t *testing.T) {
	for _, tc := range []struct {
		raw string
		job uint32
	}{
		{`["/org/freedesktop/systemd1/job/23"]`, 23},
		{`["/org/freedesktop/systemd1/job/0"]`, 0},
		{`["/org/freedesktop/systemd1/job/023"]`, 0},
		{`["/org/freedesktop/systemd1/job/4294967296"]`, 0},
		{`["/org/freedesktop/systemd1/unit/fail2ban_2eservice"]`, 0},
		{`["/org/freedesktop/systemd1/job/1","/org/freedesktop/systemd1/job/2"]`, 0},
	} {
		got, err := intrusionStartupRestartReply(json.RawMessage(tc.raw))
		if got != tc.job || (err == nil) != (tc.job > 0) {
			t.Fatalf("%s: %d %v", tc.raw, got, err)
		}
	}
}

func TestIntrusionStartupRestartPersistBeforeDispatch(t *testing.T) {
	now, err := intrusionCurrentClock()
	if err != nil {
		t.Fatal(err)
	}
	scope := intrusionStartupHandoffScope{
		Job: core.ID(), Attempt: core.ID(), Control: core.ID(), GuardSHA: core.Hash("guard"), ModelSHA: core.Hash("model"),
		OriginSHA: core.Hash("origin"), BootID: "eddc3c84-86ac-4b6b-82b5-7c9cd898fc8d", NetNS: 1, Unit: "fail2ban.service",
		Cgroup: "/system.slice/fail2ban.service", OldPID: 443, OldStart: 1, OldInvocation: core.ID(),
		IssuedBoottime: now, Deadline: now + int64(30*time.Second),
	}
	for _, scenario := range []string{"known", "lost", "boundary-closed", "armed", "armed-restart-reply-lost", "arm-reply-lost", "armed-boundary-closed"} {
		t.Run(scenario, func(t *testing.T) {
			name := filepath.Join(t.TempDir(), scope.Job+"-"+scope.Attempt, "definition")
			if err := os.MkdirAll(filepath.Join(name, "handoff"), 0700); err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(name)
			if err != nil {
				t.Fatal(err)
			}
			defer root.Close()
			handoff, _, err := intrusionBackendOpenPrivate(root, "handoff", false)
			if err != nil {
				t.Fatal(err)
			}
			defer handoff.Close()
			capsule := intrusionStartupHandoffCapsule{Format: 1, Scope: scope, CapturedAt: 1794412800, Rows: []intrusionStartupBoundHandoffRow{}}
			raw, _ := json.Marshal(capsule)
			capsuleSHA := hardeningJournalDigest(raw)
			intent, _ := intrusionStartupHandoffIntent(scope, raw)
			for leaf, data := range map[string][]byte{"intent.json": intent, "capsule.json": raw} {
				if err := intrusionBackendExclusiveWrite(handoff, leaf, data); err != nil {
					t.Fatal(err)
				}
			}
			owner := ":1.7"
			calls, checks, arms := 0, 0, 0
			s := New(Config{Run: func(_ context.Context, program string, args ...string) (string, error) {
				if program != "/usr/bin/busctl" {
					t.Fatalf("unexpected program %q", program)
				}
				for _, arg := range args {
					switch arg {
					case "GetNameOwner":
						return `{"type":"s","data":[":1.7"]}`, nil
					case "GetUnit":
						return `{"type":"o","data":["/org/freedesktop/systemd1/unit/fail2ban_2eservice"]}`, nil
					case "Job":
						return `{"type":"(uo)","data":[0,"/"]}`, nil
					case "TryRestartUnit":
						calls++
						if scenario == "armed" && (arms != 1 || checks != 2) {
							t.Fatal("restart must follow acknowledged stop arm and fresh boundary")
						}
						if data, err := handoff.ReadFile(intrusionStartupRestartLeaf); err != nil || len(data) == 0 {
							t.Fatal("dispatch was invoked before durable intent")
						}
						if scenario == "lost" || scenario == "armed-restart-reply-lost" {
							return "", errors.New("transport closed")
						}
						return `{"type":"o","data":["/org/freedesktop/systemd1/job/42"]}`, nil
					}
				}
				t.Fatalf("unexpected arguments: %v", args)
				return "", nil
			}})
			check := func(context.Context) error {
				checks++
				if checks == 2 && scenario == "boundary-closed" {
					return errors.New("original lease ended")
				}
				if checks == 2 && scenario == "armed-boundary-closed" {
					return errors.New("original protection changed after arming")
				}
				return nil
			}
			var arm func(context.Context) error
			if strings.HasPrefix(scenario, "arm") {
				arm = func(context.Context) error {
					arms++
					if data, err := root.ReadFile(intrusionStartupStopLeaf); err != nil || len(data) == 0 {
						t.Fatal("stop lease armed before durable stop intent")
					}
					if _, err := handoff.Lstat(intrusionStartupRestartLeaf); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("stop lease by itself authorized restart", err)
					}
					if scenario == "arm-reply-lost" {
						return errors.New("stop lease reply lost")
					}
					return nil
				}
			}
			job, err := s.dispatchIntrusionStartupRestartWithStop(context.Background(), root, handoff, scope, capsuleSHA, owner, check, arm)
			if scenario == "known" || scenario == "armed" {
				if err != nil || job != 42 || calls != 1 {
					t.Fatal(job, calls, err)
				}
			} else if err == nil || job != 0 || calls != map[string]int{"lost": 1, "armed-restart-reply-lost": 1}[scenario] {
				t.Fatal(job, calls, err)
			}
			if arm != nil && arms != 1 {
				t.Fatal("stop lease must be armed at most once", arms)
			}
			ledger, err := readIntrusionStartupRestartLedger(root, handoff, scope, capsuleSHA, owner)
			noDispatch := scenario == "arm-reply-lost" || scenario == "armed-boundary-closed"
			if err != nil || ledger.RestartPin.Exists == noDispatch || ledger.StopPin.Exists != (arm != nil) || ledger.Ack.Job != job {
				t.Fatal(ledger, err)
			}
			firstCalls := calls
			firstArms := arms
			if _, err = s.dispatchIntrusionStartupRestartWithStop(context.Background(), root, handoff, scope, capsuleSHA, owner, check, arm); err == nil || calls != firstCalls || arms != firstArms {
				t.Fatal("same attempt was dispatched again", calls, err)
			}
			claim := intrusionStartupRestartClaim{BootID: scope.BootID, CapsuleSHA: capsuleSHA, Format: 1, InvocationID: core.ID(),
				NetNS: scope.NetNS, PID: scope.OldPID + 1, RestartSHA: ledger.RestartPin.SHA256, Start: scope.OldStart + 1}
			if _, err = writeIntrusionStartupRestartRecord(handoff, intrusionStartupClaimLeaf, claim); err != nil {
				t.Fatal(err)
			}
			read, err := readIntrusionStartupRestartLedger(root, handoff, scope, capsuleSHA, owner)
			if noDispatch {
				if err == nil {
					t.Fatal("stop-only record accepted a replacement claim")
				}
				return
			}
			if err != nil || read.Claim != claim || read.Ack.Job != job {
				t.Fatal("valid claim did not preserve original reply history", err)
			}
			if err = handoff.WriteFile(intrusionStartupClaimLeaf, []byte("{}\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err = readIntrusionStartupRestartLedger(root, handoff, scope, capsuleSHA, owner); err == nil {
				t.Fatal("partial claim was treated as healthy")
			}
		})
	}
}

// Owned private fixture only. The build does not expose a service or CLI route.
func TestOwnedM539StartupRestart(t *testing.T) {
	phase := os.Getenv("PANEL_OWNED_M539_PRIVATE_RESTART")
	if phase == "" {
		t.Skip("explicit owned private service fixture only")
	}
	fixture, target := "/var/lib/panel-m511-qa/m539-switch-v2", "panel-m539-replacement-v2.service"
	const boot = "eddc3c84-86ac-4b6b-82b5-7c9cd898fc8d"
	host, _ := os.Hostname()
	executable, _ := os.Executable()
	liveProof := executable == "/var/lib/panel-m511-qa/m540-switch-v1/executor.test"
	coverage := executable == "/var/lib/panel-m511-qa/m541-switch-v1/executor.test"
	if liveProof {
		fixture, target = "/var/lib/panel-m511-qa/m540-switch-v1", "panel-m540-replacement-v1.service"
	}
	if coverage {
		fixture, target = "/var/lib/panel-m511-qa/m541-switch-v1", "panel-m541-replacement-v1.service"
	}
	bootRaw, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	machine, _ := os.ReadFile("/etc/machine-id")
	if os.Geteuid() != 0 || host != "lima-panel-managed-m511-debian12" || executable != fixture+"/executor.test" ||
		string(bootRaw) != boot+"\n" || hardeningJournalDigest(machine) != "f72c3abdc2a1e446189f56bc55e5dbdec662b3ea00d8fa8d702ffc8fe5945792" {
		t.Fatal("unexpected fixture machine, boot or executable")
	}
	root, err := os.OpenRoot(fixture + "/64646464646464646464646464646464-65656565656565656565656565656565/definition")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	handoff, _, err := intrusionBackendOpenPrivate(root, "handoff", false)
	if err != nil {
		t.Fatal(err)
	}
	defer handoff.Close()
	raw, pin, err := intrusionStartupReadRestartRecord(handoff, "capsule.json", intrusionStartupHandoffLimit)
	var capsule intrusionStartupHandoffCapsule
	inPrivateNetwork := coverage && phase != "dispatch"
	if err != nil || decodeIntrusionV2JSON(raw, &capsule) != nil || capsule.Scope.Unit != target || capsule.Scope.BootID != boot ||
		(capsule.Scope.NetNS == intrusionTargetNetNS()) != inPrivateNetwork || len(capsule.Rows) != 2 {
		t.Fatal("wrong private capsule", err)
	}
	scope := capsule.Scope
	s := New(Config{})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	owner, err := s.intrusionStartupDefinitionOwner(ctx)
	if err != nil {
		t.Fatal(err)
	}
	check := func(ctx context.Context, pid uint32, ticks uint64, invocation string) error {
		info, err := s.Config.Inspect(ctx, "/usr/bin/systemctl", "show", target,
			"--property=MainPID,InvocationID,ActiveState,ControlGroup")
		pidText := strconv.FormatUint(uint64(pid), 10)
		if err != nil || !strings.Contains(info, "MainPID="+pidText+"\n") ||
			!strings.Contains(info, "InvocationID="+invocation+"\n") ||
			!strings.Contains(info, "ControlGroup="+scope.Cgroup+"\n") || !strings.Contains(info, "ActiveState=active\n") {
			return errors.New("private manager changed")
		}
		fd, err := unix.PidfdOpen(int(pid), 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		proc := "/proc/" + pidText
		stat, err := os.ReadFile(proc + "/stat")
		if err != nil {
			return err
		}
		p, err := parseProcStat(int(pid), string(stat), uint64(os.Getpagesize()))
		group, ge := os.ReadFile(proc + "/cgroup")
		var ns unix.Stat_t
		ready := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		if err != nil || p.StartTime != ticks || ge != nil || !bytes.Equal(group, []byte("0::"+scope.Cgroup+"\n")) ||
			unix.Stat(proc+"/ns/net", &ns) != nil || ns.Ino != scope.NetNS {
			return errors.New("private proc identity changed")
		}
		if _, err := unix.Poll(ready, 0); err != nil || ready[0].Revents != 0 {
			return errors.New("private process exited")
		}
		return nil
	}
	boundary := func(ctx context.Context) error { return check(ctx, scope.OldPID, scope.OldStart, scope.OldInvocation) }
	switch phase {
	case "dispatch":
		realRun := s.Config.Run
		var calls int
		var realReply string
		s.Config.Run = func(ctx context.Context, name string, args ...string) (string, error) {
			out, err := realRun(ctx, name, args...)
			for _, arg := range args {
				if arg == "TryRestartUnit" {
					calls++
					if err == nil {
						realReply = out
						return "", errors.New("QA discarded actual bus reply")
					}
				}
			}
			return out, err
		}
		if job, err := s.dispatchIntrusionStartupRestart(ctx, root, handoff, scope, pin.SHA256, owner, boundary); err == nil || job != 0 || calls != 1 || realReply == "" {
			t.Fatal("expected a single real dispatch with an intentionally discarded reply", job, calls, err)
		}
		if job, err := s.dispatchIntrusionStartupRestart(ctx, root, handoff, scope, pin.SHA256, owner, boundary); err == nil || job != 0 || calls != 1 {
			t.Fatal("same durable intent caused a second dispatch", job, calls, err)
		}
		t.Logf("real_reply_SHA256=%s", core.Hash(realReply))
	case "observe", "missing":
		state, err := readIntrusionStartupRestartLedger(root, handoff, scope, pin.SHA256, owner)
		if err != nil || !state.ClaimPin.Exists || state.Ack.Job != 0 {
			t.Fatal("unexpected original lost reply ledger", err)
		}
		if err := check(ctx, state.Claim.PID, state.Claim.Start, state.Claim.InvocationID); err != nil {
			t.Fatal(err)
		}
		if job, err := s.readIntrusionStartupUnitJob(ctx, owner, target); err != nil || job != 0 {
			t.Fatal(job, err)
		}
		t.Logf("original_intent_SHA256=%s replacement_claim_SHA256=%s", state.RestartPin.SHA256, state.ClaimPin.SHA256)
		if liveProof || coverage {
			historical, err := os.ReadFile("/var/lib/panel-m511-qa/m538-native-v1/security/intrusion-backend-operations/67676767676767676767676767676767-31097a774f6129da4f63daa18b2313eb/guard.json")
			if err != nil || hardeningJournalDigest(historical) != "2401392cb300e35a5c6c7feaffa796bdbbe78e516f6afd411f8181cf825ee14d" {
				t.Fatal("original v2 guard unavailable", err)
			}
			old, err := intrusionBackendGuardDecode(historical)
			if err != nil || old.Startup == nil || old.Startup.Format != 2 {
				t.Fatal("original v2 guard changed", err)
			}
			inspect := s.Config.Inspect
			s.Config.Inspect = func(ctx context.Context, name string, args ...string) (string, error) {
				if name == "/usr/bin/fail2ban-client" {
					args = append([]string{"-s", fixture + "/control.sock"}, args...)
				}
				return inspect(ctx, name, args...)
			}
			if coverage {
				cas, err := openIntrusionNftCAS()
				if err != nil {
					t.Fatal(err)
				}
				defer cas.Close()
				result, err := s.observeIntrusionStartupReplacementCoverage(ctx, cas, state, []int{24141}, "panel_m541_migration",
					func(ctx context.Context) error {
						if err := check(ctx, state.Claim.PID, state.Claim.Start, state.Claim.InvocationID); err != nil {
							return err
						}
						job, err := s.readIntrusionStartupUnitJob(ctx, owner, target)
						if err != nil || job != 0 {
							return errors.New("private replacement is not idle")
						}
						return nil
					},
					func(ctx context.Context, _ uint32) (intrusionBackendKernelObservation, error) {
						return s.readIntrusionBackendKernelSample(ctx, "panel_m541_migration")
					})
				if phase == "missing" {
					if err == nil || !strings.Contains(err.Error(), "旧受管链") {
						t.Fatal("did not reject a missing actual kernel rule", err)
					}
					t.Log("live_ticket_missing_kernel_rule_rejected")
					return
				}
				if err != nil || len(result.ActiveAddresses) != 2 {
					t.Fatal("replacement kernel coverage unavailable", err)
				}
				data, err := json.Marshal(result)
				if err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(fixture+"/go-kernel-coverage.json", append(data, '\n'), 0600); err != nil {
					t.Fatal(err)
				}
			}
			proof, err := s.readIntrusionStartupReplacementProof(ctx, state)
			if err != nil || len(proof.Rows) != 2 {
				t.Fatal("live replacement tickets unavailable", err)
			}
			if err = check(ctx, proof.PID, proof.Start, proof.Invocation); err != nil {
				t.Fatal(err)
			}
			proofAgain, err := s.readIntrusionStartupReplacementProof(ctx, state)
			if err != nil || proofAgain.Nonce == proof.Nonce {
				t.Fatal("replacement proof was not fresh", err)
			}
			data, err := json.Marshal(proof)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(fixture+"/go-live-proof.json", append(data, '\n'), 0600); err != nil {
				t.Fatal(err)
			}
		}
	default:
		t.Fatal("unexpected fixture phase")
	}
}
