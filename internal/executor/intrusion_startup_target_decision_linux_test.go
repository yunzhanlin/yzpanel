//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func intrusionTargetDecisionFixture(t *testing.T) (*Service, *os.File, intrusionBackendGuard, []byte, *os.Root) {
	_, s, lock, g, raw, def := intrusionTargetDecisionControlFixture(t, false)
	return s, lock, g, raw, def
}

func intrusionTargetDecisionControlFixture(t *testing.T, publish bool) (*intrusionStartupFileControl, *Service, *os.File, intrusionBackendGuard, []byte, *os.Root) {
	return intrusionTargetDecisionControlProfileFixture(t, publish, 0)
}

func intrusionTargetDecisionControlProfileFixture(t *testing.T, publish bool, ticketMetadata int) (*intrusionStartupFileControl, *Service, *os.File, intrusionBackendGuard, []byte, *os.Root) {
	t.Helper()
	s, lock, g, v := intrusionStartupFixture(t)
	for _, name := range []string{intrusionStartupLauncher, intrusionStartupDropIn} {
		if err := os.MkdirAll(s.systemPath("/"+filepath.Dir(name)), 0755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"launcher", "service-dropin"} {
		if err := os.MkdirAll(s.systemPath("/"+intrusionStartupTrash(name)), 0700); err != nil {
			t.Fatal(err)
		}
	}
	image, err := s.readIntrusionStartupImage()
	if err != nil {
		t.Fatal(err)
	}
	v.Before = image
	g.Startup = &v
	g = intrusionStartupProtectedFixtureGuard(t, g)
	now, err := intrusionCurrentClock()
	if err != nil {
		t.Fatal(err)
	}
	g.Protection.IssuedBoottimeNS = now
	g.Protection.RecoveryDeadlineBoottimeNS = now + intrusionStartupProtectionRecoveryNS
	v.Format, v.HandoffRoot = 4, s.Config.SecurityDir
	v.TicketMetadata = ticketMetadata
	g.Startup = &v
	g, err = intrusionBackendGuardDerive(g)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := intrusionBackendGuardEncode(g)
	if err != nil {
		t.Fatal(err)
	}
	root, err := s.intrusionJournalRoot()
	if err != nil {
		t.Fatal(err)
	}
	err = intrusionBackendExclusiveWrite(root, intrusionPendingName, raw)
	root.Close()
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.openIntrusionStartupFileControl(lock, g, raw, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if publish {
		c.boundary = func(context.Context) error {
			if err := s.intrusionBackendGuardIdentity(lock, g, raw); err != nil {
				return err
			}
			_, err := c.projectionForPublication()
			return err
		}
		for _, name := range intrusionStartupSteadyNames {
			if err = c.Publish(context.Background(), name); err != nil {
				t.Fatal(err)
			}
		}
	}
	def, _, err := intrusionBackendOpenPrivate(c.root, intrusionStartupDefinitionDirectory, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { def.Close() })
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
	if err = s.transitionIntrusionFactory(ctx, lock, g, raw, "", func(context.Context, string, string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	return c, s, lock, g, raw, def
}

func TestIntrusionStartupTargetDecisionReservesOriginalAttempt(t *testing.T) {
	s, lock, g, guard, _ := intrusionTargetDecisionFixture(t)
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
	calls := 0
	if err := s.prepareIntrusionStartupTargetDecision(ctx, lock, g, guard, func(context.Context) error { calls++; return nil }); err != nil {
		t.Fatal(err)
	}
	root, _, err := s.intrusionStartupTargetRoot(g, false)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	raw, pin, err := intrusionRejoinRead(root, intrusionStartupTargetDecisionLeaf, "decision", 32<<10)
	if err != nil || !pin.Exists {
		t.Fatal(err)
	}
	d, err := intrusionStartupTargetDecisionDecode(raw, g, guard)
	if err != nil || calls != 2 || d.Factory.Inode == 0 || d.FactoryRecordsSHA == "" {
		t.Fatal(d, calls, err)
	}
	if err = s.prepareIntrusionStartupTargetDecision(ctx, lock, g, guard, func(context.Context) error { return nil }); err == nil {
		t.Fatal("reprepared original target decision")
	}
	again, after, err := intrusionRejoinRead(root, intrusionStartupTargetDecisionLeaf, "decision", 32<<10)
	if err != nil || !bytes.Equal(raw, again) || pin != after {
		t.Fatal("original decision refreshed", err)
	}
	if strings.Count(string(g.Startup.Files[1].After.Data), "LoadCredential=") != 2 || !bytes.Contains(g.Startup.Files[0].After.Data, []byte("enable_startup_target_proof")) {
		t.Fatal("format4 not distinct")
	}
	for _, kind := range []string{"deadline", "factory-size", "claim-policy", "other-job", "unknown"} {
		t.Run(kind, func(t *testing.T) {
			x := d
			switch kind {
			case "deadline":
				x.CreatedBoottime = x.Deadline
			case "factory-size":
				x.Factory.Size++
			case "claim-policy":
				x.RecipeSHA = strings.Repeat("a", 64)
			case "other-job":
				x.ID = g.Attempt
			}
			b, _ := intrusionStartupTargetCanonical(x)
			if kind == "unknown" {
				var m map[string]any
				json.Unmarshal(b, &m)
				m["extra"] = true
				b, _ = intrusionStartupTargetCanonical(m)
			}
			if _, err := intrusionStartupTargetDecisionDecode(b, g, guard); err == nil {
				t.Fatal("unbound decision accepted", kind)
			}
		})
	}
}

func TestIntrusionStartupTargetDecisionRejectsPartialOrLate(t *testing.T) {
	for _, kind := range []string{"no-boundary", "wrong-job", "foreign-file", "missing-confirmation", "partial-directory", "stop-intent", "claim", "cancel"} {
		t.Run(kind, func(t *testing.T) {
			s, lock, g, guard, def := intrusionTargetDecisionFixture(t)
			ctx, cancel := context.WithCancel(context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID))
			defer cancel()
			check := func(context.Context) error { return nil }
			switch kind {
			case "no-boundary":
				check = nil
			case "wrong-job":
				ctx = context.WithValue(ctx, intrusionJobContextKey{}, g.Attempt)
			case "foreign-file":
				if err := os.WriteFile(s.systemPath("/etc/fail2ban/jail.d/"+intrusionFactoryBaseName), []byte("# admin\n"), 0644); err != nil {
					t.Fatal(err)
				}
			case "missing-confirmation":
				r, _, e := s.intrusionFactoryTransitionRoot(g, false)
				if e != nil {
					t.Fatal(e)
				}
				e = r.Remove("forward.observed.json")
				r.Close()
				if e != nil {
					t.Fatal(e)
				}
			case "partial-directory":
				r, _, e := s.intrusionStartupTargetRoot(g, true)
				if e != nil {
					t.Fatal(e)
				}
				r.Close()
			case "stop-intent":
				if err := def.WriteFile(intrusionStartupStopLeaf, []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
			case "claim":
				r, _, e := intrusionBackendOpenPrivate(def, intrusionStartupHandoffDirectory, true)
				if e != nil {
					t.Fatal(e)
				}
				e = r.WriteFile(intrusionStartupClaimLeaf, []byte("{"), 0600)
				r.Close()
				if e != nil {
					t.Fatal(e)
				}
			case "cancel":
				check = func(context.Context) error { cancel(); return nil }
			}
			if err := s.prepareIntrusionStartupTargetDecision(ctx, lock, g, guard, check); err == nil {
				t.Fatal("unsafe target preparation accepted")
			}
			root, _, e := s.intrusionStartupTargetRoot(g, false)
			if e == nil {
				defer root.Close()
				if _, e = root.Lstat(intrusionStartupTargetDecisionLeaf); !os.IsNotExist(e) {
					t.Fatal("decision was published", e)
				}
			}
		})
	}
}

const intrusionTargetPythonReceiptProbe = `
import json,os,pathlib,sys,time
v=json.loads(pathlib.Path(sys.argv[1]).read_bytes())
decision=_handoff_decode(pathlib.Path(v['decision']).read_bytes())
scope=v['scope'];spec=v['spec']
_target_validate_decision(decision,spec,scope,time.clock_gettime_ns(time.CLOCK_BOOTTIME))
fd=os.open(v['factory_dir'],os.O_RDONLY|os.O_DIRECTORY)
try:_target_file_at(fd,decision['factory'])
finally:os.close(fd)
target=_handoff_dir(str(pathlib.Path(v['decision']).parent))
try:
    base=dict(format=1,decision_sha256=hashlib.sha256(pathlib.Path(v['decision']).read_bytes()).hexdigest(),claim_sha256=v['claim_sha256'],identity=v['claim'])
    accepted=dict(base,state='accepted',observed_boottime_ns=time.clock_gettime_ns(time.CLOCK_BOOTTIME),observed_wall_ns=time.time_ns())
    accepted_raw=_handoff_encode(accepted);_handoff_write(target,'accepted.json',accepted_raw)
    first=_target_loaded_once(target,base,accepted_raw,decision['factory'],spec['recipe_sha256'],scope['deadline_boottime_ns'])
    before=os.stat('loaded.json',dir_fd=target,follow_symlinks=False)
    second=_target_loaded_once(target,base,accepted_raw,decision['factory'],spec['recipe_sha256'],scope['deadline_boottime_ns'])
    after=os.stat('loaded.json',dir_fd=target,follow_symlinks=False)
    assert first==second and _handoff_identity(before)==_handoff_identity(after)
    print('python canonical receipts and once-only readback passed')
finally:os.close(target)
`

func TestIntrusionStartupTargetPythonReceiptsAndClaimBindings(t *testing.T) {
	s, lock, g, guard, _ := intrusionTargetDecisionFixture(t)
	ctx := context.WithValue(context.Background(), intrusionJobContextKey{}, g.ID)
	if err := s.prepareIntrusionStartupTargetDecision(ctx, lock, g, guard, func(context.Context) error { return nil }); err != nil {
		t.Fatal(err)
	}
	root, _, err := s.intrusionStartupTargetRoot(g, false)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	spec, err := intrusionStartupTargetSpecFor(g)
	if err != nil {
		t.Fatal(err)
	}
	claim := intrusionStartupRestartClaim{BootID: g.Startup.BootID, CapsuleSHA: strings.Repeat("a", 64), Format: 1, InvocationID: strings.Repeat("b", 32), NetNS: g.Protection.NetNS, PID: 2345, RestartSHA: strings.Repeat("c", 64), Start: 3456}
	claimRaw, _ := json.Marshal(claim)
	claimSHA := hardeningJournalDigest(append(claimRaw, '\n'))
	ledger := intrusionStartupRestartLedger{Claim: claim, ClaimPin: intrusionRejoinPin{Exists: true, SHA256: claimSHA}}
	input := map[string]any{"decision": filepath.Join(root.Name(), intrusionStartupTargetDecisionLeaf), "factory_dir": s.systemPath("/etc/fail2ban/jail.d"), "scope": intrusionStartupHandoffIdentity(g, guard, strings.Repeat("d", 64), strings.Repeat("e", 64)), "spec": spec, "claim": claim, "claim_sha256": claimSHA}
	data, _ := json.Marshal(input)
	inputPath := filepath.Join(t.TempDir(), "input.json")
	if err = os.WriteFile(inputPath, data, 0600); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(t.TempDir(), "probe.py")
	if err = os.WriteFile(script, []byte(intrusionStartupHandoffLaunchScript+"\n"+intrusionStartupTargetProofScript+"\n"+intrusionTargetPythonReceiptProbe), 0600); err != nil {
		t.Fatal(err)
	}
	output, err := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", script, inputPath).CombinedOutput()
	if err != nil {
		t.Fatal(string(output), err)
	}
	t.Log(strings.TrimSpace(string(output)))
	loaded, raw, err := s.readIntrusionStartupTargetConsumption(g, guard, ledger)
	if err != nil || loaded.State != "loaded" || len(raw) == 0 {
		t.Fatal(loaded, err)
	}
	for _, kind := range []string{"other-claim", "changed-acceptance", "partial-loaded", "changed-file"} {
		t.Run(kind, func(t *testing.T) {
			other := ledger
			if kind == "other-claim" {
				other.Claim.PID++
			} else if kind == "changed-file" {
				p := s.systemPath("/etc/fail2ban/jail.d/" + intrusionFactoryBaseName)
				before, _ := os.ReadFile(p)
				if err := os.WriteFile(p, []byte("# modified\n"), 0644); err != nil {
					t.Fatal(err)
				}
				defer os.WriteFile(p, before, 0644)
			} else {
				leaf := intrusionStartupTargetLoadedLeaf
				if kind == "changed-acceptance" {
					leaf = intrusionStartupTargetAcceptedLeaf
				}
				before, _ := root.ReadFile(leaf)
				if err := root.WriteFile(leaf, []byte("{"), 0600); err != nil {
					t.Fatal(err)
				}
				defer root.WriteFile(leaf, before, 0600)
			}
			if _, _, err := s.readIntrusionStartupTargetConsumption(g, guard, other); err == nil {
				t.Fatal("foreign or partial load receipt accepted")
			}
		})
	}
	// No service operations have run. The original pending backend guard stays.
	_, pending, err := s.intrusionBackendGuardPending()
	if err != nil || !bytes.Equal(pending, guard) {
		t.Fatal("receipt closed original guard", err)
	}
}

func TestIntrusionStartupTargetInvalidIdentityCannotDispatch(t *testing.T) {
	s := New(Config{Run: func(context.Context, string, ...string) (string, error) {
		t.Fatal("unqualified format4 dispatched")
		return "", nil
	}})
	if _, err := s.prepareIntrusionStartupModeAt(context.Background(), nil, intrusionBackendProgram{}, true, 4); err == nil {
		t.Fatal("format4 accepted missing original identity and lock")
	}
	l := intrusionStartupLease{g: intrusionBackendGuard{Startup: &intrusionStartupPlan{Format: 4}}}
	if err := l.publishAndLoadProtectedStartupFiles(context.Background()); err == nil {
		t.Fatal("format4 accepted missing authenticated lease")
	}
}

func TestIntrusionStartupTargetCredentialAndLauncherContract(t *testing.T) {
	s, _, g, _, _ := intrusionTargetDecisionFixture(t)
	want := [][]string{{intrusionStartupHandoffCredential, filepath.Join(g.Startup.handoffDirectory(), "capsule.json")}, {intrusionStartupTargetCredential, filepath.Join(filepath.Dir(g.Startup.handoffDirectory()), intrusionStartupTargetDirectory, intrusionStartupTargetDecisionLeaf)}}
	for _, kind := range []string{"both", "reversed", "missing-target", "wrong-target", "extra", "duplicate"} {
		t.Run(kind, func(t *testing.T) {
			values := append([][]string(nil), want...)
			switch kind {
			case "reversed":
				values = [][]string{want[1], want[0]}
			case "duplicate":
				values = [][]string{want[0], want[0]}
			case "missing-target":
				values = values[:1]
			case "wrong-target":
				values[1] = []string{intrusionStartupTargetCredential, "/wrong/decision.json"}
			case "extra":
				values = append(values, []string{"extra", "/unknown"})
			}
			s.Config.Run = func(_ context.Context, command string, args ...string) (string, error) {
				if command != "/usr/bin/busctl" {
					t.Fatal("unexpected credential command", command)
				}
				var out strings.Builder
				for i, typ := range []string{"a(ss)", "a(ss)", "a(say)", "a(say)"} {
					data := [][]string{}
					if i == 0 {
						data = values
					}
					raw, _ := json.Marshal(map[string]any{"type": typ, "data": data})
					out.Write(raw)
					out.WriteByte('\n')
				}
				return out.String(), nil
			}
			if err := s.requireStartupHandoffCredentials(context.Background(), ":1.7", g.Startup, "owned"); (err == nil) != (kind == "both" || kind == "reversed") {
				t.Fatal(kind, err)
			}
		})
	}
	file := filepath.Join(t.TempDir(), "launcher.py")
	if err := os.WriteFile(file, g.Startup.Files[0].After.Data, 0600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("/usr/bin/python3", "-I", "-B", "-c", "import ast,pathlib,sys;ast.parse(pathlib.Path(sys.argv[1]).read_text());print('format4 launcher syntax passed')", file).CombinedOutput()
	if err != nil {
		t.Fatal(string(out), err)
	}
}

func TestOwnedM640LegacyStartupBytesRemainAccepted(t *testing.T) {
	if os.Getenv("PANEL_OWNED_M640_LEGACY") != "original-three-images" {
		t.Skip("owned original capture only")
	}
	for _, format := range []int{1, 2, 3} {
		raw, err := os.ReadFile("/var/lib/panel-m554-qa/m640-legacy-goldens/startup-" + strconv.Itoa(format) + ".json")
		if err != nil {
			t.Fatal(err)
		}
		g, err := intrusionBackendGuardDecode(raw)
		if err != nil || g.Startup.Format != format {
			t.Fatal("original prior-image rejected", format, err)
		}
		encoded, err := intrusionBackendGuardEncode(g)
		if err != nil || !bytes.Equal(encoded, raw) {
			t.Fatal("original byte image changed", format, err)
		}
	}
}
