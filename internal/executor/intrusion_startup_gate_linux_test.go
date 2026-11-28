//go:build linux

package executor

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"local/panel/internal/core"
)

func intrusionStartupGateFixture(t *testing.T) (*Service, intrusionBackendGuard, []byte, intrusionBackendObservation, intrusionCurrentGateSpec) {
	t.Helper()
	s, _, g, v := intrusionStartupFixture(t)
	g.Startup = &v
	g, err := intrusionBackendGuardDerive(g)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := intrusionBackendGuardEncode(g)
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	spec := intrusionCurrentGateSpec{3, g.ID, g.Attempt, core.ID(), hardeningJournalDigest(raw), p.BootID, s.Config.SecurityDir, v.Manager, p.Observation.Legacy.Version, p.Observation.Legacy.Recipe, "3456", "1234567", intrusionBackendProgram{"/usr/bin/panel-executor", core.Hash("startup worker fixture")}, 123, 1, 1 + intrusionCurrentGateLifetimeNS}
	return s, g, raw, p.Observation, spec
}

func TestIntrusionStartupGateSeparateOriginalProcessAndLegacyHashes(t *testing.T) {
	_, g, raw, current, spec := intrusionStartupGateFixture(t)
	if core.Hash(intrusionCurrentGateBody) != "c0474d6d95fae71f975d67f16f9bf0e0c55a65eaaf51cff80276df048038bba9" || core.Hash(intrusionCurrentRPCBody) != "4a80c0928b7dff5f9ac701d6cc8f6f004c9a8d51ec6d32f7e02358380c3482af" {
		t.Fatal("old embedded protocols changed")
	}
	module, binding, rpc, err := renderIntrusionStartupGate(g, raw, current, spec)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(module, []byte("_LEASE['format'] != 3")) || !strings.Contains(rpc, "spec['format']!=3") || bytes.Contains(module, []byte("address = 'panel-current-'")) || bytes.Contains(module, []byte("arm_stop")) {
		t.Fatal("wrong protocol projection")
	}
	var b map[string]any
	if json.Unmarshal(binding, &b) != nil || b["module_sha256"] != core.Hash(string(module)) {
		t.Fatal("wrong module binding")
	}
	if _, _, err = renderIntrusionCurrentGate(g, raw, current, spec); err == nil {
		t.Fatal("legacy renderer accepted startup format")
	}
	old := spec
	old.Format = 2
	if _, _, err = renderIntrusionCurrentGate(g, raw, current, old); err == nil {
		t.Fatal("legacy renderer accepted still-original process")
	}
	cmd := exec.Command("python3", "-I", "-B", "-c", "import json,sys;v=json.load(sys.stdin);compile(v['module'],'<startup-module>','exec');compile(v['rpc'],'<startup-rpc>','exec')")
	data, _ := json.Marshal(map[string]string{"module": string(module), "rpc": rpc})
	cmd.Stdin = bytes.NewReader(data)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	for _, kind := range []string{"format", "manager", "new-process", "no-startup", "control", "guard", "worker", "deadline", "overflow", "recipe", "namespace"} {
		t.Run(kind, func(t *testing.T) {
			x := spec
			changed := g
			ob := current
			switch kind {
			case "format":
				x.Format = 2
			case "manager":
				x.Manager.InvocationID = core.ID()
			case "new-process":
				ob.Legacy.PID = "5678"
				x.Manager.PID = "5678"
			case "no-startup":
				changed.Startup = nil
			case "control":
				x.Control = g.ID
			case "guard":
				x.GuardSHA256 = core.Hash("other")
			case "worker":
				x.WorkerPID = current.Legacy.PID
			case "deadline":
				x.DeadlineBoottimeNS++
			case "overflow":
				x.IssuedBoottimeNS = math.MaxInt64 - 1
			case "recipe":
				x.Legacy.Values = map[string]string{}
			case "namespace":
				x.NetNS = 0
			}
			request := raw
			if kind == "no-startup" {
				request, _ = intrusionBackendGuardEncode(changed)
			}
			if _, _, _, err := renderIntrusionStartupGate(changed, request, ob, x); err == nil {
				t.Fatal("unbound startup protocol accepted")
			}
		})
	}
}

func TestIntrusionStartupGateStopSource(t *testing.T) {
	body, _, err := intrusionStartupGateSource()
	if err != nil {
		t.Fatal(err)
	}
	stop, err := intrusionStartupStopGate(body)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := intrusionStartupStopGate(stop); err == nil {
		t.Fatal("stop source was rendered twice")
	}
	cmd := exec.Command("python3", "-I", "-B", "-c", "import sys;compile(sys.stdin.buffer.read(),'<startup-stop-module>','exec')")
	cmd.Stdin = strings.NewReader(stop)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatal(err, string(out))
	}
	t.Logf("startup-stop-body-SHA256=%s", core.Hash(stop))
}

func TestIntrusionStartupGateFrameDoesNotBroadenRecoveryDecoder(t *testing.T) {
	spec, sha, st, frame := intrusionCurrentStaticFixture(t)
	spec.Format = 3
	st.Identity = intrusionCurrentIdentity(spec, sha)
	data, _ := json.Marshal(st)
	wire, _ := json.Marshal(frame)
	if _, err := intrusionCurrentStaticDecode(data, spec, sha); err == nil {
		t.Fatal("old static path accepted new format")
	}
	if _, err := intrusionCurrentFrameDecode(wire, spec, sha, "ready", 2); err == nil {
		t.Fatal("old frame path accepted new format")
	}
	if _, err := intrusionCurrentStaticDecodeFormat(data, spec, sha, 3); err != nil {
		t.Fatal(err)
	}
	if _, err := intrusionCurrentFrameDecodeFormat(wire, spec, sha, "ready", 2, 3); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"unfinished", "changed-object", "duration", "nonfinite", "expired-budget", "wrong-format"} {
		t.Run(kind, func(t *testing.T) {
			var x intrusionCurrentFrame
			if json.Unmarshal(wire, &x) != nil {
				t.Fatal("fixture")
			}
			now := int64(2)
			format := 3
			switch kind {
			case "unfinished":
				x.Rows[0].Banned = false
			case "changed-object":
				x.Rows[0].Object = 0
			case "duration":
				x.Rows[0].Duration++
			case "nonfinite":
				x.Rows[0].Start = math.NaN()
			case "expired-budget":
				now = spec.DeadlineBoottimeNS
			case "wrong-format":
				format = 2
			}
			b, err := json.Marshal(x)
			if kind == "nonfinite" {
				if err == nil {
					t.Fatal("nonfinite encoded")
				}
				return
			}
			if _, err := intrusionCurrentFrameDecodeFormat(b, spec, sha, "ready", now, format); err == nil {
				t.Fatal("invalid fresh startup frame accepted")
			}
		})
	}
}

func TestIntrusionStartupCoordinatorOrphanAlwaysBlocksClosureAndUpgrade(t *testing.T) {
	for _, kind := range []string{"directory", "partial", "empty", "fifo", "dangling"} {
		t.Run(kind, func(t *testing.T) {
			s, _, _ := intrusionBackendGuardFixture(t)
			p := filepath.Join(s.Config.SecurityDir, intrusionStartupGateDirectory)
			var err error
			switch kind {
			case "directory":
				err = os.Mkdir(p, 0700)
			case "partial":
				err = os.WriteFile(p, []byte("partial"), 0600)
			case "empty":
				err = os.WriteFile(p, nil, 0600)
			case "fifo":
				err = unix.Mkfifo(p, 0600)
			case "dangling":
				err = os.Symlink("absent", p)
			}
			if err != nil {
				t.Fatal(err)
			}
			before := intrusionUpgradeInventory(t, s.Config.SystemRoot)
			if s.intrusionStartupFilesRequireClosed() == nil || s.intrusionBackendClosedHistoryAdmission() == nil {
				t.Fatal("orphan admitted")
			}
			if !reflect.DeepEqual(before, intrusionUpgradeInventory(t, s.Config.SystemRoot)) {
				t.Fatal("orphan marker repaired")
			}
		})
	}
}

func TestIntrusionStartupReplyRequiresActualIdentityAndNoBareSuccess(t *testing.T) {
	_, _, _, _, spec := intrusionStartupGateFixture(t)
	sha := core.Hash("exact module")
	for _, kind := range []string{"exact-stage", "exact-begin", "bare", "false", "wrong-format", "other-control", "unknown", "duplicate", "phase"} {
		t.Run(kind, func(t *testing.T) {
			phase := "stage"
			result := intrusionCurrentGateAction
			if kind == "exact-begin" {
				phase = "begin"
				result = "started"
			}
			v := map[string]any{"format": 3, "passed": true, "phase": phase, "result": result, "identity": intrusionCurrentIdentity(spec, sha)}
			switch kind {
			case "bare":
				v = map[string]any{"passed": true}
			case "false":
				v["passed"] = false
			case "wrong-format":
				v["format"] = 2
			case "other-control":
				id := intrusionCurrentIdentity(spec, sha)
				id.Control = core.ID()
				v["identity"] = id
			case "unknown":
				v["extra"] = true
			case "phase":
				v["phase"] = "begin"
			}
			b, _ := json.Marshal(v)
			if kind == "duplicate" {
				b = append([]byte(`{"passed":true,`), b[1:]...)
			}
			err := intrusionStartupReplyValidate(spec, sha, phase, string(b))
			if (err == nil) != (kind == "exact-stage" || kind == "exact-begin") {
				t.Fatal("invalid reply outcome", err)
			}
		})
	}
}
