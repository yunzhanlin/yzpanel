//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"local/panel/internal/core"
)

func intrusionCurrentStaticFixture(t *testing.T) (intrusionCurrentGateSpec, string, intrusionCurrentStatic, intrusionCurrentFrame) {
	t.Helper()
	s, _, g, raw, cp := intrusionRejoinCheckpointFixture(t)
	p, e := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if e != nil {
		t.Fatal(e)
	}
	spec := intrusionCurrentGateSpec{Format: 2, ID: g.ID, Attempt: g.Attempt, Control: core.ID(), GuardSHA256: hardeningJournalDigest(raw), Boot: p.BootID, SecurityDir: s.Config.SecurityDir, Manager: cp.Manager, Version: cp.Current.Legacy.Version, Legacy: cp.Current.Legacy.Recipe, WorkerPID: "3456", WorkerStart: "1234567", Worker: intrusionBackendProgram{Path: "/usr/bin/panel-executor", SHA256: core.Hash("private worker")}, NetNS: 123, IssuedBoottimeNS: 1, DeadlineBoottimeNS: 1 + intrusionCurrentGateLifetimeNS}
	module, binding, e := renderIntrusionCurrentGate(g, raw, cp.Current, spec)
	if e != nil || len(binding) == 0 {
		t.Fatal(e)
	}
	sha := core.Hash(string(module))
	st := intrusionCurrentStatic{Format: 1, PID: spec.Manager.PID, ProcessStart: spec.Manager.Start, Version: spec.Version, Actions: []string{intrusionLegacyAction, intrusionCurrentGateAction}, Identity: intrusionCurrentIdentity(spec, sha), Recipe: spec.Legacy, Limits: map[string]int{"maxretry": 5, "findtime": 600, "bantime": 600, "maxmatches": 5}, JournalMatch: "_SYSTEMD_UNIT=ssh.service + _COMM=sshd", FilterMetadata: intrusionFilterMetadata{Format: 1, Version: spec.Version, SHA256: core.Hash("actual filter fixture")}}
	wire := intrusionLiveBanWire{Format: 1, PID: spec.Manager.PID, ProcessStart: spec.Manager.Start, Version: spec.Version, Bans: []string{"192.0.2.31 \t2023-11-14 22:13:20 + 600 = 2023-11-14 22:23:20"}}
	frame := intrusionCurrentFrame{Format: 1, ID: spec.ID, Attempt: spec.Attempt, Control: spec.Control, GuardSHA256: spec.GuardSHA256, ModuleSHA256: sha, Phase: "ready", Deadline: spec.DeadlineBoottimeNS, NetNS: spec.NetNS, PID: spec.Manager.PID, Start: spec.Manager.Start, Rows: []intrusionCurrentTicket{{IP: "192.0.2.31", Object: 1234, Start: 1700000000, Duration: 600, End: 1700000600, Banned: true, BanCount: 1}}, Wire: wire}
	return spec, sha, st, frame
}

func TestIntrusionCurrentStaticExplicitActionAndIdentity(t *testing.T) {
	spec, sha, st, _ := intrusionCurrentStaticFixture(t)
	raw, _ := json.Marshal(st)
	if _, e := intrusionCurrentStaticDecode(raw, spec, sha); e != nil {
		t.Fatal(e)
	}
	// Ordinary legacy decode MUST keep refusing this known-but-extra action.
	legacy := intrusionLegacyActionObservation{1, st.PID, st.ProcessStart, st.Version, st.Actions, st.Recipe}
	b, _ := json.Marshal(legacy)
	if _, e := intrusionLegacyActionDecode(b, st.PID, st.ProcessStart); e == nil {
		t.Fatal("ordinary parser accepted helper")
	}
	for _, kind := range []string{"helper-missing", "extra-action", "reversed", "identity-control", "identity-source", "identity-spec", "identity-worker", "recipe", "unknown-limit", "missing-limit", "minute", "journal", "metadata", "version", "null", "alias", "duplicate"} {
		t.Run(kind, func(t *testing.T) {
			var v intrusionCurrentStatic
			if json.Unmarshal(raw, &v) != nil {
				t.Fatal("fixture")
			}
			switch kind {
			case "helper-missing":
				v.Actions = v.Actions[:1]
			case "extra-action":
				v.Actions = append(v.Actions, "other")
			case "reversed":
				v.Actions = []string{intrusionCurrentGateAction, intrusionLegacyAction}
			case "identity-control":
				v.Identity.Control = core.ID()
			case "identity-source":
				v.Identity.ModuleSHA256 = core.Hash("foreign")
			case "identity-spec":
				v.Identity.SpecSHA256 = core.Hash("foreign")
			case "identity-worker":
				v.Identity.WorkerStart = "9876"
			case "recipe":
				v.Recipe.Values["actionban"] = "unknown"
			case "unknown-limit":
				v.Limits["arbitrary"] = 1
			case "missing-limit":
				delete(v.Limits, "maxmatches")
			case "minute":
				v.Limits["bantime"] = 601
			case "journal":
				v.JournalMatch = "_COMM=unknown"
			case "metadata":
				v.FilterMetadata.SHA256 = ""
			case "version":
				v.Version = "9.9"
			}
			b, _ := json.Marshal(v)
			switch kind {
			case "null":
				b = bytes.Replace(raw, []byte(`"limits":{`), []byte(`"limits":null,"unused":{`), 1)
			case "alias":
				b = bytes.Replace(raw, []byte(`"control":`), []byte(`"Control":`), 1)
			case "duplicate":
				b = append([]byte(`{"format":1,`), raw[1:]...)
			}
			if _, e := intrusionCurrentStaticDecode(b, spec, sha); e == nil {
				t.Fatal("unbound static accepted", kind)
			}
		})
	}
}

func TestIntrusionCurrentFrameExactCompletedTicketsAndFreshBudget(t *testing.T) {
	spec, sha, _, f := intrusionCurrentStaticFixture(t)
	raw, _ := json.Marshal(f)
	if _, e := intrusionCurrentFrameDecode(raw, spec, sha, "ready", 1); e != nil {
		t.Fatal(e)
	}
	for _, kind := range []string{"too-late", "before-issued", "phase", "module", "control", "wire-version", "wire-missing", "wire-other-ip", "banned-false", "object-zero", "object-overflow", "duration", "end", "count-zero", "epoch-overflow", "start-zero", "missing-bool", "alias", "extra", "null-rows"} {
		t.Run(kind, func(t *testing.T) {
			var v intrusionCurrentFrame
			if json.Unmarshal(raw, &v) != nil {
				t.Fatal("fixture")
			}
			now := int64(1)
			switch kind {
			case "too-late":
				now = spec.DeadlineBoottimeNS - 7e9
			case "before-issued":
				now = 0
			case "phase":
				v.Phase = "checked"
			case "module":
				v.ModuleSHA256 = core.Hash("foreign")
			case "control":
				v.Control = core.ID()
			case "wire-version":
				v.Wire.Version = "unknown"
			case "wire-missing":
				v.Wire.Bans = []string{}
			case "wire-other-ip":
				v.Rows[0].IP = "192.0.2.32"
			case "banned-false":
				v.Rows[0].Banned = false
			case "object-zero":
				v.Rows[0].Object = 0
			case "object-overflow":
				v.Rows[0].Object = 1 << 53
			case "duration":
				v.Rows[0].Duration++
			case "end":
				v.Rows[0].End++
			case "count-zero":
				v.Rows[0].BanCount = 0
			case "epoch-overflow":
				v.Rows[0].Epoch = 1 << 53
			case "start-zero":
				v.Rows[0].Start = 0
			case "null-rows":
				v.Rows = nil
			}
			b, _ := json.Marshal(v)
			switch kind {
			case "missing-bool":
				b = bytes.Replace(raw, []byte(`"restored":false,`), nil, 1)
			case "alias":
				b = bytes.Replace(raw, []byte(`"banned":`), []byte(`"Banned":`), 1)
			case "extra":
				b = append([]byte(`{"extra":1,`), raw[1:]...)
			}
			if _, e := intrusionCurrentFrameDecode(b, spec, sha, "ready", now); e == nil {
				t.Fatal("unbound frame accepted", kind)
			}
		})
	}
	// An upstream timing edit stays visible, rather than rewriting the ticket.
	f.Rows[0].Start = math.NaN()
	if _, e := json.Marshal(f); e == nil {
		t.Fatal("NaN serializes")
	}
	empty := f
	empty.Rows = []intrusionCurrentTicket{}
	empty.Wire.Bans = []string{}
	b, _ := json.Marshal(empty)
	if _, e := intrusionCurrentFrameDecode(b, spec, sha, "ready", 1); e != nil {
		t.Fatal("actual empty is valid", e)
	}
	name, e := intrusionCurrentGateModuleName(spec.Control)
	if e != nil || name != "current_"+spec.Control+".py" {
		t.Fatal("control module")
	}
	other, _ := intrusionCurrentGateModuleName(core.ID())
	if other == name {
		t.Fatal("module globals shared")
	}
}

func TestIntrusionCurrentStaticReadModeNeverReadsMembership(t *testing.T) {
	// Real Python adapter over a constructed primitive-only RPC transport. This
	// exercises the new command journey, not a real daemon or installed API.
	code := `import ast,json,sys,types,os,pathlib,stat,socket,pickle,struct
body=json.loads(sys.stdin.read());tree=ast.parse(body);tree.body=[n for n in tree.body if not isinstance(n,ast.If)]
scope={};exec(compile(tree,'<current-static-adapter>','exec'),scope)
commands=[];mode='current-static';pid=2345;start='1234'
class Info:
 st_dev=1;st_ino=2;st_uid=0;st_gid=0;st_mode=stat.S_IFDIR|0o755
class Path:
 def __init__(self,name):self.name=name
 @property
 def parents(self):return []
 def lstat(self):x=Info();x.st_mode=stat.S_IFSOCK|0o700;return x
 def __str__(self):return self.name
class Connection:
 def __enter__(self):return self
 def __exit__(self,*a):pass
 def settimeout(self,*a):pass
 def connect(self,*a):pass
 def getsockopt(self,*a):return struct.pack('3i',pid,0,0)
 def sendall(self,raw):
  args=pickle.loads(raw[:-len(scope['END'])]);assert scope['allowed'](args,mode=='current-static');commands.append(args)
  assert not (args[:2]==['status','sshd'] or 'banip'in args),'membership lock deadlock'
  if args==['version']:v='1.0.2'
  elif args[-1]=='actions':v=['iptables-multiport','panel-current-lease']
  elif args[-1]=='_panel_identity':v={str(i):i for i in range(13)}
  elif args[2]=='actionproperties':v=sorted(scope['LEGACY_FIELDS']+('ESCAPE_CRE','ESCAPE_VN_CRE'))
  elif args[2]=='action':v='observed property'
  elif args[-1]=='journalmatch':v=[['_SYSTEMD_UNIT=ssh.service'],['_COMM=sshd']]
  elif args[-1]in('maxretry','maxmatches'):v=5
  elif args[-1]in('findtime','bantime'):v=600
  else:v='metadata fixture'
  self.data=pickle.dumps((0,v),protocol=2)+scope['END']
 def recv(self,n):r=self.data[:n];self.data=self.data[n:];return r
scope['pathlib']=types.SimpleNamespace(Path=Path);scope['socket']=types.SimpleNamespace(socket=lambda *a:Connection(),AF_UNIX=1,SOCK_STREAM=1,SOL_SOCKET=1,SO_PEERCRED=1);scope['process_start_ticks']=lambda p:start;scope['os']=types.SimpleNamespace(geteuid=lambda:0);scope['sys']=types.SimpleNamespace(argv=['adapter',str(pid),mode]);scope['filter_metadata_fingerprint']=lambda version,values:{'format':1,'version':version,'sha256':'a'*64}
assert not scope['allowed'](['get','sshd','action','panel-current-lease','_panel_identity'])
scope['main']();assert commands and not any('banip'in c or c[0]=='set' for c in commands)
print(json.dumps({'checks':len(commands),'no_membership_or_mutation':True}))`
	cmd := exec.CommandContext(context.Background(), "/usr/bin/python3", "-I", "-B", "-c", code)
	raw, _ := json.Marshal(intrusionReadOnlyBatchScript)
	cmd.Stdin = bytes.NewReader(raw)
	out, e := cmd.CombinedOutput()
	if e != nil {
		t.Fatal(e, string(out))
	}
	if !strings.Contains(string(out), `"no_membership_or_mutation": true`) {
		t.Fatal(string(out))
	}
	t.Log(string(out))
	// Metadata projection remains an explicitly different record, not batch API.
	spec, sha, st, _ := intrusionCurrentStaticFixture(t)
	b, _ := json.Marshal(st)
	if _, e = intrusionDecodeReadOnlyBatch(b, spec.Manager.PID); e == nil {
		t.Fatal("ordinary batch broadened")
	}
	got, e := intrusionCurrentStaticDecode(b, spec, sha)
	if e != nil || !reflect.DeepEqual(got, st) {
		t.Fatal(e)
	}
}
