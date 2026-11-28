//go:build linux

package executor

import (
	"bytes"
	"context"
	"encoding/json"
	"math"
	"os/exec"
	"strings"
	"testing"
	"time"

	"local/panel/internal/core"
)

func TestIntrusionCurrentGateRendererOriginalNewManagerAndWorker(t *testing.T) {
	s, _, g, raw, cp := intrusionRejoinCheckpointFixture(t)
	p, err := intrusionBackendPlanDecode(g.Preparation, g.ID)
	if err != nil {
		t.Fatal(err)
	}
	v := intrusionCurrentGateSpec{Format: 2, ID: g.ID, Attempt: g.Attempt, Control: core.ID(), GuardSHA256: hardeningJournalDigest(raw), Boot: p.BootID, SecurityDir: s.Config.SecurityDir, Manager: cp.Manager, Version: cp.Current.Legacy.Version, Legacy: cp.Current.Legacy.Recipe, WorkerPID: "3456", WorkerStart: "1234567", Worker: intrusionBackendProgram{Path: "/usr/bin/panel-executor", SHA256: core.Hash("private worker")}, NetNS: 123, IssuedBoottimeNS: 1, DeadlineBoottimeNS: 1 + intrusionCurrentGateLifetimeNS}
	module, binding, e := renderIntrusionCurrentGate(g, raw, cp.Current, v)
	if e != nil {
		t.Fatal(e)
	}
	var b map[string]any
	if json.Unmarshal(binding, &b) != nil || b["module_sha256"] != core.Hash(string(module)) || !bytes.Contains(module, []byte(intrusionCurrentGateBody)) {
		t.Fatal("source/binding lost")
	}
	addr := intrusionCurrentGateAddress(g, v.Control)
	if len(addr) > 100 || addr != intrusionCurrentGateAddress(g, v.Control) || addr == intrusionCurrentGateAddress(g, core.ID()) {
		t.Fatal("fixed original abstract address")
	}
	for _, kind := range []string{"id", "attempt", "control", "guard", "boot", "manager", "legacy", "worker-pid", "worker-start", "worker-sha", "worker-path", "security-root", "security-relative", "deadline", "overflow", "netns"} {
		t.Run(kind, func(t *testing.T) {
			x := v
			switch kind {
			case "id":
				x.ID = core.ID()
			case "attempt":
				x.Attempt = core.ID()
			case "control":
				x.Control = g.ID
			case "guard":
				x.GuardSHA256 = core.Hash("foreign")
			case "boot":
				x.Boot = core.ID()
			case "manager":
				x.Manager.InvocationID = strings.Repeat("0", 32)
			case "legacy":
				x.Legacy.Values = map[string]string{}
			case "worker-pid":
				x.WorkerPID = cp.Current.Legacy.PID
			case "worker-start":
				x.WorkerStart = "01"
			case "worker-sha":
				x.Worker.SHA256 = ""
			case "worker-path":
				x.Worker.Path = "relative"
			case "security-root":
				x.SecurityDir = "/"
			case "security-relative":
				x.SecurityDir = "relative"
			case "deadline":
				x.DeadlineBoottimeNS++
			case "overflow":
				x.IssuedBoottimeNS = math.MaxInt64 - 1
			case "netns":
				x.NetNS = 0
			}
			if _, _, e := renderIntrusionCurrentGate(g, raw, cp.Current, x); e == nil {
				t.Fatal("unbound current coordinator", kind)
			}
		})
	}
}

func TestIntrusionCurrentGateLocksBoundedReleaseAndClosedProtocol(t *testing.T) {
	code := `import ast,json,sys,threading,socket,os,subprocess,time,datetime,types
body=json.loads(sys.stdin.read());tree=ast.parse(body)
keep=[]
for n in tree.body:
 if isinstance(n,ast.Import):keep.append(n)
 elif isinstance(n,ast.ImportFrom)and not n.module.startswith('fail2ban'):keep.append(n)
 elif isinstance(n,ast.FunctionDef)and n.name in ['_gate_unique','_gate_clock','_gate_snapshot']:keep.append(n)
 elif isinstance(n,ast.ClassDef)and n.name=='_CurrentMembershipLease':keep.append(n)
class BanTicket:
 def __init__(self):self.banned=8;self.restored=0;self.banEpoch=0;self.start=1700000000;self.duration=600
 def getID(self):return '192.0.2.31'
 def getTime(self):return self.start
 def getBanTime(self,default=None):return self.duration
 def getEndOfBanTime(self,default=None):return self.start+self.duration
 def getBanCount(self):return 2
class BanManager:
 def __init__(self):self._BanManager__lock=threading.Lock();self.ticket=BanTicket();self._BanManager__banList={self.ticket.getID():self.ticket}
 def getBanTime(self):return 600
class MyTime:
 time2str=staticmethod(lambda x:datetime.datetime.fromtimestamp(x,datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S'))
module=types.SimpleNamespace(_cmd_lock=threading.Lock());scope={'BanManager':BanManager,'BanTicket':BanTicket,'MyTime':MyTime,'_action_module':module};exec(compile(ast.Module(body=keep,type_ignores=[]),'<compiled-current-gate-core>','exec'),scope);Core=scope['_CurrentMembershipLease'];clock=scope['_gate_clock']
def read(s):
 raw=bytearray()
 while not raw.endswith(b'\n'):
  b=s.recv(1)
  if not b:break
  raw.extend(b)
 assert raw, 'unexpected early EOF'
 return json.loads(raw)
def start(ttl=2,pidfd=None,frame=None):
 manager=BanManager();server,peer=socket.socketpair();peer.settimeout(2);reasons=[]
 owned=pidfd is None
 if owned:pidfd=os.pidfd_open(os.getpid())
 if frame is None:frame=lambda phase,rows,labels:{'phase':phase,'rows':rows,'labels':labels}
 lease=Core(manager,server,clock()+int(ttl*1e9),pidfd,frame,reasons.append);thread=threading.Thread(target=lease.run);thread.start()
 return manager,peer,lease,thread,pidfd,owned,reasons
def finish(v):
 manager,peer,lease,thread,fd,owned,reasons=v
 peer.close();thread.join(3);assert not thread.is_alive(),reasons
 if owned:os.close(fd)
 assert manager._BanManager__lock.acquire(False);manager._BanManager__lock.release();assert module._cmd_lock.acquire(False);module._cmd_lock.release()
 return reasons
results=[]
v=start();m,p,l,t,fd,own,r=v;first=read(p);assert first['phase']=='ready'and len(first['rows'])==1 and first['rows'][0]['banned']is True and first['rows'][0]['restored']is False
assert not m._BanManager__lock.acquire(False)and not module._cmd_lock.acquire(False)
identity=id(m.ticket);before=(m.ticket.start,m.ticket.duration,m.ticket.banned)
p.sendall(b'{"operation":"check"}\n');assert read(p)['phase']=='checked'
p.sendall(b'{"operation":"release"}\n');reasons=finish(v);assert reasons==['explicit_release']and id(m.ticket)==identity and before==(m.ticket.start,m.ticket.duration,m.ticket.banned);results.append('both-real-primitive-locks-and-unchanged-fixture-ticket')
module._cmd_lock.acquire();v=start();p=v[1];p.settimeout(.08)
try:read(p);raise AssertionError('not drained')
except TimeoutError:pass
assert v[0]._BanManager__lock.acquire(False);v[0]._BanManager__lock.release();module._cmd_lock.release();p.settimeout(2);assert read(p)['phase']=='ready';assert finish(v)==['peer_channel_closed'];results.append('inflight-native-lock-drained-before-membership')
child=subprocess.Popen([sys.executable,'-I','-B','-c','import time;time.sleep(20)']);pidfd=os.pidfd_open(child.pid)
try:
 v=start(pidfd=pidfd);assert read(v[1])['phase']=='ready';child.kill();child.wait(timeout=3);assert v[2].cancelled.wait(1);reasons=finish(v);assert reasons==['peer_process_gone'],reasons;results.append('actual-fixture-child-SIGKILL-independent-pidfd-release')
finally:
 if child.poll()is None:child.kill();child.wait()
 os.close(pidfd)
entered=threading.Event();allow=threading.Event()
def held_frame(*args):entered.set();assert allow.wait(2);return {'phase':'late'}
v=start(ttl=.2,frame=held_frame);assert entered.wait(1);assert v[2].cancelled.wait(1)
until=time.monotonic()+1
while not v[6]:
 assert time.monotonic()<until;time.sleep(.001)
assert v[6]==['deadline'];assert v[0]._BanManager__lock.acquire(False);v[0]._BanManager__lock.release();assert module._cmd_lock.acquire(False);module._cmd_lock.release();allow.set();finish(v);results.append('deadline-releases-even-blocked-frame-worker')
for payload in [b'{"operation":"native"}\n',b'{"operation":"check","operation":"release"}\n',b'{"operation":"check","extra":1}\n',b'x'*257]:
 v=start();read(v[1]);v[1].sendall(payload);finish(v);assert v[6]and v[6][0].startswith('ValueError');results.append('closed-request-refused')
v=start(ttl=3);read(v[1])
for _ in range(16):v[1].sendall(b'{"operation":"check"}\n');assert read(v[1])['phase']=='checked'
finish(v);assert v[6][0].startswith('ValueError');results.append('finite-request-count')
module._cmd_lock.acquire();v=start(ttl=.15);assert v[2].cancelled.wait(1);v[3].join(2);assert not v[3].is_alive();assert not module._cmd_lock.acquire(False);module._cmd_lock.release();finish(v);results.append('timeout-never-releases-another-owner-lock')
print(json.dumps({'passed':True,'checks':results,'constructed_BanManager_and_callbacks_not_real_daemon':True,'normal_native_calls':0}))`
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-I", "-B", "-c", code)
	body, _ := json.Marshal(intrusionCurrentGateBody)
	cmd.Stdin = bytes.NewReader(body)
	out, e := cmd.CombinedOutput()
	if e != nil {
		t.Fatal(e, string(out))
	}
	var result struct {
		Passed bool     `json:"passed"`
		Checks []string `json:"checks"`
	}
	if json.Unmarshal(out, &result) != nil || !result.Passed || len(result.Checks) != 10 {
		t.Fatal("current core checks", string(out))
	}
	t.Log(string(out))
}
