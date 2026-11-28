//go:build linux

package executor

import (
	"os/exec"
	"strings"
	"testing"
)

func TestIntrusionTargetDetachPythonIteratorAndUnknownWrite(t *testing.T) {
	// Actual method AST with constructed typed adapters, real flock/files and
	// an in-flight Python iterator. This is not a Fail2ban/native/API fixture.
	script := `import ast,fcntl,hashlib,json,os,pathlib,tempfile,threading,types,sys
from collections import OrderedDict
tree=ast.parse(sys.stdin.read());cls=next(n for n in tree.body if isinstance(n,ast.ClassDef)and n.name=='Action');methods=[n for n in cls.body if isinstance(n,ast.FunctionDef)and n.name in ('_panel_detach','_panel_detach_exchange','_panel_resume_detach','_panel_continue_detach','_panel_resume_names','_panel_resume_chain')];assert len(methods)==6
class Actions:pass
class BanManager:pass
class Object:pass
env={'OrderedDict':OrderedDict,'BanManager':BanManager,'fcntl':fcntl,'hashlib':hashlib,'json':json,'os':os,'_panel_unique_object':lambda pairs:dict(pairs)}
exec(compile(ast.Module(body=methods,type_ignores=[]),'actual-detach-method','exec'),env)
call=env['_panel_detach'];cases=[]
for kind in ('confirmed','partial_unknown','missing','write-failed','target-present','reload','gate-busy'):
 with tempfile.TemporaryDirectory() as tmp:
  base=pathlib.Path(tmp);lease=base/'dispatch.lock';lease.write_bytes(b'');obj=Object();legacy=Object();actions=Actions();manager=BanManager();manager.tickets=[{'identity':object(),'start':17.125,'end':617.125,'banned':True}];original=OrderedDict((('iptables-multiport',legacy),('nftables',obj)));actions._actions=original;actions.banManager=manager
  obj._panel_gate=threading.Lock();obj._panel_native_gate=threading.RLock();obj._panel_directory=base;obj._panel_source_sha='a'*64
  obj._panel_detach_exchange=types.MethodType(env['_panel_detach_exchange'],obj);obj._panel_resume_names=types.MethodType(env['_panel_resume_names'],obj);obj._panel_resume_chain=types.MethodType(env['_panel_resume_chain'],obj)
  obj._panel_open_lease=lambda:os.open(lease,os.O_RDONLY);obj._panel_lease_check=lambda fd:None;obj._panel_live=lambda **kw:None
  def inventory():
   assert actions._actions is original and list(original)==['iptables-multiport','nftables'] and original['nftables'] is obj
   return actions
  obj._panel_actions=inventory;obj._panel_target_image=lambda:('{}','present' if kind=='target-present' else None,None)
  blobs={n:(n+' original').encode() for n in ('arm.json','fence.json','observation.json','target-cleanup.intent.json')}
  state='confirmed' if kind=='confirmed' else 'partial_unknown'
  if kind=='missing':state='missing'
  decision={'format':1,'id':'b'*32,'attempt':'c'*32,'guard_sha256':'d'*64,'module_sha256':obj._panel_source_sha,'current_phase_sha256':'e'*64,'netns':os.stat('/proc/self/ns/net').st_ino,'at':'2026-11-05T00:00:00Z','cleanup_receipt_state':state,'historical_cleanup_confirmed':state=='confirmed','continuation_basis':'original_receipt_and_current_legacy_coverage' if state=='confirmed' else 'current_absence_and_legacy_coverage_not_commit_history'}
  for key,n in (('arm_sha256','arm.json'),('fence_sha256','fence.json'),('observation_sha256','observation.json'),('cleanup_intent_sha256','target-cleanup.intent.json')):decision[key]=hashlib.sha256(blobs[n]).hexdigest()
  if state!='missing':blobs['target-cleanup.receipt.json']=b'original confirmed' if state=='confirmed' else b''
  decision['cleanup_receipt_sha256']=hashlib.sha256(blobs['target-cleanup.receipt.json']).hexdigest() if state!='missing' else ''
  blobs['target-detach.intent.json']=json.dumps(decision,sort_keys=True).encode();obj._panel_read_file=lambda n,maximum:blobs[n]
  env['_PANEL']={'id':decision['id'],'attempt':decision['attempt'],'guard_sha256':decision['guard_sha256'],'pid':str(os.getpid()),'start':'17'}
  before=list(manager.tickets);ticket=manager.tickets[0];ticket_copy=dict(ticket);observed=[];entered=threading.Event();resume=threading.Event()
  def worker():
   for name,action in original.items():
    observed.append((name,action));entered.set();assert resume.wait(3)
  thread=threading.Thread(target=worker);thread.start();assert entered.wait(3)
  if kind=='reload':actions._reload_actions={}
  if kind=='gate-busy':obj._panel_gate.acquire()
  if kind=='write-failed':
   def failing_open(path,*args,**kw):
    if str(path).endswith('target-detach.result.json'):raise OSError('constructed failure after registry exchange')
    return os.open(path,*args,**kw)
   env['os']=types.SimpleNamespace(scandir=os.scandir,stat=os.stat,path=os.path,open=failing_open,O_WRONLY=os.O_WRONLY,O_CREAT=os.O_CREAT,O_EXCL=os.O_EXCL,O_NOFOLLOW=os.O_NOFOLLOW,O_CLOEXEC=os.O_CLOEXEC,close=os.close)
  error=None
  try:result=call(obj)
  except BaseException as e:error=e
  finally:
   env['os']=os
   if kind=='gate-busy':obj._panel_gate.release()
   resume.set();thread.join(3);assert not thread.is_alive()
  assert observed==[('iptables-multiport',legacy),('nftables',obj)] and list(original)==['iptables-multiport','nftables']
  assert manager.tickets==before and manager.tickets[0] is ticket and ticket==ticket_copy and actions.banManager is manager
  if kind in ('target-present','reload','gate-busy'):
   assert error is not None and actions._actions is original and not (base/'target-detach.result.json').exists()
  else:
   assert actions._actions is not original and list(actions._actions)==['iptables-multiport'] and actions._actions['iptables-multiport'] is legacy
   if kind=='write-failed':assert error is not None and not (base/'target-detach.result.json').exists()
   else:
    assert error is None;stored=json.loads((base/'target-detach.result.json').read_bytes());assert result==stored and result['old_mapping_unchanged'] and not result['native_called'] and not result['tickets_mutated']
   try:call(obj);raise AssertionError('latched operation replayed')
   except ValueError as e:assert 'observe only' in str(e)
  cases.append(kind)
print(json.dumps({'constructed_iterator_cases':cases,'passed':True,'native':False}))`
	cmd := exec.Command("python3", "-I", "-B", "-c", script)
	cmd.Stdin = strings.NewReader(intrusionTicketActionBody)
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatal("actual detach AST concurrency", e, string(out))
	}
}
