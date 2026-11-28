//go:build linux

package executor

import (
	"os/exec"
	"strings"
	"testing"
)

func TestIntrusionTargetDetachResumePythonFence(t *testing.T) {
	// Real method AST and real files/flock with constructed typed adapters.
	// This checks the late original RPC fence, not a real Fail2ban journey.
	script := `import ast,datetime,fcntl,hashlib,json,os,pathlib,re,tempfile,threading,types,sys
from collections import OrderedDict
tree=ast.parse(sys.stdin.read());cls=next(n for n in tree.body if isinstance(n,ast.ClassDef)and n.name=='Action');methods=[n for n in cls.body if isinstance(n,ast.FunctionDef)and n.name in ('_panel_detach','_panel_resume_detach','_panel_detach_exchange','_panel_continue_detach','_panel_resume_names','_panel_resume_chain')];assert len(methods)==6
class Actions:pass
class BanManager:pass
class Object:pass
env={'OrderedDict':OrderedDict,'BanManager':BanManager,'fcntl':fcntl,'hashlib':hashlib,'json':json,'os':os,'re':re,'datetime':datetime,'_panel_unique_object':lambda pairs:dict(pairs)}
exec(compile(ast.Module(body=methods,type_ignores=[]),'actual-resume-methods','exec'),env)
cases=[]
for kind in ('confirmed','partial_unknown','missing','late-original','wrong-control','wrong-decision','wrong-phase','bad-date','early-date','result-exists','latched','chain-2','chain-3','chain-old-entry','chain-old-token','chain-gap','chain-link','chain-duplicate','chain-overflow','chain-first-missing'):
 with tempfile.TemporaryDirectory()as tmp:
  base=pathlib.Path(tmp);lease=base/'dispatch.lock';lease.write_bytes(b'');obj=Object();legacy=Object();actions=Actions();manager=BanManager();manager.tickets=[{'identity':object(),'start':17.125,'duration':600}];original=OrderedDict((('iptables-multiport',legacy),('nftables',obj)));actions._actions=original;actions.banManager=manager
  obj._panel_gate=threading.Lock();obj._panel_native_gate=threading.RLock();obj._panel_directory=base;obj._panel_source_sha='a'*64;obj._panel_detach_exchange=types.MethodType(env['_panel_detach_exchange'],obj);obj._panel_resume_names=types.MethodType(env['_panel_resume_names'],obj);obj._panel_resume_chain=types.MethodType(env['_panel_resume_chain'],obj)
  obj._panel_open_lease=lambda:os.open(lease,os.O_RDONLY);obj._panel_lease_check=lambda fd:None;obj._panel_live=lambda **kw:None;obj._panel_actions=lambda:actions
  reads=[]
  def image():reads.append('target-read-only');return '{}',None,None
  obj._panel_target_image=image
  blobs={n:(n+' original').encode()for n in ('arm.json','fence.json','observation.json','target-cleanup.intent.json')}
  state=kind if kind in ('confirmed','partial_unknown','missing')else 'confirmed'
  d={'format':1,'id':'b'*32,'attempt':'c'*32,'guard_sha256':'d'*64,'module_sha256':obj._panel_source_sha,'current_phase_sha256':'e'*64,'netns':os.stat('/proc/self/ns/net').st_ino,'at':'2026-11-06T00:00:00.123456789Z','cleanup_receipt_state':state,'historical_cleanup_confirmed':state=='confirmed','continuation_basis':'original_receipt_and_current_legacy_coverage'if state=='confirmed'else 'current_absence_and_legacy_coverage_not_commit_history'}
  for key,n in (('arm_sha256','arm.json'),('fence_sha256','fence.json'),('observation_sha256','observation.json'),('cleanup_intent_sha256','target-cleanup.intent.json')):d[key]=hashlib.sha256(blobs[n]).hexdigest()
  if state!='missing':blobs['target-cleanup.receipt.json']=b'original confirmed'if state=='confirmed'else b''
  d['cleanup_receipt_sha256']=hashlib.sha256(blobs['target-cleanup.receipt.json']).hexdigest()if state!='missing'else ''
  blobs['target-detach.intent.json']=json.dumps(d,sort_keys=True).encode()
  r={'format':1,'id':d['id'],'attempt':d['attempt'],'control_id':'f'*32,'decision_sha256':hashlib.sha256(blobs['target-detach.intent.json']).hexdigest(),'current_phase_sha256':'1'*64,'netns':d['netns'],'at':'2026-11-06T00:00:00.12345679Z'}
  if kind=='wrong-control':r['control_id']=d['id']
  if kind=='wrong-decision':r['decision_sha256']='0'*64
  if kind=='wrong-phase':r['current_phase_sha256']='unknown'
  if kind=='bad-date':r['at']='2026-13-99T00:00:00Z'
  if kind=='early-date':r['at']='2026-11-06T00:00:00.123456788Z'
  blobs['target-detach.resume.json']=json.dumps(r,sort_keys=True).encode();(base/'target-detach.resume.json').write_bytes(blobs['target-detach.resume.json']);obj._panel_read_file=lambda n,maximum:blobs[n]
  active=r;active_leaf='target-detach.resume.json';token=None
  if kind.startswith('chain-'):
   for sequence in range(2,4 if kind=='chain-3'else 3):
    node={**r,'format':2,'sequence':sequence,'control_id':('e'if sequence==2 else '1')*32,'previous_control_id':active['control_id'],'previous_sha256':hashlib.sha256(blobs[active_leaf]).hexdigest()}
    if kind=='chain-link':node['previous_sha256']='0'*64
    if kind=='chain-duplicate':node['control_id']=r['control_id']
    active_leaf='target-detach.resume-%02d.json'%sequence;blobs[active_leaf]=json.dumps(node,sort_keys=True).encode();(base/active_leaf).write_bytes(blobs[active_leaf]);active=node
   token=active['control_id']
   if kind=='chain-old-token':token=r['control_id']
   if kind=='chain-gap':(base/'target-detach.resume-02.json').rename(base/'target-detach.resume-03.json')
   if kind=='chain-overflow':(base/'target-detach.resume-17.json').write_bytes(b'unknown retained original')
   if kind=='chain-first-missing':(base/'target-detach.resume.json').unlink()
  if kind=='result-exists':(base/'target-detach.result.json').write_bytes(b'')
  if kind=='latched':obj._panel_detach_latched=True
  env['_PANEL']={'id':d['id'],'attempt':d['attempt'],'guard_sha256':d['guard_sha256'],'pid':str(os.getpid()),'start':'17'}
  tickets=list(manager.tickets);fields=dict(tickets[0]);error=None
  try:
   if kind.startswith('chain-')and kind!='chain-old-entry':result=env['_panel_continue_detach'](obj,token)
   else:result=env['_panel_detach'if kind=='late-original'else '_panel_resume_detach'](obj)
  except BaseException as e:error=e
  assert list(original)==['iptables-multiport','nftables']and original['iptables-multiport']is legacy and original['nftables']is obj and manager.tickets==tickets and manager.tickets[0]is tickets[0]and tickets[0]==fields
  if kind!='chain-first-missing':assert(base/'target-detach.resume.json').read_bytes()==blobs['target-detach.resume.json']
  if kind in ('confirmed','partial_unknown','missing','chain-2','chain-3'):
   assert error is None and actions._actions is not original and list(actions._actions)==['iptables-multiport']
   stored=json.loads((base/'target-detach.result.json').read_bytes());assert stored==result and result['format']==2 and result['resume']=={'control_id':active['control_id'],'intent_sha256':hashlib.sha256(blobs[active_leaf]).hexdigest()}and not result['native_called']and not result['tickets_mutated']
   try:env['_panel_resume_detach'](obj);raise AssertionError('resume replayed')
   except ValueError as e:assert 'observe only'in str(e)
  else:
   assert error is not None and actions._actions is original
   if kind=='late-original':assert 'superseded'in str(error)and not reads
   if kind=='result-exists':assert(base/'target-detach.result.json').read_bytes()==b''
   else:assert not(base/'target-detach.result.json').exists()
  cases.append(kind)
print(json.dumps({'actual_AST_cases':cases,'passed':True,'native':False}))`
	cmd := exec.Command("python3", "-I", "-B", "-c", script)
	cmd.Stdin = strings.NewReader(intrusionTicketActionBody)
	if out, e := cmd.CombinedOutput(); e != nil {
		t.Fatal("actual resume/fence AST", e, string(out))
	}
}
