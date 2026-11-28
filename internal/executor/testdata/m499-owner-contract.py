# Executes actual production methods against constructed native responses.
# Real private filesystem O_EXCL/fsync/flock and real Python threads are used.
# This is NOT a Fail2ban/nft service acceptance.
import ast,contextlib,copy,fcntl,hashlib,ipaddress,json,os,pathlib,stat,sys,threading,time,types
source=sys.stdin.read();root=pathlib.Path(sys.argv[1]);os.umask(0o077)
policy={'format':1,'action':'nftables','name':'sshd','table':'f2b-table','chain':'f2b-chain','ipv4_set':'addr-set-sshd','ipv6_set':'addr6-set-sshd','ports':[2882],'max_matches':5}
_PANEL={'format':1,'id':'a'*32,'attempt':'b'*32,'guard_sha256':'c'*64,'boot':'fixture-boot','pid':'42','start':'100','policy':policy}
def image(families=(4,),handle=7):
 objects=[{'table':{'family':'inet','name':policy['table'],'handle':handle}}]
 if families:objects.append({'chain':{'family':'inet','table':policy['table'],'name':policy['chain'],'handle':1,'type':'filter','hook':'input','prio':-1,'policy':'accept'}})
 for family in families:
  name=policy['ipv4_set']if family==4 else policy['ipv6_set'];protocol='ip'if family==4 else'ip6';ip='127.0.0.3'if family==4 else'2001:db8::3'
  objects.extend([{'set':{'family':'inet','table':policy['table'],'name':name,'handle':2 if family==4 else 4,'type':'ipv4_addr'if family==4 else'ipv6_addr','elem':[ip]}},{'rule':{'family':'inet','table':policy['table'],'chain':policy['chain'],'handle':3 if family==4 else 5,'expr':[{'match':{'op':'==','left':{'payload':{'protocol':'tcp','field':'dport'}},'right':2882}},{'match':{'op':'==','left':{'payload':{'protocol':protocol,'field':'saddr'}},'right':'@'+name}},{'reject':{'type':'icmp'if family==4 else'icmpv6','expr':'port-unreachable'}}]}}])
 return {'nftables':objects}
class Base:
 def ban(self,info,cmd='<actionban>'):
  assert cmd in ('<actionban>','<actionreban>')
  self.calls.append('ban')
  if self.enter is not None:self.enter.set();assert self.release.wait(3)
  self.kernel=image((4,6)if self.second_family else(4,))
  if self.fail_ready:(self._panel_directory/'target-ready.json').write_text('original conflicting ready evidence')
  return True
 def reban(self,info):return self.ban(info,'<actionban>')
 def unban(self,info):self.calls.append('unban');return None
 def flush(self):self.calls.append('flush');return True
 def stop(self):self.calls.append('stop');self.kernel=None;return True
names={'_panel_unique_object','_panel_read_file','_panel_lease_check','_panel_open_lease','_panel_native_window','_panel_target_projection','_panel_target_image','_panel_owner_write','_panel_owner_before','_panel_dispatch_fence','ban','unban','flush','start','consistencyCheck','stop'}
tree=ast.parse(source);nodes=[]
for node in tree.body:
 if isinstance(node,ast.FunctionDef)and node.name in names:nodes.append(node)
 if isinstance(node,ast.ClassDef)and node.name=='Action':
  node.bases=[ast.Name(id='Base',ctx=ast.Load())];node.body=[n for n in node.body if isinstance(n,ast.FunctionDef)and n.name in names];nodes.append(node)
env={**globals(),'Base':Base};exec(compile(ast.fix_missing_locations(ast.Module(body=nodes,type_ignores=[])),'actual-owner-methods','exec'),env);Action=env['Action']
def new(label):
 b=root/label;b.mkdir(mode=0o700);d=b/'module';d.mkdir(mode=0o700);recovery=b/'recovery';recovery.mkdir(mode=0o700);r=recovery/'original';r.mkdir(mode=0o700)
 obj=object.__new__(Action);obj._panel_directory=d;obj._panel_recovery=r;obj._panel_operation=b/'unused';obj._panel_source_sha='d'*64;obj._panel_origin_raw=None;obj._panel_ready_raw=None;obj._panel_owner_failed=False;obj._panel_stopped=False;obj._panel_storage_failed=False;obj._panel_native_gate=threading.RLock();obj._panel_live=lambda **kw:None;obj.calls=[];obj.kernel=None;obj.fail_create=False;obj.fail_ready=False;obj.second_family=False;obj.enter=None;obj.release=None
 obj._panel_parents={}
 for p in [d,b,r,recovery]:
  s=p.lstat();obj._panel_parents[str(p)]=(s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode)
 (d/'binding.json').write_bytes(b'original fixture binding');obj._panel_binding_raw=(d/'binding.json').read_bytes();(d/'dispatch.lock').touch(mode=0o600);s=(d/'dispatch.lock').stat();obj._panel_lease_identity=(s.st_dev,s.st_ino)
 obj._panel_nft_identity=lambda:{'path':'/usr/sbin/nft','sha256':'e'*64}
 def nft(op):
  if op=='tables':return json.dumps({'nftables':[]if obj.kernel is None else[copy.deepcopy(obj.kernel['nftables'][0])]})
  if op=='table':assert obj.kernel is not None;return json.dumps(obj.kernel)
  assert op=='create';obj.calls.append('create')
  if obj.fail_create:raise RuntimeError('actual test adapter returned EEXIST')
  assert obj.kernel is None;obj.kernel=image(())
  return ''
 obj._panel_nft=nft;return obj

def rejected(fn):
 try:fn()
 except (ValueError,RuntimeError,FileExistsError):return
 raise AssertionError('unexpected acceptance')
completed=[]
s=new('original');s.ban({});assert s.calls==['create','ban'];files={n:(s._panel_directory/n).read_bytes()for n in ['target-create.intent.json','target-origin.json','target-ready.json']};intent=json.loads(files['target-create.intent.json']);origin=json.loads(files['target-origin.json']);ready=json.loads(files['target-ready.json']);assert intent['operation']=='exclusive-create-table'and origin['create_intent_sha256']==hashlib.sha256(files['target-create.intent.json']).hexdigest()and ready['origin_sha256']==hashlib.sha256(files['target-origin.json']).hexdigest();s.second_family=True;s.ban({});assert s.calls==['create','ban','ban']and files=={n:(s._panel_directory/n).read_bytes()for n in files};completed.append('exclusive-origin-before-stock-and-immutable-first-ready')
s.kernel=image((4,6),99);before=copy.deepcopy(s.kernel);rejected(lambda:s.stop());assert s.calls==['create','ban','ban']and s.kernel==before;completed.append('same-name-replaced-handle-no-native-stop')
s=new('unclaimed');s.kernel=image((4,),99);rejected(lambda:s.ban({}));assert not s.calls and not(s._panel_directory/'target-create.intent.json').exists();completed.append('unclaimed-existing-table-not-adopted')
s=new('create-failed');s.fail_create=True;rejected(lambda:s.ban({}));assert s.calls==['create']and s._panel_owner_failed and(s._panel_directory/'target-create.intent.json').exists()and not(s._panel_directory/'target-origin.json').exists();rejected(lambda:s.ban({}));assert s.calls==['create'];completed.append('ambiguous-exclusive-create-not-replayed')
s=new('ready-failed');s.fail_ready=True;rejected(lambda:s.ban({}));assert s._panel_storage_failed and s._panel_owner_failed and s.calls==['create','ban'];rejected(lambda:s.ban({}));assert s.calls==['create','ban'];completed.append('O_EXCL-ready-failure-latches-no-retry')
s=new('fenced');(s._panel_recovery/'fence.json').write_text('original fence');rejected(lambda:s.ban({}));assert not s.calls;completed.append('fence-blocks-late-creation')
s=new('changed-origin');s.ban({});(s._panel_directory/'target-origin.json').write_text('{}');rejected(lambda:s.unban({}));assert s.calls==['create','ban'];completed.append('origin-replaced-no-native-unban')
s=new('serialized');s.enter=threading.Event();s.release=threading.Event();errors=[]
def run(fn):
 try:fn()
 except BaseException as e:errors.append(repr(e))
a=threading.Thread(target=run,args=(lambda:s.ban({}),));a.start();assert s.enter.wait(2);b=threading.Thread(target=run,args=(lambda:s.unban({}),));b.start();time.sleep(.08);assert s.calls==['create','ban'];s.release.set();a.join(3);b.join(3);assert not a.is_alive()and not b.is_alive()and not errors and s.calls==['create','ban','unban'];completed.append('real-thread-object-gate-serializes-native-callbacks')
s=new('inherited-reban');s.reban({});s.ban({},'<actionreban>');assert s.calls==['create','ban','ban'];completed.append('inherited-reban-second-argument-preserved')
s=new('unknown-ban-command');rejected(lambda:s.ban({},'unsealed command'));assert not s.calls and not(s._panel_directory/'target-create.intent.json').exists();completed.append('unknown-ban-command-rejected-before-native')
s=new('cleanup-quarantine');s.ban({});before=list(s.calls);(s._panel_directory/'target-cleanup.intent.json').write_text('original cleanup intent')
for fn in [lambda:s.ban({}),lambda:s.reban({}),lambda:s.unban({}),s.flush,s.start,s.consistencyCheck,s.stop]:rejected(fn)
assert s.calls==before;completed.append('durable-cleanup-quarantine-all-native-callbacks')
s=new('empty');assert s.start()and s.consistencyCheck()and s.flush()and s.stop();assert not s.calls;completed.append('never-started-empty-action-no-native-creation-or-repair')
print(json.dumps({'passed':True,'cases':completed,'actual_production_AST':True,'constructed_native_adapter':True,'native_service_acceptance':False}))
