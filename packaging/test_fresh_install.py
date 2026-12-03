import copy,importlib.util,json,os,pathlib,tempfile,types,unittest,base64,contextlib,io,fcntl,sys
from unittest import mock

def module(name,file):
 spec=importlib.util.spec_from_file_location(name,pathlib.Path(__file__).with_name(file));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
g=module('guard','installer-guard.py');f=module('fresh','fresh-install.py')
class FreshTests(unittest.TestCase):
 def test_actual_main_reports_guidance_only_after_successful_execution(self):
  for failed,legacy in ((False,False),(True,False),(False,True)):
   with self.subTest(failed=failed,legacy=legacy):
    events=[];guard=mock.Mock();guard.release_lease.return_value=contextlib.nullcontext();guard.maintenance_lease.return_value=contextlib.nullcontext();fresh=mock.Mock();fresh.record=self.root/'no-pending-first.json';fresh.begin.return_value={'candidate':'0.1.0-dev.601'};fresh.release.return_value=self.source
    def execute(r):
     events.append('execute')
     if failed:raise ValueError('owned failed install')
    fresh.execute.side_effect=execute
    guidance=types.SimpleNamespace() if legacy else types.SimpleNamespace(print_login_guidance=lambda:events.append('guidance'))
    def load(path,name):
     if name=='fresh_guard':return types.SimpleNamespace(Guard=lambda:guard,VERSION=g.VERSION)
     self.assertEqual(path,self.source/'first-install.py');self.assertEqual(name,'fresh_login_guidance');return guidance
    argv=['fresh-install.py','install','--source',str(self.source),'--version','0.1.0-dev.601','--arch','amd64','--platform','debian-12']
    with mock.patch.object(f,'module',side_effect=load),mock.patch.object(f,'Fresh',return_value=fresh),mock.patch.object(f.os,'geteuid',return_value=0),mock.patch.object(f.os,'getsid',return_value=os.getpid()),mock.patch.object(f.sys,'argv',argv),contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):
     if failed:
      with self.assertRaises(SystemExit):f.main()
     else:f.main()
    self.assertEqual(events,['execute'] if failed or legacy else ['execute','guidance'])
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.root=pathlib.Path(self.temp.name).resolve();self.proc=self.root/'proc';boot=self.proc/'sys/kernel/random/boot_id';boot.parent.mkdir(parents=True);boot.write_text('11111111-1111-1111-1111-111111111111')
  self.calls=[];self.guard=g.Guard(self.root,os.getuid(),lambda *a:self.command(*a),self.proc);self.guard.prepare_lease();self.guard.mkdir(self.guard.directory);self.guard.mkdir(self.guard.mask.parent);self.fresh=f.Fresh(self.guard)
  self.source=self.guard.path('/opt/panel/releases/0.1.0-dev.327');self.guard.mkdir(self.source/'systemd');(self.source/'systemd/panel.service').write_text('managed')
  (self.source/'native-build-directories.py').write_bytes(pathlib.Path(__file__).with_name('native-build-directories.py').read_bytes())
  self.fresh.check_recovery=lambda source:None  # Model fixtures do not own a real root Linux tree.
  self.pid(1234,1234);staged=self.guard.mask.parent/('.yunzhan-first-mask-'+'a'*32);staged.symlink_to('/dev/null')
  self.r={'format':1,'kind':'first-install','nonce':'a'*32,'candidate':'0.1.0-dev.327','arch':'amd64','platform':'debian-12','boot':self.guard.boot(),'owner':g.process(1234,self.proc),'phase':'packages','mask_token':self.guard.link_token(staged),'mask_state':'prepared','files':{},'sums':'b'*64};self.fresh.save(self.r)
 def command(self,*a):self.calls.append(a);return types.SimpleNamespace(returncode=0,stdout='',stderr='')
 def test_recovery_gate_precedes_every_resumed_mutation(self):
  self.fresh.verify_source=lambda r:self.source
  def refused(source):raise ValueError('unfinished recovery retained')
  self.fresh.check_recovery=refused
  for phase in ('packages','writing','validating','published','complete'):
   r=copy.deepcopy(self.r);r['phase']=phase
   with mock.patch.object(self.fresh,'packages') as packages,mock.patch.object(self.fresh,'write_files') as writes,mock.patch.object(self.fresh,'validate') as validate,mock.patch.object(self.fresh,'published') as published,mock.patch.object(self.fresh,'finish') as finish:
    with self.assertRaisesRegex(ValueError,'unfinished recovery'):self.fresh.execute(r)
    for action in (packages,writes,validate,published,finish):action.assert_not_called()
 def test_real_first_main_preflight_precedes_maintenance_directory_and_handoff_has_no_release_gap(self):
  guard=self.guard;fresh=mock.Mock();fresh.record=self.root/'no-first-record.json';fresh.release.return_value=self.source
  state=guard.path('/var/lib/panel-executor');events=[]
  def assert_exclusive(path):
   fd=os.open(path,os.O_RDONLY)
   try:
    with self.assertRaises(BlockingIOError):fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
   finally:os.close(fd)
  def begin(*args):
   self.assertFalse(state.exists(),'maintenance created foreign state before preflight')
   assert_exclusive(guard.lease);events.append('preflight-under-release')
   return {'candidate':'0.1.0-dev.628-m333'}
  def execute(r):
   self.assertTrue(state.is_dir());assert_exclusive(guard.lease);assert_exclusive(state/'control-maintenance.lock');events.append('execute-under-both')
  fresh.begin.side_effect=begin;fresh.execute.side_effect=execute
  def load(path,name):
   return types.SimpleNamespace(Guard=lambda:guard,VERSION=g.VERSION) if name=='fresh_guard' else types.SimpleNamespace(print_login_guidance=lambda:events.append('guidance'))
  argv=['fresh-install.py','install','--source',str(self.source),'--version','0.1.0-dev.628-m333','--arch','amd64','--platform','debian-12']
  with mock.patch.object(f,'module',side_effect=load),mock.patch.object(f,'Fresh',return_value=fresh),mock.patch.object(f.os,'geteuid',return_value=0),mock.patch.object(f.os,'getsid',return_value=os.getpid()),mock.patch.object(f.sys,'argv',argv),contextlib.redirect_stdout(io.StringIO()):f.main()
  self.assertEqual(events,['preflight-under-release','execute-under-both','guidance'])
  with guard.recovery_lease():pass
 def executable_updater_receipt(self):
  (self.source/'install-updater.py').write_text('# owned fixture\n');r=copy.deepcopy(self.r);r['phase']='validating'
  r['files']={name:{'before':None,'after':base64.b64encode(b'owned').decode(),'mode':0o755 if name=='/usr/local/sbin/yzpanel-update' else 0o644,'gid':os.getgid()} for name in self.fresh.file_names(self.source,'debian-12')|{'/etc/panel-release'}}
  return r
 def test_original_resume_accepts_fixed_updater_executable_without_changing_its_receipt(self):
  r=self.executable_updater_receipt();self.fresh.save(r);before=self.fresh.record.read_bytes();self.assertEqual(self.fresh.load(),r);self.assertEqual(self.fresh.record.read_bytes(),before)
 def test_original_resume_rejects_executable_configuration_and_wrong_updater_mode(self):
  r=self.executable_updater_receipt()
  for name,mode in (('/etc/nginx/nginx.conf',0o755),('/etc/systemd/system/panel.service',0o755),('/usr/local/sbin/yzpanel-update',0o644)):
   with self.subTest(name=name,mode=mode):
    changed=copy.deepcopy(r);changed['files'][name]['mode']=mode;self.fresh.save(changed);before=self.fresh.record.read_bytes()
    with self.assertRaisesRegex(ValueError,'file payload'):self.fresh.load()
    self.assertEqual(self.fresh.record.read_bytes(),before)
 def test_first_preflight_checks_native_directories_read_only_before_host_work(self):
  calls=[]
  def load(path,name):
   def prepare(root,create):
    calls.append((path.name,root,create))
    if path.name=='native-build-directories.py':raise ValueError('owned native preflight sentinel')
   return types.SimpleNamespace(prepare=prepare)
  with mock.patch.object(f,'module',side_effect=load),self.assertRaisesRegex(ValueError,'owned native preflight sentinel'):self.fresh.preflight(self.source,'debian-12')
  self.assertEqual(calls,[(n,self.guard.root,False) for n in ('waf-state-directory.py','waf-build-directories.py','native-build-directories.py')]);self.assertEqual(self.calls,[]);self.assertFalse(self.guard.writing.exists())
 def test_first_validate_prepares_fixed_native_mounts_after_config_validation_before_services(self):
  for kind in ('success','foreign-config','foreign-native'):
   with self.subTest(kind=kind):
    r=copy.deepcopy(self.r);r['files']={'/etc/panel-release':{'before':None,'after':base64.b64encode(b'owned').decode(),'mode':0o644,'gid':0}};events=[]
    def load(path,name):
     self.assertEqual(path,self.source/'native-build-directories.py')
     def prepare(root,create):
      self.assertEqual(root,self.guard.root);self.assertIs(create,True);events.append('native')
      if kind=='foreign-native':raise ValueError('foreign native directory')
     return types.SimpleNamespace(prepare=prepare)
    with mock.patch.object(f,'module',side_effect=load),mock.patch.object(f,'run',return_value=types.SimpleNamespace(returncode=0,stdout='')),mock.patch.object(self.fresh,'optional',return_value=b'foreign' if kind=='foreign-config' else b'owned'),mock.patch.object(self.fresh,'switch',side_effect=lambda r:events.append('switch')),mock.patch.object(self.fresh,'own_marker',side_effect=lambda *a:events.append('marker')),mock.patch.object(self.guard,'remove_marker'),mock.patch.object(self.fresh,'unmask'),mock.patch.object(self.guard,'checked',side_effect=lambda *a:events.append('service')),mock.patch.object(self.guard,'runner',return_value=types.SimpleNamespace(returncode=1)),mock.patch.object(self.fresh,'health'),mock.patch.object(self.fresh,'save'):
     if kind=='success':self.fresh.validate(r);self.assertLess(events.index('native'),events.index('marker'));self.assertLess(events.index('native'),events.index('service'));self.assertEqual(r['phase'],'published')
     else:
      with self.assertRaises(ValueError):self.fresh.validate(r)
      self.assertNotIn('marker',events);self.assertNotIn('service',events)
      if kind=='foreign-config':self.assertNotIn('native',events)
 def test_ordinary_helper_import_does_not_pollute_immutable_release_without_parent_bytecode_flags(self):
  import subprocess
  work=self.root/'bytecode-proof';work.mkdir();fresh=work/'fresh.py';fresh.write_bytes(pathlib.Path(f.__file__).read_bytes());helper=work/'owned_helper.py';helper.write_text('value = 729\n')
  code="import runpy,sys,pathlib,importlib.util,shutil;r=pathlib.Path(sys.argv[1]).parent;sys.dont_write_bytecode=False;s=importlib.util.spec_from_file_location('owned_before',sys.argv[2]);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);assert list(r.rglob('__pycache__/*')),'unprotected fixture did not produce bytecode';shutil.rmtree(r/'__pycache__');n=runpy.run_path(sys.argv[1],run_name='fresh_bytecode_probe');assert sys.dont_write_bytecode,'fresh helper did not disable bytecode';m=n['module'](pathlib.Path(sys.argv[2]),'owned_helper_probe');assert m.value==729;assert not list(r.rglob('__pycache__')),'signed payload was polluted'"
  env={k:v for k,v in os.environ.items() if k not in ('PYTHONDONTWRITEBYTECODE','PYTHONPYCACHEPREFIX')}
  result=subprocess.run([sys.executable,'-I','-c',code,str(fresh),str(helper)],env=env,capture_output=True,text=True,timeout=20)
  self.assertEqual(result.returncode,0,result.stdout+result.stderr);self.assertEqual(sorted(p.name for p in work.iterdir()),['fresh.py','owned_helper.py'])
 def test_real_release_unit_inventory_accepted_before_any_host_write(self):
  import shutil
  dev=pathlib.Path(__file__).resolve().parents[1]/'dev'
  actual=[p for p in dev.iterdir() if p.suffix in ('.service','.timer','.mount') and not p.name.startswith('panel-pebble')]
  self.assertTrue(actual);self.assertIn('panel.service',{p.name for p in actual})
  for p in actual:shutil.copy2(p,self.source/'systemd'/p.name)
  before=list(self.calls);names=self.fresh.file_names(self.source,'debian-12')
  self.assertTrue({'/etc/systemd/system/'+p.name for p in actual}<=names);self.assertEqual(self.calls,before)
  self.assertFalse(self.guard.path('/etc/panel-release').exists())
  for p in actual:self.assertEqual(p.read_bytes(),(self.source/'systemd'/p.name).read_bytes())
 def test_first_install_accepts_only_exact_signed_apache_cache_mount_name(self):
  name=r'var-cache-panel\x2dapache\x2dbody.mount';p=self.source/'systemd'/name;p.write_text('[Mount]\nWhat=tmpfs\n')
  self.assertIn('/etc/systemd/system/'+name,self.fresh.file_names(self.source,'debian-12'))
  self.assertEqual(p.read_text(),'[Mount]\nWhat=tmpfs\n')
 def test_first_install_rejects_foreign_or_linked_unit_before_host_mutation(self):
  for name,kind in ((r'var-cache-panel\x2dapache\x2dbody2.mount','file'),('foreign.mount','file'),('panel-unreviewed.mount','file'),(r'var-cache-panel\x2dapache\x2dbody.mount','link'),(r'var-cache-panel\x2dapache\x2dbody.mount','dir'),('panel-extra.service','link'),('panel-extra.service','dir')):
   with self.subTest(name=name,kind=kind):
    p=self.source/'systemd'/name
    if kind=='file':p.write_text('foreign')
    elif kind=='link':p.symlink_to(self.source/'systemd/panel.service')
    else:p.mkdir()
    before=list(self.calls)
    with self.assertRaises(ValueError):self.fresh.file_names(self.source,'debian-12')
    self.assertEqual(self.calls,before);self.assertFalse(self.guard.path('/etc/panel-release').exists())
    if kind=='dir':p.rmdir()
    else:p.unlink()
 def test_ssh_ports_preserve_all_distinct_custom_ports(self):
  self.assertEqual(f.ssh_listen_ports('port 2883\nport 22\nport 2882\nport 2882\n'),'22,2882,2883')
 def test_ssh_ports_reject_invalid_or_empty_instead_of_fallback(self):
  for value in ('passwordauthentication yes\n','port\n','port 0\n','port 65536\n','port 22 junk\n','port 22\nport ssh\n','port -1\n'):
   with self.subTest(value=value),self.assertRaises(ValueError):f.ssh_listen_ports(value)
 def test_first_install_fail2ban_jail_records_all_ports_before_publication(self):
  self.guard.mkdir(self.source/'config');(self.source/'config/nginx.conf').write_text('events {}');(self.source/'config/nginx-panel.conf').write_text('managed')
  self.fresh.verify_source=lambda r:self.source
  with mock.patch.object(f.grp,'getgrnam',return_value=types.SimpleNamespace(gr_gid=os.getgid())),mock.patch.object(f,'run',return_value=types.SimpleNamespace(stdout='port 2883\nport 22\nport 2882\n')):
   self.fresh.prepare_files(self.r)
  entry=self.r['files']['/etc/fail2ban/jail.d/panel-sshd.local']
  self.assertEqual(b'[sshd]\nbackend = systemd\nbanaction = nftables\nport = 22,2882,2883\n',base64.b64decode(entry['after']))
 def tearDown(self):self.temp.cleanup()
 def pid(self,pid,sid):
  p=self.proc/str(pid);p.mkdir(exist_ok=True);v=['0']*30;v[0]='S';v[3]=str(sid);v[19]='80';(p/'stat').write_text(str(pid)+' (install) '+' '.join(v))
 def test_partial_mask_publication_and_removal_replay(self):
  self.fresh.mask(self.r);self.assertEqual(self.guard.link_token(self.guard.mask),self.r['mask_token']);self.assertEqual(self.r['mask_state'],'masked')
  self.r['mask_state']='removing';self.fresh.save(self.r);self.guard.mask.unlink();self.fresh.unmask(self.r);self.assertEqual(self.r['mask_state'],'removed')
  self.fresh.unmask(self.r);self.assertFalse(self.guard.mask.is_symlink())
 def test_changed_mask_is_never_removed(self):
  self.fresh.mask(self.r);self.guard.mask.rename(self.guard.mask.parent/'original');self.guard.mask.symlink_to('/dev/null')
  with self.assertRaisesRegex(ValueError,'changed'):self.fresh.unmask(self.r)
  self.assertTrue(self.guard.mask.is_symlink())
 def test_owner_and_reparented_package_child_defer_timer(self):
  self.assertIn('child still active',self.fresh.schedule());(self.proc/'1234/stat').unlink();self.pid(1235,1234)
  self.assertIn('child still active',self.fresh.schedule());self.assertEqual(self.calls,[])
 def test_new_boot_schedules_resume_without_executing_in_timer(self):
  (self.proc/'sys/kernel/random/boot_id').write_text('22222222-2222-2222-2222-222222222222');self.fresh.verify_source=lambda r:self.source
  self.assertIn('scheduled',self.fresh.schedule());self.assertEqual(self.calls,[('start','--no-block','yunzhan-first-install-resume.service')])
 def test_invalid_private_receipt_refuses(self):
  self.fresh.record.chmod(0o644)
  with self.assertRaisesRegex(ValueError,'private'):self.fresh.load()
  self.fresh.record.chmod(0o600);os.link(self.fresh.record,self.root/'alias')
  with self.assertRaisesRegex(ValueError,'unsafe'):self.fresh.load()
 def test_unknown_configuration_never_clobbered(self):
  p=self.guard.path('/etc/panel-release');self.guard.mkdir(p.parent);p.write_text('operator')
  self.r['files']={'/etc/panel-release':{'before':None,'after':base64.b64encode(b'candidate').decode(),'mode':0o644,'gid':os.getgid()}}
  with self.assertRaisesRegex(ValueError,'changed'):self.fresh.inspect_files(self.r)
  self.assertEqual(p.read_text(),'operator')
 def test_atomic_payload_preserves_final_permissions_at_publication(self):
  p=self.guard.path('/etc/panel-release');self.fresh.atomic_payload(p,b'candidate',0o640,os.getgid());self.assertEqual(p.read_bytes(),b'candidate');self.assertEqual(p.stat().st_mode&0o777,0o640);self.assertEqual(p.stat().st_gid,os.getgid())
 def test_current_partial_hardlink_alias_is_same_target(self):
  self.fresh.switch(self.r);self.fresh.switch(self.r);self.assertEqual(os.readlink(self.fresh.current),str(self.source))
  self.fresh.current.unlink();self.fresh.current.symlink_to('/foreign')
  with self.assertRaisesRegex(ValueError,'changed'):self.fresh.switch(self.r)
 def test_changed_barrier_is_retained(self):
  self.guard.atomic(self.guard.writing,b'foreign')
  with self.assertRaisesRegex(ValueError,'foreign'):self.fresh.own_marker(self.guard.writing,self.r['nonce'].encode())
  self.assertEqual(self.guard.writing.read_bytes(),b'foreign')
 def test_recovery_dispatch_never_replays_prior_phase(self):
  for phase in f.PHASES:
   r=copy.deepcopy(self.r);r['phase']=phase;calls=[];self.fresh.verify_source=lambda r:self.source
   for name in ('packages','write_files','validate','published','finish'):setattr(self.fresh,name,lambda r,n=name:calls.append(n))
   self.fresh.execute(r)
   self.assertEqual(calls,[{'packages':'packages','writing':'write_files','validating':'validate','published':'published','complete':'finish'}[phase]])
 def test_fresh_install_provisions_the_root_owned_script_spool(self):
  groups = {name: index + 100 for index, name in enumerate((*f.USERS, 'root', 'www-data'))}
  def account(name):
   return types.SimpleNamespace(pw_dir=f.USERS.get(name), pw_shell='/usr/sbin/nologin',
                                pw_uid=groups[name], pw_gid=groups[name])
  with mock.patch.object(f.pwd,'getpwnam',side_effect=account), mock.patch.object(
   f.grp,'getgrnam',side_effect=lambda name:types.SimpleNamespace(gr_gid=groups[name])
  ), mock.patch.object(f.os,'chown'), mock.patch.object(f,'run',return_value=types.SimpleNamespace(stdout=b'')), mock.patch.object(
   self.guard,'private_backup_roots'
  ), mock.patch.object(self.fresh,'owned_directory') as owned:
   self.fresh.accounts_and_directories()
  owned.assert_any_call(self.guard.path('/var/lib/panel-tasks/jobs'), 0, groups['panel-task'], 0o750)
 def test_owned_directory_is_complete_on_publication_and_replay_preserves_files(self):
  p=self.guard.path('/var/lib/panel-data');self.fresh.owned_directory(p,os.getuid(),os.getgid(),0o750)
  self.assertEqual(p.stat().st_mode&0o777,0o750);(p/'sentinel').write_text('keep');inode=p.stat().st_ino
  self.fresh.owned_directory(p,os.getuid(),os.getgid(),0o750)
  self.assertEqual(p.stat().st_ino,inode);self.assertEqual((p/'sentinel').read_text(),'keep')
 def test_exclusive_publication_never_replaces_even_empty_foreign_directory(self):
  source=self.guard.path('/var/lib/staged');target=self.guard.path('/var/lib/foreign');source.mkdir();target.mkdir();inode=target.stat().st_ino
  with self.assertRaises(FileExistsError):f.rename_directory_exclusive(source,target)
  self.assertTrue(source.exists());self.assertEqual(target.stat().st_ino,inode)
 def test_owned_directory_rejects_links_and_wrong_permissions(self):
  target=self.guard.path('/var/lib/owned');target.mkdir(mode=0o700)
  with self.assertRaisesRegex(ValueError,'changed'):self.fresh.owned_directory(target,os.getuid(),os.getgid(),0o750)
  target.rmdir();target.symlink_to('/foreign')
  with self.assertRaisesRegex(ValueError,'changed'):self.fresh.owned_directory(target,os.getuid(),os.getgid(),0o750)
 def test_owned_directory_refuses_foreign_creation_at_publication_boundary(self):
  original=f.rename_directory_exclusive;target=self.guard.path('/var/lib/race')
  def collided(source,p):
   p.mkdir(mode=0o700);(p/'external').write_text('do not remove');return original(source,p)
  f.rename_directory_exclusive=collided
  try:
   with self.assertRaises(FileExistsError):self.fresh.owned_directory(target,os.getuid(),os.getgid(),0o750)
  finally:f.rename_directory_exclusive=original
  self.assertEqual((target/'external').read_text(),'do not remove')
 def namespace_source(self):
  self.guard.mkdir(self.source/'config');path=self.source/g.MYSQL_RECOVERY_POLICY_SOURCE;path.write_bytes(g.MYSQL_RECOVERY_POLICY_BYTES);path.chmod(0o644);(self.source/'config/nginx.conf').write_text('events {}');(self.source/'config/nginx-panel.conf').write_text('managed');return path
 def test_namespace_fresh_payload_claim_precedes_writes_and_reopens(self):
  self.namespace_source();self.fresh.verify_source=lambda r:self.source
  with mock.patch.object(f.grp,'getgrnam',return_value=types.SimpleNamespace(gr_gid=os.getgid())),mock.patch.object(f,'run',return_value=types.SimpleNamespace(stdout='port 22\n')):self.fresh.prepare_files(self.r)
  entry=self.r['files'][g.MYSQL_RECOVERY_POLICY];self.assertEqual(entry,{'before':None,'after':base64.b64encode(g.MYSQL_RECOVERY_POLICY_BYTES).decode(),'mode':0o644,'gid':0});self.assertFalse(self.guard.path(g.MYSQL_RECOVERY_POLICY).exists());self.r['phase']='writing';self.fresh.save(self.r);self.assertEqual(self.fresh.load()['files'][g.MYSQL_RECOVERY_POLICY],entry)
  self.r['files'][g.MYSQL_RECOVERY_POLICY]['after']=base64.b64encode(b'[Service]\nRestrictNamespaces=no\n').decode();self.fresh.save(self.r)
  with self.assertRaisesRegex(ValueError,'namespace policy payload'):self.fresh.load()
 def test_namespace_fresh_foreign_identical_file_is_not_adopted(self):
  self.namespace_source();self.fresh.verify_source=lambda r:self.source;path=self.guard.path(g.MYSQL_RECOVERY_POLICY);path.parent.mkdir(parents=True);path.write_bytes(g.MYSQL_RECOVERY_POLICY_BYTES);path.chmod(0o644)
  with mock.patch.object(f.grp,'getgrnam',return_value=types.SimpleNamespace(gr_gid=os.getgid())),mock.patch.object(f,'run',return_value=types.SimpleNamespace(stdout='port 22\n')):
   with self.assertRaisesRegex(ValueError,'foreign first install file'):self.fresh.prepare_files(self.r)
  self.assertEqual(path.read_bytes(),g.MYSQL_RECOVERY_POLICY_BYTES)
 def test_namespace_fresh_rejects_foreign_sibling_before_payload(self):
  self.namespace_source();self.fresh.verify_source=lambda r:self.source;path=self.guard.path(g.MYSQL_RECOVERY_POLICY);path.parent.mkdir(parents=True);other=path.parent/'foreign.conf';other.write_text('preserve')
  with mock.patch.object(f.grp,'getgrnam',return_value=types.SimpleNamespace(gr_gid=os.getgid())),mock.patch.object(f,'run',return_value=types.SimpleNamespace(stdout='port 22\n')):
   with self.assertRaisesRegex(ValueError,'foreign MySQL'):self.fresh.prepare_files(self.r)
  self.assertEqual(other.read_text(),'preserve');self.assertEqual(self.r['files'],{})
 def test_namespace_fresh_never_creates_or_repairs_policy_during_inspection(self):
  self.namespace_source();self.fresh.verify_source=lambda r:self.source
  with mock.patch.object(f.grp,'getgrnam',return_value=types.SimpleNamespace(gr_gid=os.getgid())),mock.patch.object(f,'run',return_value=types.SimpleNamespace(stdout='port 22\n')):self.fresh.prepare_files(self.r)
  self.fresh.check_namespace_payload(self.r);self.assertFalse(self.guard.path(g.MYSQL_RECOVERY_POLICY).exists());self.r['files'][g.MYSQL_RECOVERY_POLICY]['before']=self.r['files'][g.MYSQL_RECOVERY_POLICY]['after']
  with self.assertRaisesRegex(ValueError,'namespace policy payload'):self.fresh.inspect_files(self.r)

 def test_namespace_fresh_actual_file_write_and_interrupted_replay(self):
  if not sys.platform.startswith('linux') or os.geteuid()!=0:self.skipTest('actual root Linux first-file write acceptance')
  self.namespace_source();self.fresh.verify_source=lambda r:self.source
  with mock.patch.object(f.grp,'getgrnam',return_value=types.SimpleNamespace(gr_gid=os.getgid())),mock.patch.object(f,'run',return_value=types.SimpleNamespace(stdout='port 22\n')):self.fresh.prepare_files(self.r)
  for name in self.r['files']:self.guard.mkdir(self.guard.path(name).parent)
  self.fresh.write_files(self.r);path=self.guard.path(g.MYSQL_RECOVERY_POLICY);info=path.stat();self.assertEqual(path.read_bytes(),g.MYSQL_RECOVERY_POLICY_BYTES);self.assertEqual((info.st_uid,info.st_gid,info.st_mode&0o777),(0,0,0o644));self.assertEqual([p.name for p in path.parent.iterdir()],[path.name]);self.assertEqual(self.r['phase'],'validating')
  self.r['phase']='writing';self.fresh.save(self.r);loaded=self.fresh.load();self.fresh.write_files(loaded);self.assertEqual(path.stat().st_ino,info.st_ino);self.assertEqual(path.read_bytes(),g.MYSQL_RECOVERY_POLICY_BYTES)

if __name__=='__main__':unittest.main()
