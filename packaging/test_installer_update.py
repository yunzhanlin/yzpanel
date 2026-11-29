import base64,copy,hashlib,importlib.util,json,os,pathlib,sqlite3,tempfile,types,unittest,subprocess,sys,signal,time
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('guard_update',pathlib.Path(__file__).with_name('installer-guard.py'));g=importlib.util.module_from_spec(spec);spec.loader.exec_module(g)

class UpdateTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.root=pathlib.Path(self.temp.name).resolve();self.proc=self.root/'proc';self.boot=self.proc/'sys/kernel/random/boot_id';self.boot.parent.mkdir(parents=True);self.boot.write_text('11111111-1111-1111-1111-111111111111');self.states={};self.calls=[];self.busy=False
  self.guard=g.Guard(self.root,os.getuid(),self.runner,self.proc);self.guard.mask.parent.mkdir(parents=True);self.guard.mkdir(self.guard.code.parent);self.guard.managed_code.write_bytes(pathlib.Path(__file__).with_name('managed-units.py').read_bytes())
  self.pid=1234;p=self.proc/str(self.pid);p.mkdir();fields=['0']*30;fields[0]='S';fields[2]='1234';fields[3]='1234';fields[19]='80';(p/'stat').write_text('1234 (installer) '+' '.join(fields))
  self.before=self.guard.path('/opt/panel/releases/0.1.0-dev.313');self.candidate=self.guard.path('/opt/panel/releases/0.1.0-dev.314')
  for release in (self.before,self.candidate):
   (release/'systemd').mkdir(parents=True);(release/'config').mkdir();(release/'RELEASE').write_text('PANEL_VERSION='+release.name+'\nPANEL_ARCH=amd64\n');(release/'verify-release.sh').write_text('#!/bin/sh\nexit 0\n')
   for name in ('panel.service','panel-executor.service','panel-terminal.service','panel-terminal-root.service','panel-gateway.service'):
    (release/'systemd'/name).write_text('[Service]\nDescription='+release.name+'\n');self.states[name]={'active':'active','enabled':'enabled'}
   (release/'config/nginx-panel.conf').write_text('[Service]\n# '+release.name+'\n')
   (release/'config/nginx-gateway.conf').write_text('# '+release.name+'\n')
  self.states['nginx.service']={'active':'inactive','enabled':'disabled'}
  self.guard.path('/opt/panel/current').symlink_to(self.before);self.guard.path('/etc/panel-release').write_text('version='+self.before.name+'\narch=amd64\n')
  for f in (self.before/'systemd').iterdir(): self.guard.path('/etc/systemd/system/'+f.name).write_bytes(f.read_bytes())
  for name,source,mode in (('/etc/systemd/system/nginx.service.d/panel.conf','nginx-panel.conf',0o644),('/etc/panel/gateway/nginx.conf','nginx-gateway.conf',0o640)):
   path=self.guard.path(name);path.parent.mkdir(parents=True);path.write_bytes((self.before/'config'/source).read_bytes());path.chmod(mode)
  self.guard.path('/etc/panel/gateway/mode.json').write_text(json.dumps({'format':1,'mode':'independent'}))
  self.guard.db.parent.mkdir(parents=True)
  with sqlite3.connect(self.guard.db) as c:c.execute('CREATE TABLE notes(value TEXT)');c.execute("INSERT INTO notes VALUES('original')")
  self.guard.db.chmod(0o600);self.guard.prepare_lease();self.guard.begin(self.pid,self.candidate.name)
  self.units=self.root/'backup.json';m=self.guard.managed();data=m.capture(self.root,self.before,self.candidate,os.getuid(),self.runner,{'active':'inactive','enabled':'disabled'});m.save(self.units,data,self.root,os.getuid())
 def tearDown(self):self.temp.cleanup()
 def runner(self,*args):
  self.calls.append(args)
  if args[0] in ('stop','start','restart','enable','disable'):
   for name in args[1:]:
    if name.startswith('--'):continue
    state=self.states.setdefault(name,{'active':'inactive','enabled':'disabled'})
    state['enabled' if args[0] in ('enable','disable') else 'active']={'stop':'inactive','start':'active','restart':'active','enable':'enabled','disable':'disabled'}[args[0]]
    if args[0]=='enable' and '--now' in args:state['active']='active'
  state=self.states.get(args[1],{'active':'inactive','enabled':'disabled'}) if len(args)>1 else {}
  stdout=state['active'] if args[0]=='show' else ('masked' if args[1]=='nginx.service' and self.guard.mask.is_symlink() else state['enabled']) if args[0]=='is-enabled' else 'panel-mysql-job@123.service active running\n' if args[0]=='list-units' and self.busy else ''
  return types.SimpleNamespace(returncode=0,stdout=stdout,stderr='')
 def prepare(self):self.guard.prepare_update(self.pid,self.candidate,self.units)
 def die(self): (self.proc/str(self.pid)/'stat').unlink()
 def values(self):
  with sqlite3.connect(self.guard.db) as c:return [x[0] for x in c.execute('SELECT value FROM notes')]
 def trial(self):self.prepare();self.guard.apply_update(self.pid);self.guard.trial_update(self.pid)
 def shared(self):
  self.guard.path('/etc/panel/gateway/mode.json').unlink();self.guard.path('/etc/panel/gateway/nginx.conf').unlink()
  self.guard.mkdir(self.guard.path('/etc/nginx'));self.guard.path('/etc/nginx/nginx.conf').write_text('events {}\nhttp {\n  include /etc/panel/panel-access.conf;\n}\n');self.guard.path('/etc/panel/panel-access.conf').write_text('# original access\n')
 def access_operation(self):
  path=self.guard.path('/var/lib/panel-executor/panel-access-operation.json');path.parent.mkdir(parents=True);path.write_text('{}');path.chmod(0o600)
  exe=self.before/'bin/panel-executor';exe.parent.mkdir();exe.write_text('#!/bin/sh\nexit 0\n');exe.chmod(0o755)
  return path,exe
 def test_pending_access_blocks_before_any_writer_or_snapshot_mutation(self):
  _,exe=self.access_operation();calls=list(self.calls)
  with patch.object(g.subprocess,'run',return_value=types.SimpleNamespace(returncode=1)) as check:
   with self.assertRaisesRegex(ValueError,'panel access recovery blocks update'):self.prepare()
   self.assertEqual(check.call_args.args[0],[str(exe),'--check-panel-access-recovery'])
 def test_pending_mysql_restore_control_blocks_before_any_writer(self):
  with sqlite3.connect(self.guard.db) as db:db.execute('CREATE TABLE mysql_restore_recovery_requests(state TEXT)')
  calls=list(self.calls)
  for state in ('pending','interrupted','unknown',None):
   with self.subTest(state=state):
    with sqlite3.connect(self.guard.db) as db:
     db.execute('DELETE FROM mysql_restore_recovery_requests');db.execute('INSERT INTO mysql_restore_recovery_requests VALUES(?)',(state,))
    with self.assertRaisesRegex(ValueError,'restore recovery control blocks update'):self.prepare()
    self.assertEqual(self.calls,calls);self.assertEqual(self.values(),['original']);self.assertEqual(self.guard.load()['phase'],'packages')
  with sqlite3.connect(self.guard.db) as db:db.execute("UPDATE mysql_restore_recovery_requests SET state='completed'")
  self.guard.database_update_ready();self.assertEqual(self.calls,calls)
  self.assertEqual(self.calls,calls);self.assertFalse(self.guard.writing.exists());self.assertNotIn('update',self.guard.load());self.assertEqual(self.values(),['original'])
 def test_pending_waf_blocks_before_stopping_any_writer(self):
  path=self.guard.path('/etc/panel/security-apps/waf-transactions/pending.json');self.guard.mkdir(path.parent);path.write_bytes(b'private pending transaction');path.chmod(0o600)
  calls=list(self.calls);before=path.read_bytes()
  with self.assertRaisesRegex(ValueError,'WAF configuration blocks update'):self.prepare()
  self.assertEqual(self.calls,calls);self.assertEqual(path.read_bytes(),before);self.assertFalse(self.guard.writing.exists());self.assertNotIn('update',self.guard.load());self.assertEqual(self.values(),['original'])
 def test_update_preflight_checks_security_and_database_without_mutation(self):
  before=self.intrusion_snapshot(); calls=list(self.calls)
  with patch.object(self.guard,'access_update_ready',wraps=self.guard.access_update_ready) as access, patch.object(self.guard,'database_update_ready',wraps=self.guard.database_update_ready) as database:
   self.guard.preflight_update()
   access.assert_called_once_with(self.before)
   database.assert_called_once_with()
  self.assertEqual(before,self.intrusion_snapshot());self.assertEqual(calls,self.calls)
  pending=self.intrusion_anchor()/'intrusion.pending.json';pending.write_bytes(b'original pending record')
  before=self.intrusion_snapshot()
  with self.assertRaisesRegex(ValueError,'intrusion recovery blocks update'):self.guard.preflight_update()
  self.assertEqual(before,self.intrusion_snapshot());self.assertEqual(calls,self.calls)
 def test_pending_security_blocks_before_any_writer_or_snapshot_mutation(self):
  _,exe=self.access_operation();self.guard.path('/var/lib/panel-executor/panel-access-operation.json').unlink()
  directory=self.guard.path('/var/lib/panel-executor/security-recovery');directory.mkdir(mode=0o700)
  calls=list(self.calls)
  with patch.object(g.subprocess,'run',return_value=types.SimpleNamespace(returncode=1)) as check:
   with self.assertRaisesRegex(ValueError,'security recovery blocks update'):self.prepare()
   self.assertEqual(check.call_args.args[0],[str(exe),'--check-security-apps-recovery'])
  self.assertEqual(self.calls,calls);self.assertFalse(self.guard.writing.exists());self.assertNotIn('update',self.guard.load());self.assertEqual(self.values(),['original'])
 def intrusion_anchor(self):
  anchor=self.guard.path('/etc/panel/security-apps');anchor.mkdir(mode=0o700,exist_ok=True);return anchor
 def intrusion_snapshot(self):
  result={}
  def visit(path):
   info=path.lstat();row=[info.st_dev,info.st_ino,info.st_uid,info.st_gid,info.st_mode,info.st_nlink]
   if path.is_symlink():row.append(os.readlink(path))
   elif path.is_file():row.append(hashlib.sha256(path.read_bytes()).hexdigest())
   result[str(path.relative_to(self.root))]=row
   if not path.is_symlink() and path.is_dir():
    for item in sorted(path.iterdir()):visit(item)
  visit(self.root);return result
 def test_intrusion_pending_without_legacy_directory_blocks_all_leaf_types_without_writes(self):
  anchor=self.intrusion_anchor();pending=anchor/'intrusion.pending.json';legacy=self.guard.path('/var/lib/panel-executor/security-recovery')
  self.assertFalse(legacy.exists());calls=list(self.calls)
  for kind in ('partial','fifo','dangling','directory','hardlink','public','empty'):
   with self.subTest(kind=kind):
    extra=None
    if kind=='fifo':os.mkfifo(pending,0o600)
    elif kind=='dangling':pending.symlink_to(anchor/'absent')
    elif kind=='directory':pending.mkdir(mode=0o700)
    else:
     pending.write_bytes(b'partial original' if kind!='empty' else b'');pending.chmod(0o644 if kind=='public' else 0o600)
     if kind=='hardlink':extra=anchor/'original';os.link(pending,extra)
    before=self.intrusion_snapshot()
    with patch.object(g.subprocess,'run') as check:
     with self.assertRaisesRegex(ValueError,'intrusion recovery blocks update'):self.prepare()
     check.assert_not_called()
    self.assertEqual(self.intrusion_snapshot(),before);self.assertEqual(self.calls,calls);self.assertFalse(self.guard.writing.exists());self.assertNotIn('update',self.guard.load());self.assertFalse(legacy.exists())
    pending.rmdir() if kind=='directory' else pending.unlink()
    if extra:extra.unlink()
 def test_intrusion_missing_anchor_and_closed_empty_do_not_create_state(self):
  for present in (False,True):
   with self.subTest(anchor=present):
    if present:self.intrusion_anchor()
    before=self.intrusion_snapshot()
    self.assertFalse(self.guard.intrusion_update_ready());self.assertEqual(self.intrusion_snapshot(),before)
 def test_intrusion_backend_history_without_pending_blocks_every_leaf_without_writes(self):
  anchor=self.intrusion_anchor();path=anchor/'intrusion-backend-operations'
  for kind in ('directory','partial','empty','fifo','dangling'):
   with self.subTest(kind=kind):
    if kind=='directory':path.mkdir(mode=0o700)
    elif kind=='fifo':os.mkfifo(path,0o600)
    elif kind=='dangling':path.symlink_to(anchor/'absent')
    else:path.write_bytes(b'original partial' if kind=='partial' else b'');path.chmod(0o600)
    before=self.intrusion_snapshot()
    with self.assertRaisesRegex(ValueError,'intrusion backend recovery blocks update'):self.guard.intrusion_update_ready()
    self.assertEqual(self.intrusion_snapshot(),before)
    path.rmdir() if kind=='directory' else path.unlink()
 def test_intrusion_startup_control_without_pending_blocks_all_types(self):
  anchor=self.intrusion_anchor();path=anchor/'intrusion-startup-files'
  for kind in ('directory','partial','empty','fifo','dangling'):
   with self.subTest(kind=kind):
    if kind=='directory':path.mkdir(mode=0o700)
    elif kind=='fifo':os.mkfifo(path,0o600)
    elif kind=='dangling':path.symlink_to(anchor/'absent')
    else:path.write_bytes(b'unknown original startup control' if kind=='partial' else b'');path.chmod(0o600)
    before=self.intrusion_snapshot()
    with self.assertRaisesRegex(ValueError,'intrusion startup files block update'):self.guard.intrusion_update_ready()
    self.assertEqual(self.intrusion_snapshot(),before)
    path.rmdir() if kind=='directory' else path.unlink()
 def test_intrusion_startup_parent_provision_is_idempotent_and_has_no_selected_files(self):
  self.guard.intrusion_startup_parent()
  for name in ('/etc/systemd/system/fail2ban.service.d','/etc/systemd/system/.panel-intrusion-startup-trash','/etc/panel/security-apps/.startup-trash'):
   p=self.guard.path(name);self.assertTrue(p.is_dir());self.assertEqual(p.stat().st_mode&0o777,0o700);self.assertEqual(list(p.iterdir()),[])
  before=self.intrusion_snapshot();self.guard.intrusion_startup_parent();self.assertEqual(before,self.intrusion_snapshot())
 def test_intrusion_startup_coordinator_without_pending_blocks_all_types(self):
  anchor=self.intrusion_anchor();path=anchor/'intrusion-startup-current'
  for kind in ('directory','partial','empty','fifo','dangling'):
   with self.subTest(kind=kind):
    if kind=='directory':path.mkdir(mode=0o700)
    elif kind=='fifo':os.mkfifo(path,0o600)
    elif kind=='dangling':path.symlink_to(anchor/'absent')
    else:path.write_bytes(b'unknown original startup coordinator' if kind=='partial' else b'');path.chmod(0o600)
    before=self.intrusion_snapshot()
    with self.assertRaisesRegex(ValueError,'intrusion startup coordinator blocks update'):self.guard.intrusion_update_ready()
    self.assertEqual(self.intrusion_snapshot(),before)
    path.rmdir() if kind=='directory' else path.unlink()
 def test_intrusion_startup_protection_without_pending_blocks_all_types(self):
  anchor=self.intrusion_anchor();path=anchor/'intrusion-startup-protection'
  for kind in ('directory','partial','empty','fifo','dangling'):
   with self.subTest(kind=kind):
    if kind=='directory':path.mkdir(mode=0o700)
    elif kind=='fifo':os.mkfifo(path,0o600)
    elif kind=='dangling':path.symlink_to(anchor/'absent')
    else:path.write_bytes(b'unknown native protection' if kind=='partial' else b'');path.chmod(0o600)
    before=self.intrusion_snapshot()
    with self.assertRaisesRegex(ValueError,'intrusion startup native protection blocks update'):self.guard.intrusion_update_ready()
    self.assertEqual(self.intrusion_snapshot(),before)
    path.rmdir() if kind=='directory' else path.unlink()
 def test_intrusion_startup_parent_preserves_existing_administrator_modes_and_content(self):
  names=('/etc/systemd/system/fail2ban.service.d','/etc/systemd/system/.panel-intrusion-startup-trash','/etc/panel/security-apps/.startup-trash')
  for name in names:
   p=self.guard.path(name);p.parent.mkdir(parents=True,exist_ok=True);p.mkdir(mode=0o770);(p/'administrator').write_bytes(b'keep this')
  before=self.intrusion_snapshot();self.guard.intrusion_startup_parent();self.assertEqual(before,self.intrusion_snapshot())
 def test_intrusion_backend_observer_without_pending_blocks_update_without_writes(self):
  anchor=self.intrusion_anchor();path=anchor/'intrusion-backend-recovery'
  for kind in ('directory','partial','empty','fifo','dangling'):
   with self.subTest(kind=kind):
    if kind=='directory':path.mkdir(mode=0o700)
    elif kind=='fifo':os.mkfifo(path,0o600)
    elif kind=='dangling':path.symlink_to(anchor/'absent')
    else:path.write_bytes(b'original arm' if kind=='partial' else b'');path.chmod(0o600)
    before=self.intrusion_snapshot()
    with self.assertRaisesRegex(ValueError,'intrusion backend observer blocks update'):self.guard.intrusion_update_ready()
    self.assertEqual(self.intrusion_snapshot(),before)
    path.rmdir() if kind=='directory' else path.unlink()
 def test_intrusion_ticket_handoff_without_pending_blocks_update_without_writes(self):
  anchor=self.intrusion_anchor();path=anchor/'intrusion-backend-ticket-actions'
  for kind in ('directory','partial','empty','fifo','dangling'):
   with self.subTest(kind=kind):
    if kind=='directory':path.mkdir(mode=0o700)
    elif kind=='fifo':os.mkfifo(path,0o600)
    elif kind=='dangling':path.symlink_to(anchor/'absent')
    else:path.write_bytes(b'original result' if kind=='partial' else b'');path.chmod(0o600)
    before=self.intrusion_snapshot()
    with self.assertRaisesRegex(ValueError,'intrusion ticket handoff blocks update'):self.guard.intrusion_update_ready()
    self.assertEqual(self.intrusion_snapshot(),before)
    path.rmdir() if kind=='directory' else path.unlink()
 def test_intrusion_unsafe_ancestors_are_not_missing_or_repaired(self):
  anchor=self.intrusion_anchor();other=self.root/'outside';other.mkdir(mode=0o700)
  for name in ('security-apps','panel','etc'):
   path=self.guard.path('/etc/panel/security-apps' if name=='security-apps' else '/etc/panel' if name=='panel' else '/etc');original=path.stat().st_mode&0o7777
   for mode in (0o777,0o1755,0o2755,0o4755,0o600):
    with self.subTest(name=name,mode=oct(mode)):
     before=self.intrusion_snapshot();path.chmod(mode)
     try:
      if path.lstat().st_mode & 0o7777 != mode:
       self.skipTest('fixture filesystem does not retain the requested mode bits')
      with self.assertRaisesRegex(ValueError,'unsafe intrusion recovery parent'):self.guard.intrusion_update_ready()
      self.assertEqual(path.lstat().st_mode&0o7777,mode)
     finally:path.chmod(original)
     self.assertEqual(self.intrusion_snapshot(),before)
  saved=anchor.with_name('saved');anchor.rename(saved);anchor.symlink_to(other)
  before=self.intrusion_snapshot()
  with self.assertRaisesRegex(ValueError,'unsafe intrusion recovery parent'):self.guard.intrusion_update_ready()
  self.assertEqual(self.intrusion_snapshot(),before)
 def test_intrusion_foreign_owner_is_not_accepted(self):
  if os.geteuid()!=0:self.skipTest('requires private Linux root fixture')
  anchor=self.intrusion_anchor();os.chown(anchor,12345,-1);before=self.intrusion_snapshot()
  with self.assertRaisesRegex(ValueError,'unsafe intrusion recovery parent'):self.guard.intrusion_update_ready()
  self.assertEqual(self.intrusion_snapshot(),before)
 def test_intrusion_history_without_compatibility_state_is_preserved_and_refused(self):
  history=self.intrusion_anchor()/'intrusion-transactions';history.mkdir(mode=0o700);(history/'unknown.json').write_bytes(b'unknown')
  before=self.intrusion_snapshot();calls=list(self.calls)
  with patch.object(g.subprocess,'run') as check:
   with self.assertRaisesRegex(ValueError,'history lacks original compatibility'):self.prepare()
   check.assert_not_called()
  self.assertEqual(self.intrusion_snapshot(),before);self.assertEqual(self.calls,calls)
 def test_intrusion_history_uses_original_installed_checker_with_legacy_state(self):
  _,exe=self.access_operation();self.guard.path('/var/lib/panel-executor/panel-access-operation.json').unlink();self.guard.path('/var/lib/panel-executor/security-recovery').mkdir(mode=0o700)
  history=self.intrusion_anchor()/'intrusion-transactions';history.mkdir(mode=0o700);(history/'unknown.json').write_bytes(b'unknown');before=self.intrusion_snapshot()
  with patch.object(g.subprocess,'run',return_value=types.SimpleNamespace(returncode=1)) as check:
   with self.assertRaisesRegex(ValueError,'security recovery blocks update'):self.prepare()
   check.assert_called_once_with([str(exe),'--check-security-apps-recovery'],capture_output=True,text=True,timeout=10)
  self.assertEqual(self.intrusion_snapshot(),before)
 def test_intrusion_pending_appearing_during_shutdown_stops_before_database_backup(self):
  anchor=self.intrusion_anchor();original=self.guard.stop_writers
  def stop():
   original();pending=anchor/'intrusion.pending.json';pending.write_bytes(b'original interrupted job');pending.chmod(0o600)
  self.guard.stop_writers=stop
  with self.assertRaisesRegex(ValueError,'intrusion recovery blocks update'):self.prepare()
  r=self.guard.load();self.assertEqual(r['phase'],'quiescing');self.assertIsNone(r['update']['db']);self.assertFalse(self.guard.database_backup(r).exists());self.assertEqual(self.values(),['original']);self.assertEqual((anchor/'intrusion.pending.json').read_bytes(),b'original interrupted job')
 def test_intrusion_inspection_rechecks_missing_pending_leaf(self):
  anchor=self.intrusion_anchor();original=g.os.stat;changed=[]
  def race(path,*args,**kwargs):
   try:result=original(path,*args,**kwargs)
   except FileNotFoundError:
    if path=='intrusion.pending.json' and not changed:
     changed.append(True);(anchor/path).write_bytes(b'appeared during inspection')
    raise
   return result
  with patch.object(g.os,'stat',side_effect=race):
   with self.assertRaisesRegex(ValueError,'path changed during inspection'):self.guard.intrusion_update_ready()
  self.assertEqual((anchor/'intrusion.pending.json').read_bytes(),b'appeared during inspection');self.assertNotIn('update',self.guard.load())
 def test_intrusion_inspection_rechecks_opened_anchor_name(self):
  anchor=self.intrusion_anchor();saved=anchor.with_name('saved');original=g.os.open;changed=[]
  def race(path,*args,**kwargs):
   fd=original(path,*args,**kwargs)
   if path=='security-apps' and not changed:
    changed.append(True);anchor.rename(saved);anchor.mkdir(mode=0o700)
   return fd
  with patch.object(g.os,'open',side_effect=race):
   with self.assertRaisesRegex(ValueError,'intrusion recovery (path changed during inspection|parent changed while opening)'):self.guard.intrusion_update_ready()
  self.assertTrue(saved.is_dir());self.assertEqual(list(saved.iterdir()),[]);self.assertEqual(list(anchor.iterdir()),[])
 def test_pending_ssh_blocks_before_any_writer_or_snapshot_mutation(self):
  _,exe=self.access_operation();self.guard.path('/var/lib/panel-executor/panel-access-operation.json').unlink()
  directory=self.guard.path('/var/lib/panel-executor/ssh-config-changes');directory.mkdir(mode=0o700)
  calls=list(self.calls)
  with patch.object(g.subprocess,'run',return_value=types.SimpleNamespace(returncode=1)) as check:
   with self.assertRaisesRegex(ValueError,'SSH recovery blocks update'):self.prepare()
   self.assertEqual(check.call_args.args[0],[str(exe),'--check-ssh-changes'])
  self.assertEqual(self.calls,calls);self.assertFalse(self.guard.writing.exists());self.assertNotIn('update',self.guard.load());self.assertEqual(self.values(),['original'])
 def test_ssh_recovery_timeout_preserves_original_update_state(self):
  _,exe=self.access_operation();self.guard.path('/var/lib/panel-executor/panel-access-operation.json').unlink()
  directory=self.guard.path('/var/lib/panel-executor/ssh-config-changes');directory.mkdir(mode=0o700)
  calls=list(self.calls)
  with patch.object(g.subprocess,'run',side_effect=g.subprocess.TimeoutExpired([str(exe),'--check-ssh-changes'],10)):
   with self.assertRaisesRegex(ValueError,'SSH recovery checker timed out'):self.prepare()
  self.assertEqual(self.calls,calls);self.assertFalse(self.guard.writing.exists());self.assertEqual(self.values(),['original'])
 def test_new_ssh_recovery_timer_starts_after_publication(self):
  name=self.add_new_recovery_timer('panel-ssh-recovery.timer');self.trial()
  self.assertNotIn(('enable','--now',name),self.calls)
  self.guard.publish_update(self.pid)
  self.assertIn(('enable','--now',name),self.calls);self.assertEqual(self.states[name],{'active':'active','enabled':'enabled'})
 def add_new_recovery_timer(self,name='panel-security-recovery.timer'):
  content=b'[Timer]\nOnBootSec=30s\nOnUnitInactiveSec=60s\n[Install]\nWantedBy=timers.target\n'
  (self.candidate/'systemd'/name).write_bytes(content)
  original=self.runner
  def runner(*args):
   if len(args)>1 and args[1]==name and name not in self.states:
    if args[0]=='is-enabled':return types.SimpleNamespace(returncode=1,stdout='',stderr='')
    if args[0]=='show':return types.SimpleNamespace(returncode=0,stdout={'--property=LoadState':'not-found','--property=ActiveState':'inactive'}.get(args[2],''),stderr='')
   return original(*args)
  self.runner=runner;self.guard.runner=runner
  m=self.guard.managed();data=m.capture(self.root,self.before,self.candidate,os.getuid(),runner,{'active':'inactive','enabled':'disabled'});self.units.unlink();m.save(self.units,data,self.root,os.getuid())
  return name
 def test_new_recovery_timer_starts_only_after_durable_publication(self):
  name=self.add_new_recovery_timer();self.trial()
  self.assertNotIn(('enable','--now',name),self.calls)
  self.guard.publish_update(self.pid)
  self.assertIn(('enable','--now',name),self.calls);self.assertEqual(self.states[name],{'active':'active','enabled':'enabled'})
 def add_progress(self,existing=False):
  name='panel-recovery-progress.service';content=b'[Unit]\nConditionPathExists=/var/lib/panel-executor/recovery-active\n[Service]\nExecStart=/opt/panel/bin/panel-executor --serve-recovery-progress\n'
  (self.candidate/'systemd'/name).write_bytes(content);self.states[name]={'active':'inactive','enabled':'disabled'}
  if existing:(self.before/'systemd'/name).write_bytes(content);self.guard.path('/etc/systemd/system/'+name).write_bytes(content.replace(b'/opt/panel/bin/',b'/opt/panel/current/bin/'))
  m=self.guard.managed();data=m.capture(self.root,self.before,self.candidate,os.getuid(),self.runner,{'active':'inactive','enabled':'disabled'});self.units.unlink();m.save(self.units,data,self.root,os.getuid());return name
 def test_progress_bootstrap_follows_publication_and_does_not_start_or_change_existing_disabled(self):
  name=self.add_progress();self.trial();self.assertNotIn(('enable',name),self.calls);self.guard.publish_update(self.pid)
  self.assertEqual(self.states[name],{'active':'inactive','enabled':'enabled'});self.assertNotIn(('start',name),self.calls);self.assertNotIn(('restart',name),self.calls)
  r=self.guard.load();self.states[name]['enabled']='disabled';self.guard.complete_published(r);self.assertEqual(self.states[name]['enabled'],'enabled')
 def test_progress_rollback_never_enables_candidate_only_listener(self):
  name=self.add_progress();self.trial();self.die();self.guard.recover()
  self.assertNotIn(('enable',name),self.calls);self.assertEqual(self.states[name]['enabled'],'disabled')
 def test_existing_disabled_progress_keeps_operator_intent(self):
  name=self.add_progress(True);self.trial();self.guard.publish_update(self.pid);self.assertNotIn(('enable',name),self.calls);self.assertEqual(self.states[name],{'active':'inactive','enabled':'disabled'})
 def test_published_recovery_retries_new_timer_bootstrap(self):
  name=self.add_new_recovery_timer();self.trial();self.guard.publish_update(self.pid)
  r=self.guard.load();self.states[name]={'active':'inactive','enabled':'disabled'};self.guard.complete_published(r)
  self.assertEqual(self.states[name],{'active':'active','enabled':'enabled'})
 def test_existing_disabled_recovery_timer_keeps_original_intent(self):
  name=self.add_new_recovery_timer();content=(self.candidate/'systemd'/name).read_bytes();(self.before/'systemd'/name).write_bytes(content);self.guard.path('/etc/systemd/system/'+name).write_bytes(content);self.states[name]={'active':'inactive','enabled':'disabled'}
  m=self.guard.managed();data=m.capture(self.root,self.before,self.candidate,os.getuid(),self.runner,{'active':'inactive','enabled':'disabled'});self.units.unlink();m.save(self.units,data,self.root,os.getuid())
  self.trial();self.guard.publish_update(self.pid)
  self.assertNotIn(('enable','--now',name),self.calls);self.assertEqual(self.states[name],{'active':'inactive','enabled':'disabled'})
 def test_existing_recovery_timer_waits_for_candidate_publication(self):
  name=self.add_new_recovery_timer()
  body=(self.candidate/'systemd'/name).read_bytes()
  (self.before/'systemd'/name).write_bytes(body)
  self.guard.path('/etc/systemd/system/'+name).write_bytes(body)
  self.states[name]={'active':'active','enabled':'enabled'}
  m=self.guard.managed()
  data=m.capture(self.root,self.before,self.candidate,os.getuid(),self.runner,{'active':'inactive','enabled':'disabled'})
  self.units.unlink();m.save(self.units,data,self.root,os.getuid())
  self.calls=[]
  self.trial()
  self.assertEqual(self.states[name],{'active':'inactive','enabled':'enabled'})
  self.assertLess(self.calls.index(('stop',name)),self.calls.index(('stop','panel.service')))
  self.assertNotIn(('restart',name),self.calls)
  self.guard.publish_update(self.pid)
  self.assertEqual(self.states[name],{'active':'active','enabled':'enabled'})
  self.assertGreater(self.calls.index(('restart',name)),max(i for i,call in enumerate(self.calls) if call==('restart','panel.service')))
 def test_timer_bootstrap_failure_retains_published_recovery(self):
  name=self.add_new_recovery_timer();self.trial();original=self.guard.runner
  def bad(*args):
   if args==('enable','--now',name):return types.SimpleNamespace(returncode=1,stdout='',stderr='injected timer failure')
   return original(*args)
  self.guard.runner=bad
  with self.assertRaisesRegex(ValueError,'command failed'):self.guard.publish_update(self.pid)
  r=self.guard.load();self.assertEqual(r['phase'],'published');self.guard.runner=original;self.guard.complete_published(r);self.assertEqual(self.states[name],{'active':'active','enabled':'enabled'})
 def test_security_guard_rechecks_after_writers_stop(self):
  _,exe=self.access_operation();self.guard.path('/var/lib/panel-executor/panel-access-operation.json').unlink()
  self.guard.path('/var/lib/panel-executor/security-recovery').mkdir(mode=0o700)
  with patch.object(g.subprocess,'run',side_effect=[types.SimpleNamespace(returncode=0),types.SimpleNamespace(returncode=1)]) as check:
   with self.assertRaisesRegex(ValueError,'security recovery blocks update'):self.prepare()
   self.assertEqual(check.call_count,2)
  self.assertEqual(self.guard.load()['phase'],'quiescing');self.assertFalse(self.guard.database_backup(self.guard.load()).exists())
 def test_access_guard_rechecks_after_core_writers_stop(self):
  self.access_operation()
  with patch.object(g.subprocess,'run',side_effect=[types.SimpleNamespace(returncode=0),types.SimpleNamespace(returncode=1)]) as check:
   with self.assertRaisesRegex(ValueError,'panel access recovery blocks update'):self.prepare()
   self.assertEqual(check.call_count,2)
  r=self.guard.load();self.assertEqual(r['phase'],'quiescing');self.assertIsNone(r['update']['db']);self.assertFalse(self.guard.database_backup(r).exists());self.assertEqual(self.values(),['original'])
 def test_archive_restore_checker_runs_without_access_transaction(self):
  _,exe=self.access_operation();self.guard.path('/var/lib/panel-executor/panel-access-operation.json').unlink()
  directory=self.guard.path('/var/lib/panel-executor/site-archive-restores');directory.mkdir(mode=0o700)
  calls=list(self.calls)
  with patch.object(g.subprocess,'run',return_value=types.SimpleNamespace(returncode=1)) as check:
   with self.assertRaisesRegex(ValueError,'archive restore'):self.prepare()
   self.assertEqual(check.call_args.args[0],[str(exe),'--check-panel-access-recovery'])
  self.assertEqual(self.calls,calls);self.assertFalse(self.guard.writing.exists());self.assertNotIn('update',self.guard.load())
 def test_archive_restore_guard_rechecks_after_writers_stop(self):
  self.access_operation();self.guard.path('/var/lib/panel-executor/panel-access-operation.json').unlink()
  self.guard.path('/var/lib/panel-executor/site-archive-restores').mkdir(mode=0o700)
  with patch.object(g.subprocess,'run',side_effect=[types.SimpleNamespace(returncode=0),types.SimpleNamespace(returncode=1)]) as check:
   with self.assertRaisesRegex(ValueError,'archive restore'):self.prepare()
   self.assertEqual(check.call_count,2)
  r=self.guard.load();self.assertEqual(r['phase'],'quiescing');self.assertIsNone(r['update']['db']);self.assertFalse(self.guard.database_backup(r).exists())
 def test_linked_archive_directory_never_executes_checker(self):
  self.access_operation();self.guard.path('/var/lib/panel-executor/panel-access-operation.json').unlink()
  directory=self.guard.path('/var/lib/panel-executor/site-archive-restores');directory.symlink_to(self.root)
  with patch.object(g.subprocess,'run') as check:
   with self.assertRaises(ValueError):self.prepare()
   check.assert_not_called()
  self.assertFalse(self.guard.writing.exists())
 def test_pending_ack_blocks_before_writer_shutdown_even_with_terminal_job(self):
  for state in ('pending','unknown',None):
   with self.subTest(state=state):
    with sqlite3.connect(self.guard.db) as c:
     c.execute('CREATE TABLE IF NOT EXISTS jobs(state TEXT)');c.execute('DELETE FROM jobs');c.execute("INSERT INTO jobs VALUES('succeeded')")
     c.execute('CREATE TABLE IF NOT EXISTS site_apply_acknowledgements(state TEXT)');c.execute('DELETE FROM site_apply_acknowledgements');c.execute('INSERT INTO site_apply_acknowledgements VALUES(?)',(state,))
    calls=list(self.calls)
    with self.assertRaisesRegex(ValueError,'acknowledgement blocks update'):self.prepare()
    self.assertEqual(self.calls,calls);self.assertFalse(self.guard.writing.exists());self.assertNotIn('update',self.guard.load());self.assertEqual(self.values(),['original'])
 def test_schedule_run_refused_before_stopping_writer_or_preflight(self):
  with sqlite3.connect(self.guard.db) as db:db.execute('CREATE TABLE schedule_runs(id TEXT,state TEXT,job_id TEXT,log TEXT)')
  for state in ('queued','running','unknown',None):
   with self.subTest(state=state):
    with sqlite3.connect(self.guard.db) as db:
     db.execute('DELETE FROM schedule_runs');db.execute('INSERT INTO schedule_runs VALUES(?,?,?,?)',('original',state,'original-lower','keep log'))
    before=self.guard.db.read_bytes();record=self.guard.record.read_bytes();calls=list(self.calls)
    for operation in (self.guard.preflight_update,self.prepare):
     with self.assertRaisesRegex(ValueError,'schedule run'):operation()
     self.assertEqual(self.calls,calls);self.assertEqual(self.guard.db.read_bytes(),before);self.assertEqual(self.guard.record.read_bytes(),record);self.assertFalse(self.guard.writing.exists())
 def test_schedule_admitted_during_shutdown_blocks_before_database_backup(self):
  with sqlite3.connect(self.guard.db) as db:db.execute('CREATE TABLE schedule_runs(id TEXT,state TEXT,job_id TEXT,log TEXT)')
  original=self.guard.stop_writers
  def stop():
   original()
   with sqlite3.connect(self.guard.db) as db:db.execute("INSERT INTO schedule_runs VALUES('original','queued','original-lower','keep log')")
  self.guard.stop_writers=stop
  with self.assertRaisesRegex(ValueError,'schedule run'):self.prepare()
  record=self.guard.load();self.assertEqual(record['phase'],'quiescing');self.assertIsNone(record['update']['db']);self.assertFalse(self.guard.database_backup(record).exists());self.assertEqual(self.values(),['original']);self.assertEqual(self.guard.path('/opt/panel/current').resolve(),self.before)
  with sqlite3.connect(self.guard.db) as db:self.assertEqual(db.execute('SELECT * FROM schedule_runs').fetchall(),[('original','queued','original-lower','keep log')])
 def test_terminal_schedule_history_allows_snapshot_without_rewrite(self):
  with sqlite3.connect(self.guard.db) as db:
   db.execute('CREATE TABLE schedule_runs(id TEXT,state TEXT,job_id TEXT,log TEXT)')
   db.executemany('INSERT INTO schedule_runs VALUES(?,?,?,?)',[(state,state,'original-'+state,'keep '+state) for state in ('succeeded','failed','skipped')])
   before=db.execute('SELECT * FROM schedule_runs ORDER BY id').fetchall()
  self.prepare();record=self.guard.load();self.assertEqual(record['phase'],'writing')
  for path in (self.guard.db,self.guard.database_backup(record)):
   with sqlite3.connect('file:'+str(path)+'?mode=ro',uri=True) as db:self.assertEqual(db.execute('SELECT * FROM schedule_runs ORDER BY id').fetchall(),before)
 def test_ack_admitted_during_shutdown_blocks_before_database_backup(self):
  with sqlite3.connect(self.guard.db) as c:c.execute('CREATE TABLE site_apply_acknowledgements(state TEXT)')
  original=self.guard.stop_writers
  def stop():
   original()
   with sqlite3.connect(self.guard.db) as c:c.execute("INSERT INTO site_apply_acknowledgements VALUES('pending')")
  self.guard.stop_writers=stop
  with self.assertRaisesRegex(ValueError,'acknowledgement blocks update'):self.prepare()
  r=self.guard.load();self.assertEqual(r['phase'],'quiescing');self.assertIsNone(r['update']['db']);self.assertFalse(self.guard.database_backup(r).exists());self.assertEqual(self.values(),['original'])
 def test_complete_ack_allows_update_database_snapshot(self):
  with sqlite3.connect(self.guard.db) as c:c.execute('CREATE TABLE site_apply_acknowledgements(state TEXT)');c.execute("INSERT INTO site_apply_acknowledgements VALUES('complete')")
  self.prepare();r=self.guard.load();self.assertEqual(r['phase'],'writing');self.assertTrue(self.guard.database_backup(r).is_file());self.assertEqual(self.values(),['original'])
 def test_unsafe_access_receipt_refuses_before_executing_old_binary(self):
  path,_=self.access_operation();other=path.with_suffix('.other');path.rename(other);path.symlink_to(other)
  with patch.object(g.subprocess,'run') as check:
   with self.assertRaises(ValueError):self.prepare()
   check.assert_not_called()
  self.assertFalse(self.guard.writing.exists())
 def test_unknown_access_renderer_refuses_before_stopping_writers(self):
  calls=list(self.calls)
  with patch.object(self.guard,'access_renderer_ready',side_effect=ValueError('unknown access renderer')):
   with self.assertRaisesRegex(ValueError,'unknown access renderer'):self.prepare()
  self.assertEqual(self.calls,calls);self.assertNotIn('update',self.guard.load());self.assertFalse(self.guard.writing.exists());self.assertEqual(self.values(),['original'])
 def test_candidate_renderer_deadline_and_process_interrupt_are_distinct(self):
  release=self.candidate
  executable=release/'bin/panel-executor'
  executable.parent.mkdir()
  executable.write_text('#!/bin/sh\nexit 0\n')
  executable.chmod(0o755)
  real_path=pathlib.Path
  # Use the installer host branch without substituting its validated release.
  with patch.object(self.guard,'parents'),patch.object(g.pathlib,'Path',side_effect=lambda path: self.root if path=='/' else real_path(path)):
   for status,message in ((75,'inspection deadline'),(-9,'checker was interrupted'),(1,'unknown or uncommitted')):
    with self.subTest(status=status),patch.object(g.subprocess,'run',return_value=types.SimpleNamespace(returncode=status)) as check:
     with self.assertRaisesRegex(ValueError,message):self.guard.access_renderer_ready(release)
     self.assertEqual(check.call_args.kwargs['timeout'],40)
   with patch.object(g.subprocess,'run',side_effect=subprocess.TimeoutExpired([],40)):
    with self.assertRaisesRegex(ValueError,'checker timed out'):self.guard.access_renderer_ready(release)
 def test_access_renderer_race_rechecks_before_database_snapshot(self):
  with patch.object(self.guard,'access_renderer_ready',side_effect=[None,ValueError('changed access renderer')]) as check:
   with self.assertRaisesRegex(ValueError,'changed access renderer'):self.prepare()
   self.assertEqual(check.call_count,2)
  r=self.guard.load();self.assertEqual(r['phase'],'quiescing');self.assertIsNone(r['update']['db']);self.assertFalse(self.guard.database_backup(r).exists());self.assertEqual(self.values(),['original'])
 def test_shared_trial_death_restores_original_version_database_and_entry(self):
  self.shared();self.trial();r=self.guard.load();self.assertIn('shared',r['update']);self.assertEqual(len(r['update']['files']),1)
  with sqlite3.connect(self.guard.db) as c:c.execute("INSERT INTO notes VALUES('unpublished schema')")
  self.die();self.guard.recover();self.assertEqual(self.guard.path('/opt/panel/current').resolve(),self.before);self.assertEqual(self.values(),['original']);self.assertFalse(self.guard.path('/etc/panel/gateway/mode.json').exists());self.assertIn('include /etc/panel/panel-access.conf',self.guard.path('/etc/nginx/nginx.conf').read_text())
 def test_shared_foreign_main_change_is_retained_before_rollback(self):
  self.shared();self.trial();path=self.guard.path('/etc/nginx/nginx.conf');path.write_text('operator changed');self.die()
  with self.assertRaisesRegex(ValueError,'shared entry changed'):self.guard.recover()
  self.assertEqual(path.read_text(),'operator changed');self.assertTrue(self.guard.record.exists())
 def test_shared_migration_after_commit_never_restores_previous_database(self):
  self.shared();self.trial();self.guard.publish_update(self.pid)
  self.guard.path('/etc/nginx/nginx.conf').write_text('events {}\nhttp {}\n');self.guard.path('/etc/panel/gateway/mode.json').write_text(json.dumps({'format':1,'mode':'independent'}))
  with sqlite3.connect(self.guard.db) as c:c.execute("INSERT INTO notes VALUES('new user operation')")
  self.die();self.guard.recover();self.assertEqual(self.guard.path('/opt/panel/current').resolve(),self.candidate);self.assertEqual(self.values(),['original','new user operation'])
 def test_snapshot_occurs_after_core_and_other_writers_stop(self):
  self.prepare();r=self.guard.load();self.assertEqual(r['phase'],'writing');self.assertEqual(self.states['panel.service']['active'],'inactive');self.assertTrue(self.guard.writing.exists());self.assertTrue(self.guard.staging_env.exists());self.assertEqual(r['update']['db']['sha256'],hashlib.sha256(self.guard.database_backup(r).read_bytes()).hexdigest())
 def test_before_apply_death_restores_original_without_publication(self):
  self.prepare();self.die();self.assertIn('rolled back',self.guard.recover());self.assertEqual(self.guard.path('/opt/panel/current').resolve(),self.before);self.assertEqual(self.values(),['original']);self.assertFalse(self.guard.writing.exists());self.assertFalse(self.guard.mask.is_symlink())
 def test_partial_unit_write_can_be_recovered_without_other_units_lost(self):
  self.prepare();r=self.guard.load();item=r['update']['units']['files']['panel.service'];path=self.guard.path('/etc/systemd/system/panel.service')
  # Simulate the installer's candidate write, including its explicit unit mode.
  # write_bytes alone retains the previous mode (600 under a private umask).
  path.write_bytes(base64.b64decode(item['candidate']));path.chmod(0o644)
  self.die();self.guard.recover();self.assertEqual(path.read_bytes(),(self.before/'systemd/panel.service').read_bytes());self.assertEqual(path.stat().st_mode&0o777,item['previous']['mode'])
 def test_trial_schema_writes_rollback_but_never_published_writes(self):
  self.trial()
  with sqlite3.connect(self.guard.db) as c:c.execute("INSERT INTO notes VALUES('unpublished schema')")
  self.die();self.guard.recover();self.assertEqual(self.values(),['original']);self.assertEqual(self.guard.path('/opt/panel/current').resolve(),self.before)
 def test_published_death_rolls_forward_preserving_later_user_write(self):
  self.trial();self.guard.publish_update(self.pid)
  with sqlite3.connect(self.guard.db) as c:c.execute("INSERT INTO notes VALUES('new user operation')")
  self.die();self.assertIn('preserved',self.guard.recover());self.assertEqual(self.values(),['original','new user operation']);self.assertEqual(self.guard.path('/opt/panel/current').resolve(),self.candidate)
 def test_abort_after_publication_refuses_database_rollback(self):
  self.trial();self.guard.publish_update(self.pid)
  with self.assertRaisesRegex(ValueError,'published'):self.guard.finish(self.pid,True)
  self.assertTrue(self.guard.record.exists());self.assertEqual(self.guard.path('/opt/panel/current').resolve(),self.candidate)
 def test_boot_before_publication_restores_previous_release(self):
  self.prepare();self.guard.apply_update(self.pid);self.boot.write_text('22222222-2222-2222-2222-222222222222');self.guard.recover();self.assertEqual(self.guard.path('/opt/panel/current').resolve(),self.before)
 def test_foreign_unit_is_preserved_before_any_rollback_mutation(self):
  self.prepare();self.guard.apply_update(self.pid);path=self.guard.path('/etc/systemd/system/panel.service');path.write_text('operator changed');self.die()
  with self.assertRaisesRegex(ValueError,'changed'):self.guard.recover()
  self.assertEqual(path.read_text(),'operator changed');self.assertTrue(self.guard.record.exists());self.assertEqual(self.guard.path('/opt/panel/current').resolve(),self.candidate)
 def test_foreign_barrier_cannot_be_removed(self):
  self.prepare();self.guard.writing.write_text('operator changed')
  with self.assertRaisesRegex(ValueError,'barrier changed'):self.guard.remove_marker(self.guard.writing,self.guard.load()['nonce'].encode())
  self.assertEqual(self.guard.writing.read_text(),'operator changed')
 def test_database_snapshot_corruption_retains_transaction(self):
  self.trial();r=self.guard.load();self.guard.database_backup(r).write_bytes(b'corrupt');self.die()
  with self.assertRaisesRegex(ValueError,'snapshot changed'):self.guard.recover()
  self.assertTrue(self.guard.record.exists());self.assertTrue(self.guard.writing.exists())
 def test_busy_independent_job_prevents_any_version_or_database_mutation(self):
  self.busy=True
  with self.assertRaisesRegex(ValueError,'job is active'):self.prepare()
  self.assertEqual(self.guard.path('/opt/panel/current').resolve(),self.before);self.assertEqual(self.values(),['original']);self.assertIsNone(self.guard.load()['update']['db']);self.busy=False;self.die();self.guard.recover()
 def rehearsal_checker(self):
  path,exe=self.access_operation();path.unlink();directory=self.guard.path('/var/lib/panel-executor/mysql-rehearsals');directory.mkdir(mode=0o700);return directory,exe
 def test_pending_mysql_rehearsal_blocks_before_any_writer_or_snapshot(self):
  directory,exe=self.rehearsal_checker();original=directory/'pending.json';original.write_bytes(b'original private intent');calls=list(self.calls)
  with patch.object(g.subprocess,'run',return_value=types.SimpleNamespace(returncode=1)) as check:
   with self.assertRaisesRegex(ValueError,'MySQL rehearsal blocks update'):self.prepare()
   self.assertEqual(check.call_args.args[0],[str(exe),'--check-mysql-rehearsals'])
  self.assertEqual(calls,self.calls);self.assertFalse(self.guard.writing.exists());self.assertNotIn('update',self.guard.load());self.assertEqual(self.guard.path('/opt/panel/current').resolve(),self.before);self.assertEqual(self.values(),['original']);self.assertEqual(original.read_bytes(),b'original private intent')
 def test_mysql_rehearsal_check_timeout_keeps_original_release_and_intent(self):
  directory,exe=self.rehearsal_checker();calls=list(self.calls)
  with patch.object(g.subprocess,'run',side_effect=g.subprocess.TimeoutExpired([str(exe)],10)):
   with self.assertRaisesRegex(ValueError,'MySQL rehearsal checker timed out'):self.prepare()
  self.assertEqual(calls,self.calls);self.assertTrue(directory.is_dir());self.assertFalse(self.guard.writing.exists());self.assertEqual(self.values(),['original']);self.assertEqual(self.guard.path('/opt/panel/current').resolve(),self.before)
 def test_stopped_mysql_rehearsal_rechecked_with_previous_checker_after_quiescing(self):
  directory,exe=self.rehearsal_checker()
  with patch.object(g.subprocess,'run',return_value=types.SimpleNamespace(returncode=0)) as check:
   self.prepare();self.assertEqual([x.args[0] for x in check.call_args_list],[[str(exe),'--check-mysql-rehearsals']]*2)
  self.assertEqual(self.guard.path('/opt/panel/current').resolve(),self.before);self.assertEqual(self.values(),['original']);self.assertIsNotNone(self.guard.load()['update']['db']);self.assertTrue(directory.is_dir())
 def test_unsafe_mysql_rehearsal_directory_is_preserved_before_any_writer(self):
  directory,exe=self.rehearsal_checker();directory.rmdir();other=self.root/'other-private';other.mkdir();directory.symlink_to(other);calls=list(self.calls)
  with self.assertRaises(ValueError):self.prepare()
  self.assertEqual(calls,self.calls);self.assertTrue(directory.is_symlink());self.assertFalse(self.guard.writing.exists());self.assertEqual(self.values(),['original'])
 def test_unsafe_mysql_rehearsal_checker_is_not_executed(self):
  directory,exe=self.rehearsal_checker();exe.chmod(0o777);calls=list(self.calls)
  with patch.object(g.subprocess,'run') as check:
   with self.assertRaisesRegex(ValueError,'unsafe installed MySQL rehearsal checker'):self.prepare()
   check.assert_not_called()
  self.assertEqual(calls,self.calls);self.assertFalse(self.guard.writing.exists());self.assertEqual(self.values(),['original'])
 def test_live_mysql_rehearsal_without_registry_blocks_before_database_snapshot(self):
  original=self.guard.runner;unit='panel-mysql-rehearsal-'+'a'*32+'.service'
  def run(*args):return types.SimpleNamespace(returncode=0,stdout=unit+' loaded activating start-pre original rehearsal\n',stderr='') if args[0]=='list-units' else original(*args)
  self.guard.runner=run
  with self.assertRaisesRegex(ValueError,'job is active'):self.prepare()
  self.assertEqual(self.guard.path('/opt/panel/current').resolve(),self.before);self.assertEqual(self.values(),['original']);self.assertIsNone(self.guard.load()['update']['db']);self.assertNotIn(('stop','panel-executor.service','panel-terminal.service','panel-terminal-root.service'),self.calls)
 def test_live_mysql_cleanup_without_registry_blocks_before_database_snapshot(self):
  original=self.guard.runner;unit='panel-mysql-cleanup-'+'a'*32+'-'+'b'*32+'.service'
  def run(*args):return types.SimpleNamespace(returncode=0,stdout=unit+' loaded active running original cleanup\n',stderr='') if args[0]=='list-units' else original(*args)
  self.guard.runner=run
  with self.assertRaisesRegex(ValueError,'job is active'):self.prepare()
  self.assertEqual(self.guard.path('/opt/panel/current').resolve(),self.before);self.assertEqual(self.values(),['original']);self.assertIsNone(self.guard.load()['update']['db']);self.assertNotIn(('stop','panel-executor.service','panel-terminal.service','panel-terminal-root.service'),self.calls)
 def test_trial_health_failure_keeps_receipt_for_rollback(self):
  self.prepare();self.guard.apply_update(self.pid)
  def fail(_):raise ValueError('candidate unhealthy')
  self.guard.check_health=fail
  with self.assertRaisesRegex(ValueError,'unhealthy'):self.guard.trial_update(self.pid)
  self.assertEqual(self.guard.load()['phase'],'validating');self.guard.finish(self.pid,True);self.assertEqual(self.guard.path('/opt/panel/current').resolve(),self.before)

 def test_cached_failed_writer_cleared_only_after_both_pids_are_zero(self):
  original=self.guard.runner;failed={'cached':True};pid={'value':'0'}
  def runner(*args):
   if args[0]=='show' and args[1]=='panel.service':
    if args[2]=='--property=ActiveState' and failed['cached']:return types.SimpleNamespace(returncode=0,stdout='failed',stderr='')
    if args[2] in ('--property=MainPID','--property=ControlPID'):return types.SimpleNamespace(returncode=0,stdout=pid['value'],stderr='')
   if args[0]=='reset-failed':failed['cached']=False
   return original(*args)
  self.guard.runner=runner;pid['value']='999'
  with self.assertRaisesRegex(ValueError,'tracked process'):self.guard.stop_writers()
  self.assertTrue(failed['cached']);pid['value']='0';self.guard.stop_writers();self.assertFalse(failed['cached'])

 def namespace_candidate(self,previous=False):
  source=self.before if previous else self.candidate
  policy=source/g.MYSQL_RECOVERY_POLICY_SOURCE;policy.write_bytes(g.MYSQL_RECOVERY_POLICY_BYTES);policy.chmod(0o644)
  if previous:
   path=self.guard.path(g.MYSQL_RECOVERY_POLICY);path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(g.MYSQL_RECOVERY_POLICY_BYTES);path.chmod(0o644)
  return policy
 def test_namespace_addition_rolls_back_to_exact_absence(self):
  self.namespace_candidate();self.prepare();r=self.guard.load();self.assertIsNone(r['update']['files'][g.MYSQL_RECOVERY_POLICY]['previous']);path=self.guard.path(g.MYSQL_RECOVERY_POLICY);self.assertFalse(path.exists())
  self.guard.apply_update(self.pid);self.assertEqual(path.read_bytes(),g.MYSQL_RECOVERY_POLICY_BYTES);self.assertEqual(path.stat().st_mode&0o777,0o644);self.die();self.guard.recover();self.assertFalse(path.exists());self.assertEqual(self.values(),['original']);self.assertEqual(self.guard.path('/opt/panel/current').resolve(),self.before)
  self.assertEqual(list(path.parent.iterdir()),[])
 def test_namespace_published_recovery_keeps_policy_and_user_write(self):
  self.namespace_candidate();self.trial();self.guard.publish_update(self.pid)
  with sqlite3.connect(self.guard.db) as c:c.execute("INSERT INTO notes VALUES('accepted after policy publication')")
  self.die();self.guard.recover();self.assertEqual(self.values(),['original','accepted after policy publication']);self.assertEqual(self.guard.path(g.MYSQL_RECOVERY_POLICY).read_bytes(),g.MYSQL_RECOVERY_POLICY_BYTES)
 def test_namespace_existing_managed_policy_survives_rollback(self):
  self.namespace_candidate(previous=True);self.namespace_candidate();self.trial();self.die();self.guard.recover();self.assertEqual(self.guard.path(g.MYSQL_RECOVERY_POLICY).read_bytes(),g.MYSQL_RECOVERY_POLICY_BYTES)
 def test_namespace_foreign_identical_file_is_not_adopted(self):
  self.namespace_candidate();path=self.guard.path(g.MYSQL_RECOVERY_POLICY);path.parent.mkdir(parents=True);path.write_bytes(g.MYSQL_RECOVERY_POLICY_BYTES);path.chmod(0o644);before=path.read_bytes()
  with self.assertRaisesRegex(ValueError,'foreign MySQL recovery'):self.prepare()
  self.assertEqual(path.read_bytes(),before);self.assertEqual(self.guard.load()['phase'],'packages');self.assertFalse(self.guard.writing.exists())
 def test_namespace_foreign_sibling_or_link_rejected_before_writer(self):
  for case in ('sibling','link','parent-link'):
   with self.subTest(case=case):
    self.namespace_candidate();path=self.guard.path(g.MYSQL_RECOVERY_POLICY);parent=path.parent;parent.mkdir(parents=True,exist_ok=True);other=self.root/'outside';other.write_text('outside')
    if case=='sibling':(parent/'20-foreign.conf').write_text('foreign')
    elif case=='link':path.symlink_to(other)
    else:parent.rmdir();parent.symlink_to(self.root)
    try:
     with self.assertRaises((ValueError,OSError)):self.prepare()
     self.assertFalse(self.guard.writing.exists());self.assertEqual(other.read_text(),'outside')
    finally:
     if parent.is_symlink():parent.unlink()
     else:
      for item in parent.iterdir():item.unlink()
      parent.rmdir()
     other.unlink()
 def test_namespace_damaged_rollback_retains_all_other_state(self):
  self.namespace_candidate();self.trial();path=self.guard.path(g.MYSQL_RECOVERY_POLICY);path.write_bytes(b'[Service]\nRestrictNamespaces=no\n');self.die()
  with self.assertRaisesRegex(ValueError,'configuration changed'):self.guard.recover()
  self.assertEqual(self.guard.path('/opt/panel/current').resolve(),self.candidate);self.assertEqual(self.values(),['original']);self.assertTrue(self.guard.record.exists());self.assertIn(b'=no',path.read_bytes())
 def test_namespace_missing_receipt_or_weakened_package_rejected(self):
  source=self.namespace_candidate();self.prepare();r=self.guard.load();bad=copy.deepcopy(r);bad['update']['files'].pop(g.MYSQL_RECOVERY_POLICY)
  with self.assertRaisesRegex(ValueError,'configuration paths'):self.guard.validate_update(bad)
  source.write_bytes(b'[Service]\nRestrictNamespaces=no\n')
  with self.assertRaisesRegex(ValueError,'packaged MySQL'):self.guard.validate_update(r)
 def test_namespace_stage_is_outside_effective_dropin_directory(self):
  self.namespace_candidate();self.prepare();path=self.guard.path(g.MYSQL_RECOVERY_POLICY);original=os.replace;seen=[]
  def observe(source,destination):
   if pathlib.Path(destination)==path:seen.append(pathlib.Path(source).parent);self.assertEqual(list(path.parent.iterdir()),[])
   return original(source,destination)
  with patch.object(g.os,'replace',side_effect=observe):self.guard.apply_update(self.pid)
  self.assertEqual(seen,[path.parent.parent]);self.assertEqual([x.name for x in path.parent.iterdir()],[path.name])

 def test_namespace_cannot_be_removed_by_candidate(self):
  self.namespace_candidate(previous=True)
  with self.assertRaisesRegex(ValueError,'candidate removed MySQL'):self.prepare()
  self.assertEqual(self.guard.load()['phase'],'packages');self.assertEqual(self.guard.path(g.MYSQL_RECOVERY_POLICY).read_bytes(),g.MYSQL_RECOVERY_POLICY_BYTES)
 def test_namespace_real_writer_death_before_rename_recovers_legacy_absence(self):
  if not sys.platform.startswith('linux') or os.geteuid()!=0:self.skipTest('actual root Linux child death acceptance')
  self.namespace_candidate();self.prepare();path=self.guard.path(g.MYSQL_RECOVERY_POLICY);ready=self.root/'namespace-stage-ready.json'
  code="""import sys,importlib.util,pathlib,json,os,signal,types
spec=importlib.util.spec_from_file_location('private_guard',sys.argv[1]);g=importlib.util.module_from_spec(spec);spec.loader.exec_module(g)
root=pathlib.Path(sys.argv[2]);guard=g.Guard(root,os.getuid(),lambda *a:types.SimpleNamespace(returncode=0,stdout='',stderr=''),root/'proc');original=g.os.replace

def stop_before_policy(source,destination):
 if pathlib.Path(destination)==guard.path(g.MYSQL_RECOVERY_POLICY):
  (root/'namespace-stage-ready.json').write_text(json.dumps({'stage':str(source),'destination':str(destination)}));os.kill(os.getpid(),signal.SIGSTOP)
 return original(source,destination)
g.os.replace=stop_before_policy;guard.apply_update(1234)
"""
  child=subprocess.Popen([sys.executable,'-c',code,str(pathlib.Path(g.__file__).resolve()),str(self.root)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
  try:
   end=time.monotonic()+10
   while time.monotonic()<end and not ready.exists() and child.poll() is None:time.sleep(.02)
   self.assertTrue(ready.exists(),'original private writer did not reach gate');self.assertIsNone(child.poll());self.assertTrue(pathlib.Path('/proc',str(child.pid),'status').read_text().split('State:',1)[1].lstrip().startswith('T'));item=json.loads(ready.read_text());self.assertEqual(pathlib.Path(item['stage']).parent,path.parent.parent);self.assertFalse(path.exists());self.assertEqual(list(path.parent.iterdir()),[])
   child.kill();child.wait(timeout=5);self.assertEqual(child.returncode,-signal.SIGKILL);self.die();self.guard.recover();self.assertFalse(path.exists());self.assertEqual(self.values(),['original']);self.assertEqual(self.guard.path('/opt/panel/current').resolve(),self.before);self.assertTrue(pathlib.Path(item['stage']).exists(),'unknown abandoned stage was auto-deleted')
  finally:
   if child.poll() is None:child.kill();child.wait(timeout=5)
   child.stdout.close();child.stderr.close()


class ReleaseStagingTests(unittest.TestCase):
 def test_checksum_declared_license_and_legacy_metadata_survive_actual_staging(self):
  import subprocess
  source=pathlib.Path(__file__).with_name('install.sh').read_text()
  start=source.index('cp -a "$HERE/bin"');end=source.index('\ndone',start)+len('\ndone')
  snippet=source[start:end]
  for license_present in (False,True):
   with self.subTest(license_present=license_present),tempfile.TemporaryDirectory() as tmp:
    root=pathlib.Path(tmp);here=root/'source';here.mkdir();release=root/'target';stage=root/'target.tmp';stage.mkdir()
    for name in ('bin','web','systemd','config','updater'):(here/name).mkdir();(here/name/'payload').write_text('payload '+name)
    for name in ('RELEASE','prune-releases.sh','managed-units.py','installer-guard.py','install.sh','verify-release.sh','first-install.py','fresh-install.py','install-updater.py','recovery-guard.py','waf-state-directory.py','waf-build-directories.py','prune-releases.py','fresh-ssh-policy.py','native-build-directories.py','backup-directories.py','release-file-modes.py','upgrade-release.py','development-upgrade.py','start-guard-install.py','update-dependencies.py','SOURCE_INPUTS.json','BUILD_CHECKS.txt'):(here/name).write_text('test '+name)
    if license_present:(here/'THIRD_PARTY_NOTICES.txt').write_text('mandatory redistributable license fixture')
    checks={str(p.relative_to(here)):hashlib.sha256(p.read_bytes()).hexdigest() for p in here.rglob('*') if p.is_file()}
    (here/'SHA256SUMS').write_text(''.join(sha+'  '+name+'\n' for name,sha in checks.items()))
    subprocess.run(['/bin/bash','-euo','pipefail','-c',snippet],env={**os.environ,'HERE':str(here),'RELEASE_DIR':str(release)},check=True,capture_output=True)
    for name,sha in checks.items():self.assertEqual(hashlib.sha256((stage/name).read_bytes()).hexdigest(),sha)
    self.assertEqual((stage/'SHA256SUMS').read_bytes(),(here/'SHA256SUMS').read_bytes())

if __name__=='__main__':unittest.main()
