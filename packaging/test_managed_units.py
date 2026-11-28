import importlib.util,pathlib,os,tempfile,unittest,types,copy
spec=importlib.util.spec_from_file_location('managed',pathlib.Path(__file__).with_name('managed-units.py'));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class ManagedUnitsTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.root=pathlib.Path(self.temp.name);self.units=self.root/'etc/systemd/system';self.units.mkdir(parents=True);self.old=self.root/'old';self.new=self.root/'new'
  for p in (self.old,self.new):(p/'systemd').mkdir(parents=True)
  self.name='panel-gateway.service';self.previous=b'[Service]\nExecStart=/opt/panel/bin/panel-executor\n';self.candidate=self.previous+b'TimeoutStartSec=30s\n'
  (self.old/'systemd'/self.name).write_bytes(self.previous);(self.new/'systemd'/self.name).write_bytes(self.candidate);(self.units/self.name).write_bytes(m.rendered(self.old/'systemd'/self.name));(self.units/self.name).chmod(0o644);self.calls=[];self.active='active';self.enabled='enabled'
 def tearDown(self):self.temp.cleanup()
 def runner(self,*a):
  self.calls.append(a)
  return types.SimpleNamespace(stdout=self.enabled if a[0]=='is-enabled' else self.active if a[0]=='show' else '',stderr='',returncode=0)
 def capture(self):return m.capture(self.root,self.old,self.new,os.getuid(),self.runner)
 def test_changed_candidate_restores_original_bytes_and_modes(self):
  data=self.capture();(self.units/self.name).write_bytes(m.rendered(self.new/'systemd'/self.name));m.restore(self.root,data,os.getuid());self.assertEqual((self.units/self.name).read_bytes(),m.rendered(self.old/'systemd'/self.name));self.assertEqual((self.units/self.name).stat().st_mode&0o777,0o644)
 def test_custom_original_refused(self):
  (self.units/self.name).write_bytes(b'custom')
  with self.assertRaisesRegex(ValueError,'custom'):self.capture()
 def test_symlink_refused(self):
  p=self.units/self.name;p.unlink();p.symlink_to(self.old/'systemd'/self.name)
  with self.assertRaisesRegex(ValueError,'unsafe'):self.capture()
 def test_hardlink_refused(self):
  os.link(self.units/self.name,self.root/'second')
  with self.assertRaisesRegex(ValueError,'unsafe'):self.capture()
 def test_writable_parent_refused(self):
  self.units.chmod(0o777)
  with self.assertRaisesRegex(ValueError,'parent'):self.capture()
 def test_writable_file_refused(self):
  (self.units/self.name).chmod(0o666)
  with self.assertRaisesRegex(ValueError,'unsafe'):self.capture()
 def test_external_change_blocks_all_restoration(self):
  data=self.capture();(self.units/self.name).write_bytes(b'operator edit')
  with self.assertRaisesRegex(ValueError,'changed'):m.restore(self.root,data,os.getuid())
  self.assertEqual((self.units/self.name).read_bytes(),b'operator edit')
 def test_foreign_new_unit_refused(self):
  name='panel-new.service';(self.new/'systemd'/name).write_text('new');(self.units/name).write_text('foreign')
  with self.assertRaisesRegex(ValueError,'foreign'):self.capture()
 def test_new_candidate_removed_during_rollback(self):
  name='panel-new.service';(self.new/'systemd'/name).write_text('new');data=self.capture();(self.units/name).write_text('new');(self.units/name).chmod(0o644);m.restore(self.root,data,os.getuid());self.assertFalse((self.units/name).exists())
 def test_originally_inactive_state_stays_inactive(self):
  self.active='inactive';self.enabled='disabled';data=self.capture();self.calls=[];m.restore_states(data,self.runner);self.assertIn(('stop',self.name),self.calls);self.assertNotIn(('restart',self.name),self.calls)
 def test_state_recovery_failure_not_claimed(self):
  data=self.capture()
  def bad(*a):return types.SimpleNamespace(stdout='',stderr='real failure',returncode=1)
  with self.assertRaisesRegex(ValueError,'recovery failed'):m.restore_states(data,bad)
 def test_snapshot_conflict_retained(self):
  data=self.capture();p=self.root/'snapshot/state.json';m.save(p,data,self.root,os.getuid());bad=copy.deepcopy(data);bad['format']=3
  with self.assertRaisesRegex(ValueError,'conflict'):m.save(p,bad,self.root,os.getuid())
  self.assertEqual(m.load(p,self.root,os.getuid()),data)
 def test_candidate_temp_location_does_not_change_identity(self):
  data=self.capture();other=self.root/'other';(other/'systemd').mkdir(parents=True);(other/'systemd'/self.name).write_bytes(self.candidate);self.assertEqual(data,m.capture(self.root,self.old,other,os.getuid(),self.runner))
 def test_website_active_and_autostart_intents_are_independent(self):
  for active in ('active','inactive'):
   for enabled in ('enabled','disabled'):
    with self.subTest(active=active,enabled=enabled):
     data=self.capture();data['external_states']['nginx.service']={'active':active,'enabled':enabled};calls=[]
     def runner(*a):
      calls.append(a);return types.SimpleNamespace(stdout=active if a[0]=='show' else enabled if a[0]=='is-enabled' else '',stderr='',returncode=0)
     m.apply_website_intent(data,runner)
     self.assertIn(('restart' if active=='active' else 'stop','nginx.service'),calls)
     self.assertIn(('enable' if enabled=='enabled' else 'disable','nginx.service'),calls)
     if active=='inactive':self.assertNotIn(('restart','nginx.service'),calls)
 def test_website_state_capture_before_apt_wins(self):
  data=m.capture(self.root,self.old,self.new,os.getuid(),self.runner,website_intent={'active':'inactive','enabled':'disabled'})
  self.assertEqual(data['external_states']['nginx.service'],{'active':'inactive','enabled':'disabled'})
 def test_masked_or_unstable_website_not_silently_changed(self):
  for active,enabled in [('active','masked'),('activating','enabled'),('failed','disabled')]:
   def runner(*a):return types.SimpleNamespace(stdout=active if a[0]=='show' else enabled,stderr='',returncode=0)
   with self.assertRaisesRegex(ValueError,'stable'):m.nginx_intent(runner)
 def test_new_backup_missing_website_intent_refused(self):
  data=self.capture();data.pop('external_states');p=self.root/'snapshot/state.json';m.save(p,data,self.root,os.getuid())
  with self.assertRaisesRegex(ValueError,'website intent missing'):m.load(p,self.root,os.getuid())
 def test_legacy_backup_still_recovers_panel_units(self):
  data=self.capture();data.pop('external_states');data['format']=1;p=self.root/'snapshot/state.json';m.save(p,data,self.root,os.getuid());self.assertEqual(m.load(p,self.root,os.getuid()),data)
 def test_unrecognized_external_service_not_executed(self):
  data=self.capture();data['external_states']['ssh.service']={'active':'inactive','enabled':'disabled'};self.calls=[]
  with self.assertRaisesRegex(ValueError,'unrecognized'):m.restore_states(data,self.runner)
  self.assertEqual(self.calls,[])
 def test_debian_empty_missing_unit_state_requires_absence_and_zero_pids(self):
  name='panel-new.service';(self.new/'systemd'/name).write_text('new');fault={'load':'not-found','pid':'0'}
  def runner(*a):
   if len(a)>1 and a[1]==name:
    value='' if a[0]=='is-enabled' else {'--property=LoadState':fault['load'],'--property=ActiveState':'inactive','--property=MainPID':fault['pid'],'--property=ControlPID':fault['pid']}.get(a[2],'')
    return types.SimpleNamespace(stdout=value,stderr='',returncode=1 if a[0]=='is-enabled' else 0)
   return self.runner(*a)
  data=m.capture(self.root,self.old,self.new,os.getuid(),runner);self.assertEqual(data['states'][name],{'enabled':'not-found','active':'inactive'})
  for load,pid in [('loaded','0'),('not-found','123')]:
   fault.update(load=load,pid=pid)
   with self.assertRaisesRegex(ValueError,'prove new'):m.capture(self.root,self.old,self.new,os.getuid(),runner)
 def test_debian_missing_timer_has_no_process_properties(self):
  name='panel-new.timer';(self.new/'systemd'/name).write_text('[Timer]\nOnBootSec=30s\n')
  def runner(*a):
   if len(a)>1 and a[1]==name:
    value='' if a[0]=='is-enabled' else {'--property=LoadState':'not-found','--property=ActiveState':'inactive'}.get(a[2],'')
    return types.SimpleNamespace(stdout=value,stderr='',returncode=1 if a[0]=='is-enabled' else 0)
   return self.runner(*a)
  data=m.capture(self.root,self.old,self.new,os.getuid(),runner);self.assertEqual(data['states'][name],{'enabled':'not-found','active':'inactive'})


class NaturalOneShotCaptureTests(unittest.TestCase):
 def setUp(self):
  ManagedUnitsTests.setUp(self);self.name='panel-natural.service';self.timer='panel-natural.timer';self.clock=0.;self.sequence=['activating','inactive'];self.polls=0;self.overrides={};self.wait_hook=None;self.active='activating'
  unit=b'[Service]\nType=oneshot\nExecStart=/usr/bin/true\n';timer=b'[Timer]\nOnUnitInactiveSec=60s\nUnit=panel-natural.service\n'
  for release in [self.old,self.new]:
   (release/'systemd'/self.name).write_bytes(unit);(release/'systemd'/self.timer).write_bytes(timer)
  (self.units/self.name).write_bytes(unit);(self.units/self.timer).write_bytes(timer)
 def tearDown(self):ManagedUnitsTests.tearDown(self)
 def runner(self,*args):
  self.calls.append(args);action,name=args[:2]
  if name!=self.name:return types.SimpleNamespace(stdout='enabled' if action=='is-enabled' else 'active',stderr='',returncode=0)
  if action=='is-enabled':return types.SimpleNamespace(stdout='static',stderr='',returncode=0)
  if args[2]=='--property=ActiveState':return types.SimpleNamespace(stdout='activating',stderr='',returncode=0)
  active=self.sequence[min(self.polls,len(self.sequence)-1)];self.polls+=1
  props={'LoadState':'loaded','Type':'oneshot','FragmentPath':str(self.units/self.name),'DropInPaths':'','Transient':'no','RemainAfterExit':'no','ActiveState':active,'MainPID':'52' if active=='activating' else '0','ControlPID':'0','Job':'23/start' if active=='activating' else ''};props.update(self.overrides)
  return types.SimpleNamespace(stdout='\n'.join(k+'='+v for k,v in props.items()),stderr='',returncode=0)
 def sleep(self,seconds):
  self.clock+=seconds
  if self.wait_hook:self.wait_hook();self.wait_hook=None
 def capture(self):
  from unittest.mock import patch
  with patch.object(m.time,'monotonic',lambda:self.clock),patch.object(m.time,'sleep',self.sleep):return m.capture(self.root,self.old,self.new,os.getuid(),self.runner)
 def test_original_paired_oneshot_settles_without_any_service_mutation(self):
  data=self.capture();self.assertEqual(data['states'][self.name],{'enabled':'static','active':'inactive'});self.assertGreaterEqual(self.polls,2);self.assertTrue(all(c[0] in ['show','is-enabled'] for c in self.calls))
 def test_still_running_at_deadline_refuses_without_snapshot_or_stop(self):
  self.sequence=['activating'];before=(self.units/self.name).read_bytes()
  with self.assertRaisesRegex(ValueError,'still running'):self.capture()
  self.assertEqual((self.units/self.name).read_bytes(),before);self.assertGreaterEqual(self.clock,15);self.assertTrue(all(c[0] in ['show','is-enabled'] for c in self.calls))
 def test_foreign_manager_identity_is_not_waited_away(self):
  for field,value in [('Type','simple'),('DropInPaths','/etc/systemd/system/panel-natural.service.d/foreign.conf'),('Transient','yes'),('FragmentPath','/foreign/unit'),('MainPID','unknown'),('LoadState','not-found')]:
   with self.subTest(field=field):
    self.overrides={field:value};self.polls=0
    with self.assertRaisesRegex(ValueError,'identity changed'):self.capture()
 def test_status_timeout_is_not_read_as_a_stopped_service(self):
  def unavailable(*args):
   if args[0]=='show' and args[1]==self.name and ',' in args[2]:raise m.subprocess.TimeoutExpired(args,3)
   return self.runner(*args)
  with self.assertRaisesRegex(ValueError,'status unavailable'):m.capture(self.root,self.old,self.new,os.getuid(),unavailable)
 def test_terminal_failure_is_not_an_inactive_success(self):
  self.sequence=['activating','failed']
  with self.assertRaisesRegex(ValueError,'finish safely'):self.capture()
 def test_changed_service_during_wait_is_preserved_and_rejected(self):
  self.wait_hook=lambda:(self.units/self.name).write_bytes(b'operator edit')
  with self.assertRaisesRegex(ValueError,'changed while waiting'):self.capture()
  self.assertEqual((self.units/self.name).read_bytes(),b'operator edit')
 def test_changed_timer_during_wait_is_preserved_and_rejected(self):
  self.wait_hook=lambda:(self.units/self.timer).write_bytes(b'operator timer')
  with self.assertRaisesRegex(ValueError,'changed while waiting'):self.capture()
  self.assertEqual((self.units/self.timer).read_bytes(),b'operator timer')
 def test_unpaired_service_remains_refused(self):
  for release in [self.old,self.new]:(release/'systemd'/self.timer).unlink()
  with self.assertRaisesRegex(ValueError,'unpaired'):self.capture()
 def test_non_oneshot_activating_service_remains_refused(self):
  for release in [self.old,self.new]:(release/'systemd'/self.name).write_bytes(b'[Service]\nType=simple\n')
  (self.units/self.name).write_bytes(b'[Service]\nType=simple\n')
  with self.assertRaisesRegex(ValueError,'unstable'):self.capture()


class RecoveryTimerTests(unittest.TestCase):
 def setUp(self):
  self.service='panel-mysql-overwrite-recovery.service';self.timer='panel-mysql-overwrite-recovery.timer';self.core='panel.service';self.calls=[];self.failure=None
  self.states={self.core:{'active':'active','enabled':'enabled'},self.service:{'active':'inactive','enabled':'static'},self.timer:{'active':'active','enabled':'enabled'}}
  self.data={'format':1,'files':{name:{'previous':{'content':'','mode':0o644}} for name in self.states},'states':copy.deepcopy(self.states)}
 def runner(self,*args):
  self.calls.append(args);action=args[0];name=args[1] if len(args)>1 else None
  if self.failure==('stop',self.timer) and (action,name)==self.failure:return types.SimpleNamespace(stdout='',stderr='timer cannot stop',returncode=1)
  state=self.states.get(name)
  if action=='stop':state['active']='inactive'
  if action=='restart':
   state['active']='inactive' if self.failure==(action,name) else 'active'
   # Model a real OnBootSec deadline that already elapsed: starting the timer
   # immediately activates its service before the next inspection command.
   if name==self.timer and state['active']=='active':self.states[self.service]['active']='activating'
  if action in ('enable','disable') and state['enabled']!='static':state['enabled']='enabled' if action=='enable' else 'disabled'
  value=state['active'] if action=='show' else state['enabled'] if action=='is-enabled' else ''
  return types.SimpleNamespace(stdout=value,stderr='',returncode=0)
 def test_elapsed_timer_can_run_after_verified_inactive_oneshot(self):
  m.restore_states(self.data,self.runner)
  timer_stop=self.calls.index(('stop',self.timer));core_restart=self.calls.index(('restart',self.core));timer_restart=self.calls.index(('restart',self.timer))
  self.assertLess(timer_stop,core_restart)
  self.assertLess(self.calls.index(('show',self.service,'--property=ActiveState','--value')),timer_restart)
  self.assertLess(core_restart,timer_restart)
  self.assertEqual(self.states[self.timer],{'active':'active','enabled':'enabled'})
  self.assertEqual(self.states[self.service]['active'],'activating')
 def test_stopped_disabled_timer_is_never_started(self):
  self.data['states'][self.timer]={'active':'inactive','enabled':'disabled'}
  m.restore_states(self.data,self.runner)
  self.assertNotIn(('restart',self.timer),self.calls)
  self.assertEqual(self.states[self.timer],{'active':'inactive','enabled':'disabled'})
  self.assertEqual(self.states[self.service]['active'],'inactive')
 def test_daemon_failure_is_still_rejected_before_triggers_restart(self):
  self.failure=('restart',self.core)
  with self.assertRaisesRegex(ValueError,'managed service intent not restored: panel.service'):m.restore_states(self.data,self.runner)
  self.assertNotIn(('restart',self.timer),self.calls)
 def test_timer_start_failure_is_not_reported_as_restored(self):
  self.failure=('restart',self.timer)
  with self.assertRaisesRegex(ValueError,'managed timer intent not restored'):m.restore_states(self.data,self.runner)
 def test_timer_stop_error_preserves_failure_and_does_not_restart_core(self):
  self.failure=('stop',self.timer)
  with self.assertRaisesRegex(ValueError,'timer cannot stop'):m.restore_states(self.data,self.runner)
  self.assertNotIn(('restart',self.core),self.calls)

if __name__=='__main__':unittest.main()

class FailedPeriodicOneShotTests(unittest.TestCase):
 def setUp(self):
  NaturalOneShotCaptureTests.setUp(self);self.active='active';self.enabled='enabled';self.timer_active='active';self.timer_enabled='enabled';self.trigger_retry=False
  self.props={'LoadState':'loaded','Type':'oneshot','FragmentPath':str(self.units/self.name),'DropInPaths':'','Transient':'no','RemainAfterExit':'no','ActiveState':'failed','MainPID':'0','ControlPID':'0','Job':'','ControlGroup':'','Result':'exit-code','ExecMainCode':'1','ExecMainStatus':'1','InvocationID':'a'*32,'ExecMainExitTimestampMonotonic':'12345'}
 def tearDown(self):ManagedUnitsTests.tearDown(self)
 def runner(self,*args):
  self.calls.append(args);action,name=args[:2] if len(args)>1 else (args[0],None)
  if name==self.name:
   if action=='is-enabled':return types.SimpleNamespace(stdout='static',stderr='',returncode=0)
   if action=='show':
    fields=args[2].split('=',1)[1]
    value=self.props['ActiveState'] if fields=='ActiveState' else '\n'.join(k+'='+v for k,v in self.props.items() if k in fields.split(','))
    return types.SimpleNamespace(stdout=value,stderr='',returncode=0)
   raise AssertionError('failed leaf was mutated: '+repr(args))
  if name==self.timer:
   if action=='stop':self.timer_active='inactive'
   if action=='restart':
    self.timer_active='active'
    if self.trigger_retry:self.props['ActiveState']='activating';self.props['MainPID']='52'
   if action=='enable':self.timer_enabled='enabled'
   if action=='disable':self.timer_enabled='disabled'
   if action=='show' and ',' in args[2]:
    props={'LoadState':'loaded','FragmentPath':str(self.units/self.timer),'DropInPaths':'','Transient':'no','ActiveState':self.timer_active,'Job':''}
    return types.SimpleNamespace(stdout='\n'.join(k+'='+v for k,v in props.items()),stderr='',returncode=0)
   value=self.timer_enabled if action=='is-enabled' else self.timer_active if action=='show' else ''
  else:value='enabled' if action=='is-enabled' else 'active' if action=='show' else ''
  return types.SimpleNamespace(stdout=value,stderr='',returncode=0)
 def capture(self):return m.capture(self.root,self.old,self.new,os.getuid(),self.runner)
 def test_original_failure_is_saved_as_evidence_without_reset_or_replay(self):
  data=self.capture();state=data['states'][self.name];self.assertEqual(state['active'],'inactive');f=state['observed_failure'];self.assertEqual(f['exec_main_status'],1);self.assertEqual(f['invocation_id'],'a'*32);self.assertEqual(self.props['ActiveState'],'failed');self.assertTrue(all(c[0] in ('show','is-enabled') for c in self.calls));self.assertEqual(m.all_states(data)[self.name],state)
  p=self.root/'snapshots/failed.json';m.save(p,data,self.root,os.getuid());self.assertEqual(m.load(p,self.root,os.getuid()),data)
 def test_every_live_or_unknown_failure_still_refuses_without_mutating(self):
  for field,value in [('Type','simple'),('FragmentPath','/foreign/unit'),('DropInPaths','/foreign.conf'),('Transient','yes'),('RemainAfterExit','yes'),('MainPID','7'),('ControlPID','7'),('Job','4/start'),('ControlGroup','/system.slice/foreign'),('ActiveState','activating'),('Result','signal'),('ExecMainCode','2'),('ExecMainStatus','0'),('ExecMainStatus','256'),('InvocationID','unknown'),('ExecMainExitTimestampMonotonic','0')]:
   with self.subTest(field=field,value=value):
    old=self.props[field];self.props[field]=value
    with self.assertRaises(ValueError):self.capture()
    self.props[field]=old
  self.assertTrue(all(c[0] in ('show','is-enabled') for c in self.calls))
 def test_missing_or_duplicate_status_is_not_success(self):
  old=self.props.pop('ControlPID')
  with self.assertRaisesRegex(ValueError,'incomplete'):self.capture()
  self.props['ControlPID']=old
 def test_custom_or_absent_timer_remains_refused(self):
  (self.units/self.timer).write_bytes(b'operator choice')
  with self.assertRaisesRegex(ValueError,'custom'):self.capture()
  (self.units/self.timer).write_bytes(m.rendered(self.old/'systemd'/self.timer))
  for release in [self.old,self.new]:(release/'systemd'/self.timer).unlink()
  with self.assertRaisesRegex(ValueError,'unpaired'):self.capture()
 def test_candidate_non_oneshot_cannot_use_old_failure(self):
  (self.new/'systemd'/self.name).write_bytes(b'[Service]\nType=simple\n')
  with self.assertRaisesRegex(ValueError,'non-periodic'):self.capture()
 def test_bound_failure_can_restore_without_reset_or_leaf_stop(self):
  data=self.capture();before=copy.deepcopy(data);self.calls=[];self.trigger_retry=True;m.restore_states(data,self.runner);self.assertEqual(data,before);self.assertNotIn(('stop',self.name),self.calls);self.assertNotIn(('restart',self.name),self.calls);self.assertFalse(any(c[0]=='reset-failed' for c in self.calls));self.assertEqual(self.props['ActiveState'],'activating');self.assertLess(self.calls.index(('stop',self.timer)),self.calls.index(('restart',self.timer)))
 def test_rollback_after_natural_success_does_not_fabricate_failure(self):
  data=self.capture();self.props.update(ActiveState='inactive',Result='success',ExecMainStatus='0',InvocationID='b'*32);self.calls=[];m.restore_states(data,self.runner);self.assertEqual(self.props['ActiveState'],'inactive');self.assertEqual(data['states'][self.name]['observed_failure']['invocation_id'],'a'*32);self.assertNotIn(('restart',self.name),self.calls);self.assertNotIn(('stop',self.name),self.calls)
 def test_disabled_timer_keeps_failed_leaf_quiescent_without_manual_retry(self):
  self.timer_active='inactive';self.timer_enabled='disabled';data=self.capture();self.calls=[];m.restore_states(data,self.runner);self.assertNotIn(('restart',self.timer),self.calls);self.assertEqual(self.props['ActiveState'],'failed')
 def test_changed_runtime_identity_is_not_restored_away(self):
  data=self.capture();self.props['DropInPaths']='/operator.conf';self.calls=[]
  with self.assertRaisesRegex(ValueError,'identity'):m.restore_states(data,self.runner)
  self.assertNotIn(('restart',self.timer),self.calls);self.assertNotIn(('stop',self.name),self.calls)
 def test_tampered_failure_cannot_become_a_service_restart_permission(self):
  data=self.capture()
  for kind in ('state','hash','status','timer','format'):
   with self.subTest(kind=kind):
    changed=copy.deepcopy(data);state=changed['states'][self.name]
    if kind=='state':state['active']='active'
    if kind=='hash':state['observed_failure']['service_sha256']='0'*64
    if kind=='status':state['observed_failure']['exec_main_status']=0
    if kind=='timer':state['observed_failure']['paired_timers'][self.timer]='0'*64
    if kind=='format':state['observed_failure']['format']=2
    self.calls=[]
    with self.assertRaises(ValueError):m.restore_states(changed,self.runner)
    self.assertEqual(self.calls,[])


 def capture_before_failure(self):
  self.props.update(ActiveState='inactive',Result='success',ExecMainStatus='0')
  data=self.capture()
  self.assertNotIn('observed_failure',data['states'][self.name])
  self.props.update(ActiveState='failed',Result='exit-code',ExecMainStatus='1')
  self.calls=[]
  return data

 def test_new_periodic_failure_does_not_block_original_rollback(self):
  data=self.capture_before_failure();before=copy.deepcopy(data)
  m.restore_states(data,self.runner,root=self.root,uid=os.getuid())
  self.assertEqual(data,before)
  self.assertEqual(self.props['ActiveState'],'failed')
  self.assertIn(('restart',self.timer),self.calls)
  self.assertTrue(all(action in ('show','is-enabled') for action,*args in self.calls if args and args[0]==self.name))

 def test_new_failure_refuses_unverified_timer_or_live_service(self):
  data=self.capture_before_failure()
  self.props['ControlPID']='7'
  with self.assertRaisesRegex(ValueError,'verified completed exit'):
   m.restore_states(data,self.runner,root=self.root,uid=os.getuid())
  self.assertNotIn(('restart',self.timer),self.calls)
  self.props['ControlPID']='0';self.calls=[]
  (self.units/self.timer).write_bytes(b'operator change')
  with self.assertRaisesRegex(ValueError,'timer changed'):
   m.restore_states(data,self.runner,root=self.root,uid=os.getuid())
  self.assertNotIn(('restart',self.timer),self.calls)


 def test_inflight_timer_leaf_can_settle_without_being_stopped(self):
  data=self.capture_before_failure()
  self.props.update(ActiveState='activating',MainPID='53',Job='56/start')
  def poll(*args):
   result=self.runner(*args)
   if args[:2]==('show',self.name) and ',' in args[2] and self.props['ActiveState']=='activating':
    self.props.update(ActiveState='inactive',MainPID='0',Job='',Result='success',ExecMainStatus='0')
   return result
  m.restore_states(data,poll,root=self.root,uid=os.getuid())
  self.assertEqual(self.props['ActiveState'],'inactive')
  self.assertIn(('restart',self.timer),self.calls)
  self.assertTrue(all(action in ('show','is-enabled') for action,*args in self.calls if args and args[0]==self.name))
