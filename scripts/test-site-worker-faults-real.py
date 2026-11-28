#!/usr/bin/env python3
"""Scoped actual-service command failures and receipt-gap QA; isolated Debian12 only."""
import base64, ctypes, hashlib, json, os, pathlib, pwd, select, shutil, signal, socket, sqlite3, struct, subprocess, sys, time, traceback, uuid
from panel_client import PanelClient

if os.geteuid()!=0 or socket.gethostname()!='lima-panel-install-debian12' or os.environ.get('PANEL_VM_LOCAL')!='1':
 raise SystemExit('Isolated Debian12 root QA only')
access=pathlib.Path('/etc/panel/first-login.json')
entry=json.loads(access.read_text())['entry']
os.environ.update(PANEL_ACCESS_FILE=str(access),PANEL_BASE='http://127.0.0.1:27727/'+entry,PANEL_ORIGIN='http://127.0.0.1:27727',PANEL_HTTP_TIMEOUT='10')
p=PanelClient();state=pathlib.Path('/tmp/m123-site-faults-state.json');qa=pathlib.Path('/var/lib/panel-executor/m123-qa')
dropin=pathlib.Path('/etc/systemd/system/panel-executor.service.d/m123-qa.conf')
mode=sys.argv[1]
def sql(query,args=()):
 with sqlite3.connect('file:/var/lib/panel/panel.db?mode=ro',uri=True) as c:return c.execute(query,args).fetchall()
def rows():return sql('SELECT id,php_version_id,status,settings_json,settings_revision FROM sites ORDER BY id')
if mode=='prepare':
 assert not state.exists() and not qa.exists() and not dropin.exists(),'refuse to replace QA artifacts'
 saved={'nonce':uuid.uuid4().hex[:8],'sites':[],'workers':[],'files':[],'before':rows(),'report':{'release':pathlib.Path('/opt/panel/current').resolve().name,'faults':[]}}
else:saved=json.loads(state.read_text())
report=saved['report'];nonce=saved['nonce']
def save():
 state.write_text(json.dumps(saved,ensure_ascii=False,indent=2)+'\n');os.chmod(state,0o600)
 pathlib.Path('/tmp/m123-site-faults-real.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
def base(site):return '/sites/'+site['id']+'/php-workers'
def listed(site,w):return next(v for v in p.api(base(site))['workers'] if v['id']==w['id'])
def opwait(op):
 deadline=time.monotonic()+90
 while time.monotonic()<deadline:
  v=p.api('/sites/'+op['site_id']+'/php-workers/operations/'+op['id']+'/status')
  if v['state'] not in ('queued','running'):assert v['state']=='succeeded',v;return v.get('worker')
  time.sleep(.2)
 raise AssertionError('worker operation timeout')
def attempt(job):
 deadline=time.monotonic()+15
 while time.monotonic()<deadline:
  v=json.loads(sql('SELECT payload FROM jobs WHERE id=?',(job,))[0][0]).get('root_apply_request')
  if v:return v['attempt_id']
  time.sleep(.03)
 raise AssertionError('frozen request not published')
def receipt(job):return json.loads((pathlib.Path('/var/lib/panel-executor/site-apply-operations')/(attempt(job)+'.json')).read_text())
def snapshot(job):return json.loads((pathlib.Path('/var/lib/panel-executor/site-worker-transactions')/(attempt(job)+'.json')).read_text())
def jobwait(job,expected='succeeded'):
 j=p.wait(job,expected=expected,timeout=130);deadline=time.monotonic()+10
 while not receipt(job)['acknowledged']:
  assert time.monotonic()<deadline;time.sleep(.1)
 return j
def create_site(label,version):
 job=p.api('/sites',{'name':'M123 故障 '+label+' '+nonce,'slug':'m123-'+label+'-'+nonce,'php_version_id':version})['job_id'];p.wait(job,timeout=75)
 sid=sql('SELECT site_id FROM jobs WHERE id=?',(job,))[0][0];s=next(v for v in p.api('/sites') if v['id']==sid);saved['sites'].append(s);save();return s
def create_worker(site,label):
 root=pathlib.Path('/srv/panel/sites')/site['id']/'public';prefix='m123-'+nonce+'-'+label
 script=root/(prefix+'.php');probe=root/(prefix+'.json')
 script.write_text("<?php\npcntl_async_signals(true);pcntl_signal(SIGTERM,function(){exit(0);});\nfile_put_contents(__DIR__.'/"+probe.name+"',json_encode(['php'=>PHP_VERSION,'uid'=>posix_geteuid(),'pid'=>getmypid(),'argv'=>$argv]));\nwhile(true)usleep(100000);\n")
 account=pwd.getpwnam('ps'+site['id'][:24]);os.chown(script,account.pw_uid,account.pw_gid);os.chmod(script,0o640)
 saved['files'].extend([str(script),str(probe)]);save()
 op=p.api(base(site),{'name':'M123 '+label+' '+nonce,'entry':script.name,'arguments':['literal argument','$not-shell;literal'],'restart_policy':'always','memory_mb':64,'tasks_max':16,'stop_seconds':10})
 w={'id':op['worker_id'],'name':'M123 '+label+' '+nonce,'probe':str(probe),'site_id':site['id']};saved['workers'].append(w);save();actual=opwait(op)
 assert actual['pid']==json.loads(probe.read_text())['pid'];return w
def selected(site):return [w for w in saved['workers'] if w['site_id']==site['id']]
def assert_workers(site,version):
 for w in selected(site):
  v=listed(site,w);assert v['observed_release_id']==version,v
  if v['enabled']:
   data=json.loads(pathlib.Path(w['probe']).read_text());assert v['status']=='running' and v['pid']==data['pid'] and data['php']==version[4:],(v,data)
   assert data['argv'][1:]==['literal argument','$not-shell;literal'],data
  else:assert v['status']=='stopped' and not v.get('pid'),v
def capture(site):
 paths=[pathlib.Path('/etc/panel/sites-enabled')/(site['id']+'.conf'),pathlib.Path('/etc/panel/php-sites/bindings')/(site['id']+'.json')]
 for w in selected(site):paths.extend([pathlib.Path('/etc/panel/php-workers')/w['id']/('panel-php-worker-'+w['id']+'.service'),pathlib.Path('/etc/panel/php-workers')/w['id']/'instance.json'])
 return {str(x):hashlib.sha256(x.read_bytes()).hexdigest() for x in paths}
def sibling_same():
 site=saved['sites'][1];w=selected(site)[0];assert listed(site,w)['invocation_id']==report['sibling_invocation']
def switch(site,version):
 job=p.api('/sites/'+site['id']+'/php',{'release_id':version})['job_id'];report['last_job']=job;save();jobwait(job);assert snapshot(job)['phase']=='committed';assert_workers(site,version);return job
def root_pid():return int(subprocess.check_output(['systemctl','show','panel-executor','--property=MainPID','--value'],text=True))
def wait_ready():
 import urllib.request
 deadline=time.monotonic()+30
 while True:
  try:
   with urllib.request.urlopen('http://127.0.0.1:19100/api/ready',timeout=2) as r:assert r.status==200
   return
  except Exception:assert time.monotonic()<deadline;time.sleep(.2)
def clear_fault():
 (qa/'flag.json').unlink(missing_ok=True)
def install_wrapper():
 qa.mkdir(mode=0o700);shutil.copy2('/usr/bin/systemctl',qa/'real-systemctl');os.chmod(qa/'real-systemctl',0o700)
 source=r'''#!/usr/bin/python3
import json,os,pathlib,sys,time
base=pathlib.Path('/var/lib/panel-executor/m123-qa');flag=base/'flag.json';args=sys.argv[1:]
if flag.exists():
 v=json.loads(flag.read_text());unit=v['unit'];phase=''
 for f in pathlib.Path('/var/lib/panel-executor/site-worker-transactions').glob('*.json'):
  d=json.loads(f.read_text())
  if d['old_site']['id']==v['site_id'] and d['phase'] in ('draining','compensating'):phase=d['phase']
 if phase in ('draining','compensating') and unit in args:
  fail=(v['mode']=='query' and args[0]=='show' and '--property=ActiveState,MainPID,ControlGroup' in args) or (v['mode']=='drain' and args[0]=='stop')
  if fail:
   with (base/'fault-events.jsonl').open('a') as log:log.write(json.dumps({'time':time.time(),'mode':v['mode'],'phase':phase,'args':args})+'\n')
   print('M123 scoped QA: '+v['mode']+' command unavailable',file=sys.stderr);sys.exit(77)
os.execv(str(base/'real-systemctl'),[str(base/'real-systemctl'),*args])
'''
 (qa/'wrapper').write_text(source);os.chmod(qa/'wrapper',0o700)
 dropin.parent.mkdir(exist_ok=True);dropin.write_text('[Service]\nBindReadOnlyPaths='+str(qa/'wrapper')+':/usr/bin/systemctl\n')
 subprocess.run(['systemctl','daemon-reload'],check=True);subprocess.run(['systemctl','restart','panel-executor'],check=True);wait_ready()
 # Confirm the wrapper is mounted only inside this service's namespace.
 subprocess.run(['nsenter','-t',str(root_pid()),'-m','--','cmp','/usr/bin/systemctl',str(qa/'wrapper')],check=True)
 assert hashlib.sha256(pathlib.Path('/usr/bin/systemctl').read_bytes()).digest()==hashlib.sha256((qa/'real-systemctl').read_bytes()).digest()

try:
 if mode=='prepare':
  main=create_site('main','php-8.4.25');sibling=create_site('sibling','php-8.2.33')
  sw=create_worker(sibling,'sibling');report['sibling_invocation']=listed(sibling,sw)['invocation_id']
  a=create_worker(main,'active');b=create_worker(main,'manual');opwait(p.api(base(main)+'/'+b['id']+'/stop',{}))
  report['fault_worker']=a['id'];save();install_wrapper();sibling_same();report['prepared']=True;save()
 elif mode in ('query','drain'):
  main=saved['sites'][0];assert_workers(main,'php-8.4.25');old=capture(main)
  unit='panel-php-worker-'+report['fault_worker']+'.service'
  (qa/'flag.json').write_text(json.dumps({'mode':mode,'site_id':main['id'],'unit':unit}));os.chmod(qa/'flag.json',0o600)
  job=p.api('/sites/'+main['id']+'/php',{'release_id':'php-8.2.33'})['job_id'];report['last_job']=job;save();j=jobwait(job,'failed');r=receipt(job);snap=snapshot(job)
  assert r['state']=='needs_attention' and not r['result'].get('restored'),r
  assert snap['phase']=='compensating' and len(snap['workers'])==2,snap['phase']
  assert capture(main)==old,'failed query/drain wrote candidate config or worker files'
  actual=subprocess.check_output(['systemctl','show',unit,'--property=MainPID,ActiveState,ControlGroup'],text=True);props=dict(line.split('=',1) for line in actual.splitlines())
  assert props['ActiveState']=='active' and int(props['MainPID'])>0,props
  group=pathlib.Path('/sys/fs/cgroup')/props['ControlGroup'].lstrip('/');events=(group/'cgroup.events').read_text();assert 'populated 1' in events,events
  hits=[json.loads(x) for x in (qa/'fault-events.jsonl').read_text().splitlines() if json.loads(x)['mode']==mode];assert hits,hits
  current=next(v for v in p.api('/sites') if v['id']==main['id']);assert current['php_version_id']=='php-8.4.25' and current['status']=='needs_attention',current
  code,body=p.page(main);assert code==200 and '实际运行 PHP 8.4.25' in body,(code,body)
  recovery=p.api('/jobs/'+job+'/recovery');assert recovery['required'],recovery
  sibling_same();report['faults'].append({'mode':mode,'job':job,'attempt':r['id'],'root_state':r['state'],'phase':snap['phase'],'core_error':j['error'],'old_files_sha256':old,'real_process_state':props,'real_cgroup_events':events,'fault_events':hits,'recovery_status':recovery,'old_http':code});save()
  clear_fault();p.api('/jobs/'+job+'/recover',{});jobwait(job,'failed');r=receipt(job);assert r['result']['restored'] and r['state']=='failed',r
  assert capture(main)==old;assert_workers(main,'php-8.4.25');sibling_same()
  report['faults'][-1]['restored']=True;save()
  old_attempt=r['id'];p.api('/jobs/'+job+'/retry',{});jobwait(job);assert receipt(job)['id']!=old_attempt;assert_workers(main,'php-8.2.33');sibling_same()
  report['faults'][-1]['retry_attempt']=receipt(job)['id'];report['faults'][-1]['retry_succeeded']=True;save();switch(main,'php-8.4.25');sibling_same()
 elif mode=='committed':
  main=saved['sites'][0];clear_fault();assert_workers(main,'php-8.4.25')
  directory=pathlib.Path('/var/lib/panel-executor/site-worker-transactions')
  libc=ctypes.CDLL(None,use_errno=True);libc.inotify_init1.argtypes=[ctypes.c_int];libc.inotify_add_watch.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_uint32]
  captured=None;report.setdefault('commit_gap_attempts',[])
  for trial in range(4):
   fd=libc.inotify_init1(os.O_NONBLOCK|os.O_CLOEXEC);assert fd>=0
   assert libc.inotify_add_watch(fd,str(directory).encode(),0x80)>=0
   pid=root_pid();paused=False
   try:
    job=p.api('/sites/'+main['id']+'/php',{'release_id':'php-8.2.33'})['job_id'];report['last_job']=job;save();deadline=time.monotonic()+45
    while time.monotonic()<deadline:
     if not select.select([fd],[],[],.5)[0]:continue
     events=os.read(fd,65536);offset=0
     while offset+16<=len(events):
      wd,mask,cookie,length=struct.unpack_from('iIII',events,offset);name=events[offset+16:offset+16+length].split(b'\0')[0].decode();offset+=16+length
      if not name.endswith('.json') or name.startswith('.'):continue
      path=directory/name
      if not path.exists():continue
      raw=path.read_bytes()
      if b'"phase":"committed"' not in raw or ('"id":"'+main['id']+'"').encode() not in raw:continue
      os.kill(pid,signal.SIGSTOP);paused=True
      stop_deadline=time.monotonic()+3
      while True:
       proc_state=next(x for x in pathlib.Path('/proc',str(pid),'status').read_text().splitlines() if x.startswith('State:'))
       if '\tT ' in proc_state or '\tt ' in proc_state:break
       assert time.monotonic()<stop_deadline,'SIGSTOP did not settle: '+proc_state
       time.sleep(.003)
      snap=json.loads(raw);rpath=pathlib.Path('/var/lib/panel-executor/site-apply-operations')/name;r=json.loads(rpath.read_text())
      if r['job_id']!=job:os.kill(pid,signal.SIGCONT);paused=False;continue
      captured={'job':job,'attempt':r['id'],'root_pid':pid,'snapshot_phase':snap['phase'],'receipt_state_before_kill':r['state'],'ack_before_kill':r['acknowledged'],'proc_state':proc_state,'frozen_request_sha256':r['request_sha256']}
      report['commit_gap_attempts'].append(captured);save()
      if r['state'] not in ('queued','running'):
       os.kill(pid,signal.SIGCONT);paused=False;captured=None
      break
     else:continue
     break
    if captured is None:
     if paused:os.kill(pid,signal.SIGCONT);paused=False
     jobwait(job);switch(main,'php-8.4.25');continue
    assert captured['snapshot_phase']=='committed' and captured['receipt_state_before_kill']=='running' and not captured['ack_before_kill'],captured
    assert sql('SELECT state FROM jobs WHERE id=?',(job,))[0][0]=='running'
    unit='panel-php-worker-'+report['fault_worker']+'.service'
    props=dict(line.split('=',1) for line in subprocess.check_output(['systemctl','show',unit,'--property=MainPID,InvocationID,ActiveState'],text=True).splitlines());assert props['ActiveState']=='active'
    code,body=p.page(main);assert code==200 and '实际运行 PHP 8.2.33' in body
    captured.update(target_worker_before=props,target_http_before_kill=code);save()
    fresh=json.loads(rpath.read_text());assert fresh['state']=='running' and not fresh['acknowledged'];captured['receipt_rechecked_immediately_before_kill']=True;save()
    os.kill(pid,signal.SIGKILL);paused=False
    subprocess.run(['systemctl','restart','panel'],check=True);wait_ready();p=PanelClient();jobwait(job)
    r=receipt(job);snap=snapshot(job);assert r['id']==captured['attempt'] and r['state']=='succeeded' and not r['result'].get('restored') and snap['phase']=='committed',r
    assert r['request_sha256']==captured['frozen_request_sha256']
    assert root_pid()!=pid;assert_workers(main,'php-8.2.33');sibling_same()
    after=listed(main,next(w for w in selected(main) if w['id']==report['fault_worker']));assert after['invocation_id']==props['InvocationID'] and after['pid']==int(props['MainPID']),after
    captured.update(core_restarted=True,root_restarted=True,same_attempt_completed=True,request_preserved=True,target_process_not_restarted=True,manual_worker_stays_stopped=True,receipt_state_after=r['state'],snapshot_phase_after=snap['phase'])
    report['committed_gap']=captured;save();break
   finally:
    if paused:
     try:os.kill(pid,signal.SIGCONT)
     except ProcessLookupError:pass
    os.close(fd)
  assert captured is not None,'missed actual committed-before-receipt gap; no completion claim'
  switch(main,'php-8.4.25');sibling_same();save()
 elif mode=='cleanup':
  clear_fault();assert not any(v[0] for v in sql("SELECT count(*) FROM jobs WHERE state in ('queued','running','needs_attention')"))
  dropin.unlink();subprocess.run(['systemctl','daemon-reload'],check=True);subprocess.run(['systemctl','restart','panel-executor'],check=True);wait_ready()
  main=saved['sites'][0];sibling_same()
  for w in reversed(saved['workers']):
   site=next(s for s in saved['sites'] if s['id']==w['site_id']);opwait(p.api(base(site)+'/'+w['id'],{'confirm_name':w['name']},method='DELETE'))
  for f in saved['files']:pathlib.Path(f).unlink(missing_ok=True)
  for site in reversed(saved['sites']):
   p.wait(p.api('/sites/'+site['id']+'/php',{'release_id':''})['job_id'],timeout=75)
   p.wait(p.api('/sites/'+site['id'],{'confirm_domain':site['domain']},method='DELETE')['job_id'],timeout=75)
  old={r[0]:r for r in saved['before']};assert all(list(r)==old[r[0]] for r in rows() if r[0] in old)
  shutil.rmtree(qa);assert not dropin.exists() and not qa.exists()
  report.update(cleaned=True,existing_site_rows_unchanged=True,sqlite_integrity=sql('PRAGMA integrity_check')[0][0]);save()
 else:raise SystemExit('unknown mode')
except BaseException:traceback.print_exc();save();raise
print(json.dumps({'mode':mode,'release':report['release'],'prepared':report.get('prepared'),'faults_completed':len(report['faults']),'cleaned':report.get('cleaned')},ensure_ascii=False),flush=True)
