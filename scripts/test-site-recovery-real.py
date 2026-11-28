#!/usr/bin/env python3
"""Durable PHP rebind/state/rollback acceptance, isolated Debian12 only."""
import base64,copy,hashlib,json,os,pathlib,pwd,socket,sqlite3,subprocess,sys,time,uuid,traceback
from panel_client import PanelClient
if os.environ.get('PANEL_VM_LOCAL')!='1' or os.geteuid()!=0 or socket.gethostname()!='lima-panel-install-debian12':raise SystemExit('Isolated Debian12 root QA only')
access=pathlib.Path('/etc/panel/first-login.json');entry=json.loads(access.read_text())['entry']
os.environ.update(PANEL_ACCESS_FILE=str(access),PANEL_BASE='http://127.0.0.1:27727/'+entry,PANEL_ORIGIN='http://127.0.0.1:27727',PANEL_HTTP_TIMEOUT='10')
p=PanelClient();nonce=uuid.uuid4().hex[:10];sites=[];workers=[];files=[]
report={'release':pathlib.Path('/opt/panel/current').resolve().name,'automatic_rebind':True,'checks':[],'transactions':[]}
state=pathlib.Path('/tmp/m120-recovery-state.json')
def sql(q,args=()):
 with sqlite3.connect('file:/var/lib/panel/panel.db?mode=ro',uri=True) as c:return c.execute(q,args).fetchall()
before=sql('SELECT id,php_version_id,status,settings_json,settings_revision FROM sites ORDER BY id')
def save():state.write_text(json.dumps({'nonce':nonce,'sites':sites,'workers':workers,'files':[str(f) for f in files],'report':report},ensure_ascii=False,indent=2))
def base(site):return '/sites/'+site['id']+'/php-workers'
def listed(site,w):return next(v for v in p.api(base(site))['workers'] if v['id']==w['id'])
def opwait(op):
 until=time.monotonic()+90
 while time.monotonic()<until:
  v=p.api('/sites/'+op['site_id']+'/php-workers/operations/'+op['id']+'/status')
  if v['state'] not in ('queued','running'):assert v['state']=='succeeded',v;return v['worker']
  time.sleep(.2)
 raise AssertionError('worker timeout '+op['id'])
def jobwait(job,expected='succeeded'):
 report['last_job']=job;save();j=p.wait(job,expected=expected,timeout=180)
 request=json.loads(sql('SELECT payload FROM jobs WHERE id=?',(job,))[0][0]).get('root_apply_request')
 assert request is not None,j
 path=pathlib.Path('/var/lib/panel-executor/site-apply-operations')/(request['attempt_id']+'.json')
 until=time.monotonic()+6
 while True:
  receipt=json.loads(path.read_text())
  if receipt['acknowledged']:break
  assert time.monotonic()<until;time.sleep(.1)
 snapshot=pathlib.Path('/var/lib/panel-executor/site-worker-transactions')/(request['attempt_id']+'.json')
 if snapshot.exists():
  snap=json.loads(snapshot.read_text());assert snap['phase']==('committed' if expected=='succeeded' else 'restored'),snap['phase']
  assert len(snap['workers'])==3 and all(w['new']['enabled']==w['old']['enabled'] for w in snap['workers'])
  assert snapshot.stat().st_mode&0o077==0
  report['transactions'].append({'job':job,'attempt':request['attempt_id'],'phase':snap['phase'],'worker_count':len(snap['workers']),'kind':sql('SELECT kind FROM jobs WHERE id=?',(job,))[0][0]})
 return receipt

def create_site(label,version):
 job=p.api('/sites',{'name':'M120 恢复 '+label+' '+nonce,'slug':'m120-recover-'+label+'-'+nonce,'php_version_id':version})['job_id'];p.wait(job,timeout=75)
 sid=sql('SELECT site_id FROM jobs WHERE id=?',(job,))[0][0];site=next(v for v in p.api('/sites') if v['id']==sid);sites.append(site);save();return site

def create_worker(site,label,grace=0):
 root=pathlib.Path('/srv/panel/sites')/site['id']/'public';prefix='m119-rebind-'+nonce+'-'+label
 source='''<?php
pcntl_async_signals(true);pcntl_signal(SIGTERM,function(){exit(0);});
$label='LABEL';$flag=__DIR__.'/m119-fail-NONCE';
if(PHP_VERSION_ID<80300 && is_file($flag) && trim(file_get_contents($flag))===$label)exit(42);
$child=pcntl_fork();if($child<0)exit(9);
if($child===0){pcntl_signal(SIGTERM,function(){ $until=microtime(true)+GRACE;while(microtime(true)<$until)usleep(100000);exit(0);});while(true)usleep(100000);}
file_put_contents(__DIR__.'/PREFIX.json',json_encode(['php'=>PHP_VERSION,'uid'=>posix_geteuid(),'pid'=>getmypid(),'child'=>$child,'memory'=>ini_get('memory_limit'),'arguments'=>$argv]));
while(true)usleep(100000);
'''.replace('LABEL',label).replace('NONCE',nonce).replace('PREFIX',prefix).replace('GRACE',str(grace))
 path=root/(prefix+'.php');probe=root/(prefix+'.json');path.write_text(source);account=pwd.getpwnam('ps'+site['id'][:24]);os.chown(path,account.pw_uid,account.pw_gid);os.chmod(path,0o640);files.extend([path,probe]);save()
 op=p.api(base(site),{'name':'M120 '+label+' '+nonce,'entry':path.name,'arguments':['literal with spaces','$dollar;not shell'],'restart_policy':'always','memory_mb':64,'tasks_max':16,'stop_seconds':max(30,int(grace)+10)})
 workers.append((site,{'id':op['worker_id'],'name':'M120 '+label+' '+nonce,'probe':str(probe),'label':label}));save();w=opwait(op)
 data=json.loads(probe.read_text());assert data['uid']==account.pw_uid and data['php']==site['php_version_id'][4:] and data['pid']==w['pid']
 return workers[-1][1]
def assert_workers(site,version,memory=None):
 out=p.api(base(site));assert out['automatic_rebind']
 for _,w in [pair for pair in workers if pair[0]['id']==site['id']]:
  actual=listed(site,w);assert actual['observed_release_id']==version,actual
  if actual['enabled'] and not actual.get('site_paused'):
   assert actual['status']=='running' and actual.get('pid',0)>0
   data=json.loads(pathlib.Path(w['probe']).read_text());assert data['php']==version[4:] and data['pid']==actual['pid']
   assert data['arguments'][1:]==['literal with spaces','$dollar;not shell']
   if memory:assert data['memory']==memory,data
  else:assert actual['status']=='stopped' and not actual.get('pid',0),actual

def switch(site,version,expected='succeeded'):
 receipt=jobwait(p.api('/sites/'+site['id']+'/php',{'release_id':version})['job_id'],expected)
 if expected=='succeeded':
  assert p.page(site)[0]==200 and ('实际运行 PHP '+version[4:]) in p.page(site)[1]
  assert subprocess.check_output(['/opt/panel/current/bin/panel-executor','--site-cli',site['id'],'--','-r','echo PHP_VERSION;'],text=True)==version[4:]
 return receipt

def applysettings(site,value):
 current=p.api('/sites/'+site['id']+'/settings');preview=p.api('/sites/'+site['id']+'/settings/preview',{'settings':value,'expected_revision':current['settings_revision']})
 return jobwait(p.api('/sites/'+site['id']+'/settings',{'settings':value,'expected_revision':current['settings_revision'],'expected_config_sha':preview['config_sha']})['job_id'])
mode=sys.argv[1]
report_path=pathlib.Path('/tmp/m120-dev280-recovery-real.json')
def persist():
 save();report_path.write_text(json.dumps(report,ensure_ascii=False,indent=2))
def request(job):return json.loads(sql('SELECT payload FROM jobs WHERE id=?',(job,))[0][0])['root_apply_request']
def receipt(job):return json.loads((pathlib.Path('/var/lib/panel-executor/site-apply-operations')/(request(job)['attempt_id']+'.json')).read_text())
def snap(job):return json.loads((pathlib.Path('/var/lib/panel-executor/site-worker-transactions')/(request(job)['attempt_id']+'.json')).read_text())
def current_site(site):return next(v for v in p.api('/sites') if v['id']==site['id'])
def deny_retry(job):
 try:p.api('/jobs/'+job+'/retry',{})
 except RuntimeError as e:assert 'HTTP 409' in str(e),str(e)
 else:raise AssertionError('retry bypassed original unresolved transaction')
 assert request(job)['attempt_id']==report['original_attempt']

if mode!='prepare':
 saved=json.loads(state.read_text());nonce=saved['nonce'];sites=saved['sites'];workers=saved['workers'];files=[pathlib.Path(f) for f in saved['files']];report=saved['report'];main=sites[0];sibling=sites[1];job=report['job'];conf=pathlib.Path('/etc/panel/sites-enabled')/(main['id']+'.conf')
try:
 if mode=='prepare':
  main=create_site('main','php-8.4.25');sibling=create_site('sibling','php-8.2.33')
  sw=create_worker(sibling,'sibling');report['sibling_invocation']=listed(sibling,sw)['invocation_id']
  a=create_worker(main,'alpha',5);b=create_worker(main,'manual',0);c=create_worker(main,'charlie',5)
  opwait(p.api(base(main)+'/'+b['id']+'/stop',{}));report['old_conf']=base64.b64encode((pathlib.Path('/etc/panel/sites-enabled')/(main['id']+'.conf')).read_bytes()).decode();report['old_binding']=base64.b64encode((pathlib.Path('/etc/panel/php-sites/bindings')/(main['id']+'.json')).read_bytes()).decode()
  report['before_rows']=before
  dropin=pathlib.Path('/etc/systemd/system')/('panel-php@'+main['runtime_instance_id']+'.service.d')/('m120-'+nonce+'.conf');dropin.parent.mkdir(exist_ok=True);dropin.write_text('[Service]\nExecStopPost=/usr/bin/sleep 8\n'.replace('\\n','\n'));report['dropin']=str(dropin);persist()
  subprocess.run(['systemctl','daemon-reload'],check=True)
  job=p.api('/sites/'+main['id']+'/php',{'release_id':'php-8.2.33'})['job_id'];report['job']=job;persist()
  deadline=time.monotonic()+35
  while True:
   payload=json.loads(sql('SELECT payload FROM jobs WHERE id=?',(job,))[0][0]);attempt=payload.get('root_apply_request',{}).get('attempt_id')
   if attempt:
    path=pathlib.Path('/var/lib/panel-executor/site-worker-transactions')/(attempt+'.json')
    if path.exists():
     v=json.loads(path.read_text())
     if v['phase']=='workers_ready':
      candidate=base64.b64decode(v['candidate_nginx']);conf=pathlib.Path('/etc/panel/sites-enabled')/(main['id']+'.conf');assert conf.read_bytes()==candidate
      tag=('\n# m120-owned-external-conflict '+nonce+'\n').encode().replace(b'\\n',b'\n');conf.write_bytes(candidate+tag);report['candidate_conf']=base64.b64encode(candidate).decode();report['conflict_tag']=base64.b64encode(tag).decode();report['original_attempt']=attempt;report['fault_phase']=v['phase'];persist();break
     assert v['phase'] not in ('committed','restored'),v['phase']
   assert time.monotonic()<deadline,'missed actual workers_ready phase';time.sleep(.035)
 if mode in ('prepare','finish-prepare'):
  candidate=base64.b64decode(report['candidate_conf']);tag=base64.b64decode(report['conflict_tag'])
  p.wait(job,expected='failed',timeout=50)
  r=receipt(job);assert r['state']=='needs_attention' and not r['result'].get('restored',False);assert current_site(main)['status']=='needs_attention';deny_retry(job)
  report['checks'].append('actual externally appended QA Nginx comment during workers_ready: commit and compensation refuse overwrite; site needs_attention; direct retry409 preserves original frozen attempt')
  status=p.api('/jobs/'+job+'/recovery');assert status['required'] and status['can_recover']
  if not report.get('first_recovery_id'):
   p.api('/jobs/'+job+'/recover',{});p.wait(job,expected='failed',timeout=40)
  r=receipt(job);assert r['state']=='needs_attention' and r['recovery_id'];report['first_recovery_id']=r['recovery_id'];assert conf.read_bytes()==candidate+tag;deny_retry(job)
  report['checks'].append('public recovery with unresolved external comment leaves file and snapshot protected; terminal recovery token persisted; retry blocked')
  pathlib.Path(report['dropin']).unlink();subprocess.run(['systemctl','daemon-reload'],check=True);report['prepared']=True;persist()
 elif mode=='repair-own-conflict':
  deadline=time.monotonic()+35
  while True:
   r=receipt(job)
   if r['state']=='needs_attention' and r.get('recovery_id')!=report['first_recovery_id']:break
   assert time.monotonic()<deadline,'native failed recovery not observed';time.sleep(.1)
  report['browser_failed_recovery_id']=r['recovery_id']
  candidate=base64.b64decode(report['candidate_conf']);tag=base64.b64decode(report['conflict_tag']);assert conf.read_bytes()==candidate+tag,'refuse removal of any unrelated change';conf.write_bytes(candidate);report['checks'].append('native recovery also retained own unknown comment; removed only exact QA-owned suffix after byte equality check');persist()
 elif mode in ('restart-with-api','restart-during-recovery','verify-restart'):
  if mode=='restart-with-api':
   prior=receipt(job);assert prior['result'].get('restored') and prior['result']['status']=='running'
   assert current_site(main)['status']=='running' and not p.api('/jobs/'+job+'/recovery')['required']
   assert conf.read_bytes()==base64.b64decode(report['old_conf']);assert_workers(main,'php-8.4.25')
   report['native_recovery']={'job':job,'attempt':prior['id'],'recovery_id':prior['recovery_id'],'restored':True,'old_http':p.page(main)[0]};persist()
   dropin=pathlib.Path('/etc/systemd/system')/('panel-php@'+main['runtime_instance_id']+'.service.d')/('m120-'+nonce+'.conf');dropin.parent.mkdir(exist_ok=True);dropin.write_text('[Service]\nExecStopPost=/usr/bin/sleep 8\n'.replace('\\n','\n'));report['dropin']=str(dropin);persist()
   subprocess.run(['systemctl','daemon-reload'],check=True)
   job=p.api('/sites/'+main['id']+'/php',{'release_id':'php-8.2.33'})['job_id'];report['job']=job;persist()
   deadline=time.monotonic()+35
   while True:
    payload=json.loads(sql('SELECT payload FROM jobs WHERE id=?',(job,))[0][0]);attempt=payload.get('root_apply_request',{}).get('attempt_id')
    if attempt:
     path=pathlib.Path('/var/lib/panel-executor/site-worker-transactions')/(attempt+'.json')
     if path.exists():
      v=json.loads(path.read_text())
      if v['phase']=='workers_ready':
       candidate=base64.b64decode(v['candidate_nginx']);conf=pathlib.Path('/etc/panel/sites-enabled')/(main['id']+'.conf');assert conf.read_bytes()==candidate
       tag=('\n# m120-owned-external-conflict '+nonce+'\n').encode().replace(b'\\n',b'\n');conf.write_bytes(candidate+tag);report['candidate_conf']=base64.b64encode(candidate).decode();report['conflict_tag']=base64.b64encode(tag).decode();report['original_attempt']=attempt;report['fault_phase']=v['phase'];persist();break
      assert v['phase'] not in ('committed','restored'),v['phase']
    assert time.monotonic()<deadline,'missed actual workers_ready phase';time.sleep(.035)
   p.wait(job,expected='failed',timeout=45);deny_retry(job)
   candidate=base64.b64decode(report['candidate_conf']);tag=base64.b64decode(report['conflict_tag']);assert conf.read_bytes()==candidate+tag;conf.write_bytes(candidate)
   dropin.unlink();subprocess.run(['systemctl','daemon-reload'],check=True)
   p.api('/jobs/'+job+'/recover',{})
  if mode!='verify-restart':
   deadline=time.monotonic()+35
   while True:
    r=receipt(job);payload=json.loads(sql('SELECT payload FROM jobs WHERE id=?',(job,))[0][0]);token=payload.get('root_site_recovery_id')
    if r['state']=='running' and token and token==r.get('recovery_id') and token!=report['browser_failed_recovery_id']:break
    assert time.monotonic()<deadline,'public recovery not observed running';time.sleep(.05)
   old_pid=int(subprocess.check_output(['systemctl','show','panel','--property=MainPID','--value'],text=True));report['successful_recovery_id']=token;report['core_pid_before']=old_pid;persist()
   subprocess.run(['systemctl','restart','panel'],check=True)
   import urllib.request
   ready_until=time.monotonic()+20
   while True:
    try:
     with urllib.request.urlopen('http://127.0.0.1:19100/api/ready',timeout=2) as ready:assert ready.status==200
     break
    except Exception:
     assert time.monotonic()<ready_until;time.sleep(.2)
   p=PanelClient()
  token=report['successful_recovery_id'];old_pid=report['core_pid_before'];p.wait(job,expected='failed',timeout=60)
  r=receipt(job);assert r['id']==report['original_attempt'] and r['recovery_id']==token and r['result']['restored'] and r['result']['status']=='running';assert snap(job)['phase']=='restored'
  live=current_site(main);assert live['status']=='running' and live['php_version_id']=='php-8.4.25';assert conf.read_bytes()==base64.b64decode(report['old_conf']);assert (pathlib.Path('/etc/panel/php-sites/bindings')/(main['id']+'.json')).read_bytes()==base64.b64decode(report['old_binding']);assert_workers(main,'php-8.4.25')
  assert p.page(main)[0]==200 and '实际运行 PHP 8.4.25' in p.page(main)[1];assert not p.api('/jobs/'+job+'/recovery')['required'];assert not p.api('/jobs/'+job).get('recovery_requested')
  report['core_pid_after']=int(subprocess.check_output(['systemctl','show','panel','--property=MainPID','--value'],text=True));assert report['core_pid_after']!=old_pid
  sw=next(w for site,w in workers if site['id']==sibling['id']);assert listed(sibling,sw)['invocation_id']==report['sibling_invocation'];report['checks'].append('public API recovery across actual Core restart: original Root attempt and one recovery token retained; exact old configuration/binding/HTTP/CLI/UID/argv and manual stopped intent restored; sibling unchanged');report['recovered']=True;persist()
 elif mode=='retry-and-cleanup':
  assert report['recovered'];p.api('/jobs/'+job+'/retry',{});jobwait(job);assert request(job)['attempt_id']!=report['original_attempt'];assert_workers(main,'php-8.2.33');assert p.page(main)[0]==200 and '实际运行 PHP 8.2.33' in p.page(main)[1];report['retry_attempt']=request(job)['attempt_id'];report['checks'].append('explicit retry only after recovery creates fresh Root attempt and completes target PHP8.2')
  for site,w in reversed(workers):opwait(p.api(base(site)+'/'+w['id'],{'confirm_name':w['name']},method='DELETE'))
  for f in files:f.unlink(missing_ok=True)
  for site in reversed(sites):
   p.wait(p.api('/sites/'+site['id']+'/php',{'release_id':''})['job_id'],timeout=75);p.wait(p.api('/sites/'+site['id'],{'confirm_domain':site['domain']},method='DELETE')['job_id'],timeout=75)
  after=sql('SELECT id,php_version_id,status,settings_json,settings_revision FROM sites ORDER BY id');old={r[0]:r for r in report['before_rows']};assert all(list(r)==old[r[0]] for r in after if r[0] in old)
  report['existing_rows_unchanged']=True;report['fixture_removed']=all(not f.exists() for f in files);report['sqlite_integrity']=sql('PRAGMA integrity_check')[0][0];report['ok']=True;persist()
 elif mode=='archive-check':
  checks=[]
  for job_id in (report['native_recovery']['job'],report['job']):
   old=sql('SELECT state,payload FROM jobs WHERE id=?',(job_id,))[0]
   status=p.api('/jobs/'+job_id+'/recovery');assert not status['can_recover'] and not status['pending'],status
   if old[0] in ('failed','needs_attention'):assert status['required'] and '归档' in status['message'],status
   else:assert not status['required'],status
   for action in ('retry','recover'):
    try:p.api('/jobs/'+job_id+'/'+action,{})
    except RuntimeError as e:assert 'HTTP 409' in str(e),str(e)
    else:raise AssertionError('archived historical '+action+' admitted')
   assert sql('SELECT state,payload FROM jobs WHERE id=?',(job_id,))[0]==old
   checks.append({'job':job_id,'message':status.get('message',''),'retry':409,'recover':409,'payload_unchanged':True})
  archive={'release':pathlib.Path('/opt/panel/current').resolve().name,'ok':True,'checks':checks}
  pathlib.Path('/tmp/m120-dev281-archive-history.json').write_text(json.dumps(archive,ensure_ascii=False,indent=2));print(json.dumps(archive),flush=True)
 else:raise SystemExit('unknown mode')
except BaseException:
 traceback.print_exc();persist();raise
print(json.dumps({'mode':mode,'job':report.get('job'),'prepared':report.get('prepared'),'recovered':report.get('recovered'),'ok':report.get('ok')}),flush=True)
