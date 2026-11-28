#!/usr/bin/env python3
"""Durable PHP rebind/state/rollback acceptance, isolated Debian12 only."""
import copy,json,os,pathlib,pwd,socket,sqlite3,subprocess,time,uuid,traceback
from panel_client import PanelClient
if os.environ.get('PANEL_VM_LOCAL')!='1' or os.geteuid()!=0 or socket.gethostname()!='lima-panel-install-debian12':raise SystemExit('Isolated Debian12 root QA only')
access=pathlib.Path('/etc/panel/first-login.json');entry=json.loads(access.read_text())['entry']
os.environ.update(PANEL_ACCESS_FILE=str(access),PANEL_BASE='http://127.0.0.1:27727/'+entry,PANEL_ORIGIN='http://127.0.0.1:27727',PANEL_HTTP_TIMEOUT='10')
p=PanelClient();nonce=uuid.uuid4().hex[:10];sites=[];workers=[];files=[]
report={'release':pathlib.Path('/opt/panel/current').resolve().name,'automatic_rebind':True,'checks':[],'transactions':[]}
state=pathlib.Path('/tmp/m119-rebind-crash-state.json')
def sql(q,args=()):
 with sqlite3.connect('file:/var/lib/panel/panel.db?mode=ro',uri=True) as c:return c.execute(q,args).fetchall()
before=sql('SELECT id,php_version_id,status,settings_json,settings_revision FROM sites ORDER BY id')
def save():state.write_text(json.dumps({'sites':sites,'workers':workers,'files':[str(f) for f in files],'report':report},indent=2))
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
 job=p.api('/sites',{'name':'M119 重绑 '+label+' '+nonce,'slug':'m119-rebind-'+label+'-'+nonce,'php_version_id':version})['job_id'];p.wait(job,timeout=75)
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
 op=p.api(base(site),{'name':'M119 '+label+' '+nonce,'entry':path.name,'arguments':['literal with spaces','$dollar;not shell'],'restart_policy':'always','memory_mb':64,'tasks_max':16,'stop_seconds':max(30,int(grace)+10)})
 workers.append((site,{'id':op['worker_id'],'name':'M119 '+label+' '+nonce,'probe':str(probe),'label':label}));save();w=opwait(op)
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

def current_pid():return int(subprocess.check_output(['systemctl','show','panel-executor','--property=MainPID','--value'],text=True))
def read_attempt(job):
 until=time.monotonic()+15
 while time.monotonic()<until:
  payload=json.loads(sql('SELECT payload FROM jobs WHERE id=?',(job,))[0][0])
  if payload.get('root_apply_request'):return payload['root_apply_request']['attempt_id']
  time.sleep(.05)
 raise AssertionError('Root attempt not persisted')
def phasekill(job,phase,site):
 attempt=read_attempt(job);path=pathlib.Path('/var/lib/panel-executor/site-worker-transactions')/(attempt+'.json')
 until=time.monotonic()+40
 while time.monotonic()<until:
  if path.exists():
   snap=json.loads(path.read_text())
   if snap['phase']==phase:
    if phase=='publishing':
     published=False
     for _,w in [pair for pair in workers if pair[0]['id']==site['id']]:
      manifest=pathlib.Path('/etc/panel/php-workers')/w['id']/'instance.json'
      if manifest.exists() and json.loads(manifest.read_text()).get('observed_release_id')=='php-8.2.33':
       if int(subprocess.check_output(['systemctl','show','panel-php-worker-'+w['id']+'.service','--property=MainPID','--value'],text=True))>0:published=True
     if not published:time.sleep(.04);continue
    old_pid=current_pid();assert old_pid>0
    subprocess.run(['systemctl','kill','--kill-whom=main','--signal=KILL','panel-executor'],check=True)
    report.setdefault('faults',[]).append({'job':job,'attempt':attempt,'phase':phase,'old_root_pid':old_pid});save();return old_pid
   if snap['phase'] in ('committed','restored'):raise AssertionError('missed real phase '+phase)
  time.sleep(.04)
 raise AssertionError('phase not reached '+phase)
try:
 main=create_site('crash','php-8.4.25');sibling=create_site('sibling','php-8.2.33')
 sw=create_worker(sibling,'sibling');sibling_invocation=listed(sibling,sw)['invocation_id']
 a=create_worker(main,'alpha',5);b=create_worker(main,'manual',0);c=create_worker(main,'charlie',5)
 opwait(p.api(base(main)+'/'+b['id']+'/stop',{}))
 old_conf=(pathlib.Path('/etc/panel/sites-enabled')/(main['id']+'.conf')).read_bytes();old_binding=(pathlib.Path('/etc/panel/php-sites/bindings')/(main['id']+'.json')).read_bytes()
 for phase in ('draining','publishing','workers_ready'):
  dropin=None
  if phase=='workers_ready':
   dropin=pathlib.Path('/etc/systemd/system')/('panel-php@'+main['runtime_instance_id']+'.service.d')/('m119-'+nonce+'.conf');dropin.parent.mkdir(exist_ok=True);dropin.write_text('[Service]\nExecStopPost=/usr/bin/sleep 6\n');subprocess.run(['systemctl','daemon-reload'],check=True)
  try:
   job=p.api('/sites/'+main['id']+'/php',{'release_id':'php-8.2.33'})['job_id'];report['last_job']=job;save()
   old_pid=phasekill(job,phase,main)
   if phase=='draining':
    subprocess.run(['systemctl','restart','panel'],check=True)
    deadline=time.monotonic()+25
    import urllib.request
    while True:
     try:
      with urllib.request.urlopen('http://127.0.0.1:19100/api/ready',timeout=2) as ready:assert ready.status==200
      break
     except Exception:
      assert time.monotonic()<deadline;time.sleep(.2)
    p=PanelClient()
   receipt=jobwait(job,'failed');assert receipt['result']['restored']
   assert current_pid()>0 and current_pid()!=old_pid
   assert_workers(main,'php-8.4.25')
   assert (pathlib.Path('/etc/panel/sites-enabled')/(main['id']+'.conf')).read_bytes()==old_conf
   assert (pathlib.Path('/etc/panel/php-sites/bindings')/(main['id']+'.json')).read_bytes()==old_binding
   assert p.page(main)[0]==200 and '实际运行 PHP 8.4.25' in p.page(main)[1]
   assert listed(sibling,sw)['invocation_id']==sibling_invocation
   attempt=receipt['id'];p.api('/jobs/'+job+'/retry',{});jobwait(job);assert report['transactions'][-1]['attempt']!=attempt;assert_workers(main,'php-8.2.33')
   report['checks'].append('SIGKILL Root during '+phase+': original frozen attempt compensated; old HTTP/config/binding/desired processes restored; explicit retry new attempt succeeds')
   switch(main,'php-8.4.25');assert_workers(main,'php-8.4.25')
   old_conf=(pathlib.Path('/etc/panel/sites-enabled')/(main['id']+'.conf')).read_bytes();old_binding=(pathlib.Path('/etc/panel/php-sites/bindings')/(main['id']+'.json')).read_bytes()
  finally:
   if dropin is not None:dropin.unlink(missing_ok=True);subprocess.run(['systemctl','daemon-reload'],check=True)
 report['ok']=True
except BaseException:
 traceback.print_exc();save();raise
finally:
 cleanup=[]
 for site,w in reversed(workers):
  try:opwait(p.api(base(site)+'/'+w['id'],{'confirm_name':w['name']},method='DELETE'));cleanup.append(w['id'])
  except Exception as e:report.setdefault('cleanup_errors',[]).append(str(e));print('cleanup failure',w['id'],str(e),flush=True)
 if not report.get('cleanup_errors'):
  for f in files:f.unlink(missing_ok=True)
  for site in reversed(sites):
   live=next(v for v in p.api('/sites') if v['id']==site['id'])
   if live['status']=='stopped':p.wait(p.api('/sites/'+site['id']+'/enable',{})['job_id'],timeout=75)
   p.wait(p.api('/sites/'+site['id']+'/php',{'release_id':''})['job_id'],timeout=75)
   p.wait(p.api('/sites/'+site['id'],{'confirm_domain':site['domain']},method='DELETE')['job_id'],timeout=75)
  report['test_sites_archived']=len(sites);report['fixture_removed']=all(not f.exists() for f in files)
 report['cleanup_workers']=cleanup;save()
 pathlib.Path(os.environ.get('PANEL_REBIND_REPORT','/tmp/m119-dev278-rebind-crash-real.json')).write_text(json.dumps(report,ensure_ascii=False,indent=2))
assert not report.get('cleanup_errors'),report.get('cleanup_errors')
after=sql('SELECT id,php_version_id,status,settings_json,settings_revision FROM sites ORDER BY id');ids={r[0] for r in before};assert [r for r in after if r[0] in ids]==before
report['existing_site_rows_unchanged']=True;report['sqlite_integrity']=sql('PRAGMA integrity_check')[0][0]
pathlib.Path(os.environ.get('PANEL_REBIND_REPORT','/tmp/m119-dev278-rebind-crash-real.json')).write_text(json.dumps(report,ensure_ascii=False,indent=2));print(json.dumps(report),flush=True)
