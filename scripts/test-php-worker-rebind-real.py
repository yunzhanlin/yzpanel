#!/usr/bin/env python3
"""Durable PHP rebind/state/rollback acceptance, isolated Debian12 only."""
import copy,json,os,pathlib,pwd,socket,sqlite3,subprocess,time,uuid,traceback
from panel_client import PanelClient
if os.environ.get('PANEL_VM_LOCAL')!='1' or os.geteuid()!=0 or socket.gethostname()!='lima-panel-install-debian12':raise SystemExit('Isolated Debian12 root QA only')
access=pathlib.Path('/etc/panel/first-login.json');entry=json.loads(access.read_text())['entry']
os.environ.update(PANEL_ACCESS_FILE=str(access),PANEL_BASE='http://127.0.0.1:27727/'+entry,PANEL_ORIGIN='http://127.0.0.1:27727',PANEL_HTTP_TIMEOUT='10')
p=PanelClient();nonce=uuid.uuid4().hex[:10];sites=[];workers=[];files=[]
report={'release':pathlib.Path('/opt/panel/current').resolve().name,'automatic_rebind':True,'checks':[],'transactions':[]}
state=pathlib.Path('/tmp/m119-rebind-state.json')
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
try:
 main=create_site('main','php-8.4.25');sibling=create_site('sibling','php-8.2.33')
 sw=create_worker(sibling,'sibling');sibling_invocation=listed(sibling,sw)['invocation_id']
 a=create_worker(main,'alpha',5);b=create_worker(main,'manual',0);c=create_worker(main,'charlie',5)
 opwait(p.api(base(main)+'/'+b['id']+'/stop',{}));manual_probe=pathlib.Path(b['probe']).read_bytes()
 original=copy.deepcopy(p.api('/sites/'+main['id']+'/settings')['settings'])
 switch(main,'php-8.2.33');assert_workers(main,'php-8.2.33');assert pathlib.Path(b['probe']).read_bytes()==manual_probe
 switch(main,'php-8.4.25');assert_workers(main,'php-8.4.25');assert pathlib.Path(b['probe']).read_bytes()==manual_probe
 report['checks'].append('3 workers 8.4->8.2->8.4: exact HTTP/CLI/UID/argv; manually stopped worker rebinds metadata without starting')
 options={'memory_mb':384,'max_execution_seconds':120,'upload_mb':16,'post_mb':32,'timezone':'Asia/Shanghai','display_errors':False,'max_children':4,'max_requests':800}
 target=copy.deepcopy(original);target['php']=options;applysettings(main,target);assert_workers(main,'php-8.4.25','384M')
 report['checks'].append('PHP memory/parameters rebind actual worker CLI and FPM pool')
 jobwait(p.api('/sites/'+main['id']+'/disable',{})['job_id']);assert p.page(main)[0]==404
 for w in (a,c):
  actual=listed(main,w);assert actual['enabled'] and actual['site_paused'] and actual['status']=='stopped'
 assert not listed(main,b)['enabled'];assert not listed(main,b).get('site_paused')
 # While paused, explicitly stop alpha's desired state. Resume must respect it.
 opwait(p.api(base(main)+'/'+a['id']+'/stop',{}));assert not listed(main,a)['enabled'] and not listed(main,a).get('site_paused')
 jobwait(p.api('/sites/'+main['id']+'/enable',{})['job_id']);assert p.page(main)[0]==200
 assert not listed(main,a)['enabled'] and listed(main,a)['status']=='stopped';assert not listed(main,b)['enabled'];assert listed(main,c)['status']=='running'
 opwait(p.api(base(main)+'/'+a['id']+'/start',{}));assert_workers(main,'php-8.4.25','384M')
 report['checks'].append('site suspend/resume preserves user intent; manual stop while suspended stays stopped after resume')
 flag=pathlib.Path('/srv/panel/sites')/main['id']/'public'/('m119-fail-'+nonce);files.append(flag)
 fail_worker=max((a,c),key=lambda w:w['id']);flag.write_text(fail_worker['label']);save()
 old_conf=(pathlib.Path('/etc/panel/sites-enabled')/(main['id']+'.conf')).read_bytes();old_binding=(pathlib.Path('/etc/panel/php-sites/bindings')/(main['id']+'.json')).read_bytes()
 failed=switch(main,'php-8.2.33','failed');assert failed['result']['restored'];assert_workers(main,'php-8.4.25','384M')
 assert (pathlib.Path('/etc/panel/sites-enabled')/(main['id']+'.conf')).read_bytes()==old_conf
 assert (pathlib.Path('/etc/panel/php-sites/bindings')/(main['id']+'.json')).read_bytes()==old_binding
 assert next(v for v in p.api('/sites') if v['id']==main['id'])['php_version_id']=='php-8.4.25'
 failed_job=failed['job_id'];old_attempt=failed['id'];flag.unlink()
 p.api('/jobs/'+failed_job+'/retry',{});jobwait(failed_job);assert report['transactions'][-1]['attempt']!=old_attempt;assert_workers(main,'php-8.2.33','384M')
 report['checks'].append('later target worker exits42 after first starts: all new groups drain; exact old config/binding/intent restored; same Core job retry new attempt succeeds')
 switch(main,'php-8.4.25')
 assert listed(sibling,sw)['invocation_id']==sibling_invocation
 report['checks'].append('other website worker InvocationID unchanged across all site transactions')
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
 pathlib.Path(os.environ.get('PANEL_REBIND_REPORT','/tmp/m119-dev278-rebind-real.json')).write_text(json.dumps(report,ensure_ascii=False,indent=2))
assert not report.get('cleanup_errors'),report.get('cleanup_errors')
after=sql('SELECT id,php_version_id,status,settings_json,settings_revision FROM sites ORDER BY id');ids={r[0] for r in before};assert [r for r in after if r[0] in ids]==before
report['existing_site_rows_unchanged']=True;report['sqlite_integrity']=sql('PRAGMA integrity_check')[0][0]
pathlib.Path(os.environ.get('PANEL_REBIND_REPORT','/tmp/m119-dev278-rebind-real.json')).write_text(json.dumps(report,ensure_ascii=False,indent=2));print(json.dumps(report),flush=True)
