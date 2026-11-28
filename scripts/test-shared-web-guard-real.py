#!/usr/bin/env python3
"""Durable PHP rebind/state/rollback acceptance, isolated Debian12 only."""
import base64,copy,hashlib,http.client,json,os,pathlib,pwd,socket,sqlite3,subprocess,sys,time,uuid,traceback
from panel_client import PanelClient
if os.environ.get('PANEL_VM_LOCAL')!='1' or os.geteuid()!=0 or socket.gethostname()!='lima-panel-install-debian12':raise SystemExit('Isolated Debian12 root QA only')
access=pathlib.Path('/etc/panel/first-login.json');entry=json.loads(access.read_text())['entry']
os.environ.update(PANEL_ACCESS_FILE=str(access),PANEL_BASE='http://127.0.0.1:27727/'+entry,PANEL_ORIGIN='http://127.0.0.1:27727',PANEL_HTTP_TIMEOUT='10')
p=PanelClient();nonce=uuid.uuid4().hex[:10];sites=[];workers=[];files=[]
report={'release':pathlib.Path('/opt/panel/current').resolve().name,'automatic_rebind':True,'checks':[],'transactions':[]}
state=pathlib.Path('/tmp/m121-shared-web-state.json')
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
 job=p.api('/sites',{'name':'M121 恢复 '+label+' '+nonce,'slug':'m121-recover-'+label+'-'+nonce,'php_version_id':version})['job_id'];p.wait(job,timeout=75)
 sid=sql('SELECT site_id FROM jobs WHERE id=?',(job,))[0][0];site=next(v for v in p.api('/sites') if v['id']==sid);sites.append(site);save();return site

def create_worker(site,label,grace=0):
 root=pathlib.Path('/srv/panel/sites')/site['id']/'public';prefix='m121-rebind-'+nonce+'-'+label
 source='''<?php
pcntl_async_signals(true);pcntl_signal(SIGTERM,function(){exit(0);});
$label='LABEL';$flag=__DIR__.'/m121-fail-NONCE';
if(PHP_VERSION_ID<80300 && is_file($flag) && trim(file_get_contents($flag))===$label)exit(42);
$child=pcntl_fork();if($child<0)exit(9);
if($child===0){pcntl_signal(SIGTERM,function(){ $until=microtime(true)+GRACE;while(microtime(true)<$until)usleep(100000);exit(0);});while(true)usleep(100000);}
file_put_contents(__DIR__.'/PREFIX.json',json_encode(['php'=>PHP_VERSION,'uid'=>posix_geteuid(),'pid'=>getmypid(),'child'=>$child,'memory'=>ini_get('memory_limit'),'arguments'=>$argv]));
while(true)usleep(100000);
'''.replace('LABEL',label).replace('NONCE',nonce).replace('PREFIX',prefix).replace('GRACE',str(grace))
 path=root/(prefix+'.php');probe=root/(prefix+'.json');path.write_text(source);account=pwd.getpwnam('ps'+site['id'][:24]);os.chown(path,account.pw_uid,account.pw_gid);os.chmod(path,0o640);files.extend([path,probe]);save()
 op=p.api(base(site),{'name':'M121 '+label+' '+nonce,'entry':path.name,'arguments':['literal with spaces','$dollar;not shell'],'restart_policy':'always','memory_mb':64,'tasks_max':16,'stop_seconds':max(30,int(grace)+10)})
 workers.append((site,{'id':op['worker_id'],'name':'M121 '+label+' '+nonce,'probe':str(probe),'label':label}));save();w=opwait(op)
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

report_path=pathlib.Path('/tmp/m121-dev282-shared-web-real.json')
def persist():
 save();report_path.write_text(json.dumps(report,ensure_ascii=False,indent=2))
class RootHTTP(http.client.HTTPConnection):
 def connect(self):
  self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);self.sock.settimeout(3);self.sock.connect('/run/panel-executor/control.sock')
def root_api(path,body=None):
 c=RootHTTP('executor');start=time.monotonic()
 try:
  c.request('GET' if body is None else 'POST',path,None if body is None else json.dumps(body),{'Content-Type':'application/json'})
  r=c.getresponse();out=json.loads(r.read());return r.status,out,time.monotonic()-start
 finally:c.close()
def protected():
 paths=[pathlib.Path('/etc/nginx/nginx.conf'),pathlib.Path('/etc/panel/panel-access.conf'),pathlib.Path('/etc/panel/apache.conf')]
 for directory in ['/etc/panel/sites-enabled','/etc/panel/waf','/etc/panel/security-apps']:
  root=pathlib.Path(directory)
  if root.exists():paths.extend(f for f in root.rglob('*') if f.is_file())
 # A read-only balancer probe still appends its audit history. Audit records
 # are not shared Web configuration; guard checks retain every config/manifest.
 return {str(f):{'sha256':hashlib.sha256(f.read_bytes()).hexdigest(),'mode':f.stat().st_mode&0o777} for f in paths if f.is_file() and str(f)!='/etc/panel/security-apps/modules/load-balance/history.json'}
def guarded(phase):
 before=protected();checks=[]
 for path in ['/v1/software/nginx-waf/install','/v1/software/nginx-waf/configure','/v1/software/nginx-waf/uninstall','/v1/software/apache-waf/install','/v1/software/website-analytics/install','/v1/software/website-statistics-v2/install','/v1/app-modules/load-balance/save','/v1/app-modules/load-balance/remove','/v1/nginx/switch','/v1/panel-access/apply']:
  code,body,seconds=root_api(path,{});assert code==409 and '共享 Web' in body['error'],(path,code,body)
  assert seconds<2,(path,seconds);checks.append({'path':path,'status':code,'seconds':round(seconds,4),'message':body['error']})
 assert protected()==before,'guarded operation changed protected files'
 report.setdefault('guard_checks',{})[phase]=checks;report.setdefault('protected_files',{})[phase]=before;persist()
def request(job):return json.loads(sql('SELECT payload FROM jobs WHERE id=?',(job,))[0][0])['root_apply_request']
def receipt(job):return json.loads((pathlib.Path('/var/lib/panel-executor/site-apply-operations')/(request(job)['attempt_id']+'.json')).read_text())
mode=sys.argv[1]
if mode!='prepare':
 saved=json.loads(state.read_text());nonce=saved['nonce'];sites=saved['sites'];workers=saved['workers'];files=[pathlib.Path(f) for f in saved['files']];report=saved['report'];main=sites[0];sibling=sites[1];job=report['job'];conf=pathlib.Path('/etc/panel/sites-enabled')/(main['id']+'.conf')
try:
 if mode=='prepare':
  assert not pathlib.Path('/etc/panel/security-apps/nginx-waf.json').exists(),'QA expects uninstalled WAF baseline'
  main=create_site('main','php-8.4.25');sibling=create_site('sibling','php-8.2.33');sw=create_worker(sibling,'sibling');report['sibling_invocation']=listed(sibling,sw)['invocation_id']
  a=create_worker(main,'alpha',5);b=create_worker(main,'manual',0);c=create_worker(main,'charlie',5);opwait(p.api(base(main)+'/'+b['id']+'/stop',{}))
  conf=pathlib.Path('/etc/panel/sites-enabled')/(main['id']+'.conf');report['old_conf']=base64.b64encode(conf.read_bytes()).decode();report['old_binding']=base64.b64encode((pathlib.Path('/etc/panel/php-sites/bindings')/(main['id']+'.json')).read_bytes()).decode();report['before_rows']=before
  dropin=pathlib.Path('/etc/systemd/system')/('panel-php@'+main['runtime_instance_id']+'.service.d')/('m121-'+nonce+'.conf');dropin.parent.mkdir(exist_ok=True);dropin.write_text('[Service]\nExecStopPost=/usr/bin/sleep 8\n');report['dropin']=str(dropin);persist();subprocess.run(['systemctl','daemon-reload'],check=True)
  job=p.api('/sites/'+main['id']+'/php',{'release_id':'php-8.2.33'})['job_id'];report['job']=job;persist();deadline=time.monotonic()+40;drain_checked=False
  while True:
   payload=json.loads(sql('SELECT payload FROM jobs WHERE id=?',(job,))[0][0]);attempt=payload.get('root_apply_request',{}).get('attempt_id')
   if attempt:
    path=pathlib.Path('/var/lib/panel-executor/site-worker-transactions')/(attempt+'.json')
    if path.exists():
     v=json.loads(path.read_text())
     if v['phase']=='draining' and not drain_checked:guarded('running-draining');drain_checked=True
     if v['phase']=='workers_ready':
      assert drain_checked,'missed draining phase'
      candidate=base64.b64decode(v['candidate_nginx']);assert conf.read_bytes()==candidate;tag=('\n# m121-owned-external-conflict '+nonce+'\n').encode();conf.write_bytes(candidate+tag);report['candidate_conf']=base64.b64encode(candidate).decode();report['conflict_tag']=base64.b64encode(tag).decode();report['original_attempt']=attempt;persist();break
     assert v['phase'] not in ('committed','restored'),v['phase']
   assert time.monotonic()<deadline,'missed actual transaction phase';time.sleep(.025)
  p.wait(job,expected='failed',timeout=60);r=receipt(job);assert r['state']=='needs_attention' and not r['result'].get('restored',False);guarded('needs-attention')
  code,body,_=root_api('/v1/software');assert code==200 and isinstance(body,list);report['read_status_available']=True
  code,body,_=root_api('/v1/app-modules/load-balance/probe',{'domain':'m121-probe-'+nonce+'.localhost'});assert code==409 and '入口不存在' in body['error'];report['read_probe_not_guarded']=True
  jobWAF=p.api('/software/nginx-waf/install',{'settings':{'profile':'balanced','rate_per_second':20}})['job_id'];report['blocked_waf_job']=jobWAF;persist();j=p.wait(jobWAF,expected='failed',timeout=40);assert '共享 Web' in j['error'],j
  assert protected()==report['protected_files']['needs-attention'];report['public_waf_failed_without_writes']=True;pathlib.Path(report['dropin']).unlink();subprocess.run(['systemctl','daemon-reload'],check=True);report['prepared']=True;persist()
 elif mode=='finish-prepare':
  assert receipt(job)['state']=='needs_attention';guarded('needs-attention-final-release');report['final_guard_release']=pathlib.Path('/opt/panel/current').resolve().name
  j=p.api('/jobs/'+report['blocked_waf_job']);assert j['state']=='failed' and '共享 Web' in j['error'] and j['steps']==[],j
  assert protected()==report['protected_files']['needs-attention'];report['public_waf_failed_without_writes']=True;pathlib.Path(report['dropin']).unlink(missing_ok=True);subprocess.run(['systemctl','daemon-reload'],check=True);report['prepared']=True;persist()
 elif mode=='recover-and-cleanup':
  report['positive_release']=pathlib.Path('/opt/panel/current').resolve().name;persist()
  candidate=base64.b64decode(report['candidate_conf']);tag=base64.b64decode(report['conflict_tag']);assert conf.read_bytes()==candidate+tag,'refuse to overwrite unrelated change';conf.write_bytes(candidate)
  p.api('/jobs/'+job+'/recover',{});p.wait(job,expected='failed',timeout=70);r=receipt(job);assert r['result'].get('restored') and r['state']=='failed';assert conf.read_bytes()==base64.b64decode(report['old_conf']);assert (pathlib.Path('/etc/panel/php-sites/bindings')/(main['id']+'.json')).read_bytes()==base64.b64decode(report['old_binding']);assert_workers(main,'php-8.4.25');assert p.page(main)[0]==200;report['restored']=True;persist()
  old_nginx={f:f.read_bytes() for f in [pathlib.Path('/etc/nginx/nginx.conf'),*pathlib.Path('/etc/panel/sites-enabled').glob('*.conf')]}
  waf=p.api('/software/nginx-waf/install',{'settings':{'profile':'balanced','rate_per_second':20}})['job_id'];p.wait(waf,timeout=45);manifest=pathlib.Path('/etc/panel/security-apps/nginx-waf.json');assert manifest.exists();assert p.page(main)[0]==200;installed_nginx={f:f.read_bytes() for f in old_nginx};report['after_recovery_waf_job']=waf;report['after_recovery_waf_install_succeeded']=True;persist()
  p.wait(p.api('/software/nginx-waf/uninstall',{'settings':{}})['job_id'],timeout=45);assert not manifest.exists()
  restored_includes=[]
  for f,old in old_nginx.items():
   current=f.read_bytes()
   if current!=old:
    assert current==installed_nginx[f],'unrelated configuration changed during QA'
    extra=b'  include /etc/panel/waf/http.d/*.conf;\n' if f.name=='nginx.conf' else b'  include /etc/panel/waf/server.d/*.conf;\n'
    assert current.replace(extra,b'')==old,'change extends beyond QA-installed include';f.write_bytes(old);restored_includes.append(str(f))
  if restored_includes:subprocess.run(['/usr/sbin/nginx','-t'],check=True);subprocess.run(['systemctl','reload','nginx'],check=True)
  report['qa_added_includes_restored']=restored_includes
  sw=next(w for site,w in workers if site['id']==sibling['id']);assert listed(sibling,sw)['invocation_id']==report['sibling_invocation'];report['sibling_unchanged']=True
  for site,w in reversed(workers):opwait(p.api(base(site)+'/'+w['id'],{'confirm_name':w['name']},method='DELETE'))
  for f in files:f.unlink(missing_ok=True)
  for site in reversed(sites):p.wait(p.api('/sites/'+site['id']+'/php',{'release_id':''})['job_id'],timeout=75);p.wait(p.api('/sites/'+site['id'],{'confirm_domain':site['domain']},method='DELETE')['job_id'],timeout=75)
  after=sql('SELECT id,php_version_id,status,settings_json,settings_revision FROM sites ORDER BY id');old={r[0]:r for r in report['before_rows']};assert all(list(r)==old[r[0]] for r in after if r[0] in old);assert all(not f.exists() for f in files);assert not pathlib.Path(report['dropin']).exists();report['existing_rows_unchanged']=True;report['fixture_removed']=True;report['sqlite_integrity']=sql('PRAGMA integrity_check')[0][0];report['ok']=True;persist()
 else:raise SystemExit('unknown mode')
except BaseException:traceback.print_exc();persist();raise
print(json.dumps({'mode':mode,'release':report['release'],'job':report.get('job'),'prepared':report.get('prepared'),'ok':report.get('ok')},ensure_ascii=False),flush=True)
