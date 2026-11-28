"""Real Linux multi-version PHP extensions, site isolation, tamper guards and retry."""
from panel_client import PanelClient,ROOT
import json,time,copy,os
p=PanelClient();report={'checks':[],'versions':[]};checkpoint=ROOT/os.environ.get('PANEL_PHP_EXTENSIONS_CHECKPOINT','.local/php-extensions-working.json')
executor=os.environ.get('PANEL_EXECUTOR','/opt/panel/bin/panel-executor')
report_path=ROOT/os.environ.get('PANEL_PHP_EXTENSIONS_REPORT','.local/php-extensions-acceptance.json')
options={'extensions':['redis-6.3.0'],'memory_mb':256,'max_execution_seconds':120,'upload_mb':16,'post_mb':32,'timezone':'Asia/Shanghai','display_errors':False,'max_children':3,'max_requests':500}
snippet="echo json_encode(['php'=>PHP_VERSION,'redis'=>phpversion('redis'),'class'=>class_exists('Redis'),'memory'=>ini_get('memory_limit')]);"
def site_now():return p.api('/sites/'+site['id']+'/settings')
def configure(php,mode='files',proxy='',expected='succeeded'):
 current=site_now();target={**current['settings'],'php':php,'mode':mode,'proxy_url':proxy}
 preview=p.api('/sites/'+site['id']+'/settings/preview',{'settings':target,'expected_revision':current['settings_revision']})
 job=p.api('/sites/'+site['id']+'/settings',{'settings':target,'expected_revision':current['settings_revision'],'expected_config_sha':preview['config_sha']})['job_id'];p.wait(job,expected,120);return job

def actual(version,enabled=True):
 code,body=p.page(site,'/extensions.php');assert code==200,(code,body);web=json.loads(body)
 cli=json.loads(p.vm('sudo',executor,'--site-cli',site['id'],'--','-r',snippet).stdout)
 assert web==cli,('FPM/CLI mismatch',web,cli)
 assert web=={'php':version,'redis':'6.3.0' if enabled else False,'class':enabled,'memory':'256M' if enabled else '128M'},web
 return web

def switch(release,expected='succeeded'):
 job=p.api('/sites/'+site['id']+'/php',{'release_id':release})['job_id'];p.wait(job,expected,120);return job

def install(release,interrupt=False):
 rows=p.api('/php/extensions/'+release)
 if rows[0]['status']=='installed':return rows[0]
 assert rows[0]['status']=='not_installed',rows
 job=p.api('/php/extensions/'+release+'/install',{'extension_id':'redis-6.3.0'})['job_id']
 if interrupt:
  deadline=time.monotonic()+120
  while time.monotonic()<deadline:
   j=next(j for j in p.api('/jobs') if j['id']==job)
   if any('以非特权账户' in step['message'] for step in j['steps']):break
   assert j['state'] not in ('failed','succeeded'),j
   time.sleep(.25)
  else:raise AssertionError('compile phase not reached')
  p.vm('sudo','systemctl','kill','--kill-whom=all','--signal=SIGKILL','panel-install@'+job+'.service')
  p.wait(job,'failed',120)
  assert p.api('/php/extensions/'+release)[0]['status']=='not_installed'
  p.api('/jobs/'+job+'/retry',{})
  report['checks'].append('Killed real '+release+' compile service; partial output was not installed; same persistent task retried successfully')
 p.wait(job,timeout=600)
 log=p.api('/jobs/'+job+'/log')['content'];assert log.strip(),'missing build log'
 row=p.api('/php/extensions/'+release)[0];assert row['status']=='installed';return row

try:
 if checkpoint.exists():site=next(s for s in p.api('/sites') if s['id']==json.loads(checkpoint.read_text())['id'])
 else:
  slug='php-extensions-'+str(int(time.time()));p.wait(p.api('/sites',{'name':'PHP 独立扩展验收','slug':slug,'php_version_id':'php-8.4.25'})['job_id']);site=next(s for s in p.api('/sites') if s['slug']==slug);checkpoint.write_text(json.dumps({'id':site['id']}))
 try:p.api('/sites/'+site['id']+'/files/action',{'action':'create','path':'extensions.php','content':"<?php header('Content-Type: application/json'); "+snippet})
 except RuntimeError as e:
  if '存在' not in str(e):raise
 others={s['id']:(s['php_version_id'],s['runtime_instance_id'],s['settings']) for s in p.api('/sites') if s['id']!=site['id']}
 configure(None)
 if site_now()['php_version_id']!='php-8.4.25':switch('php-8.4.25')
 actual('8.4.25',False);report['checks'].append('Installed module remains inactive until explicitly selected for the site; FPM and CLI agree')
 report['versions'].append(install('php-8.4.25'))
 configure(options);actual('8.4.25')
 if p.api('/php/extensions/php-8.5.10')[0]['status']=='not_installed':
  try:p.api('/sites/'+site['id']+'/php',{'release_id':'php-8.5.10'});raise AssertionError('switch accepted missing target extension')
  except RuntimeError as e:assert '安装所选扩展' in str(e),e
  actual('8.4.25');report['checks'].append('Version switch refused before task creation when target lacks the selected extension')
 for release in ['php-8.5.10','php-8.3.33','php-8.2.33']:
  evidence=install(release,interrupt=release=='php-8.2.33');report['versions'].append(evidence)
  switch(release);report['checks'].append({'release':release,'actual':actual(release.removeprefix('php-'))})
 switch('php-8.4.25');actual('8.4.25')
 # Corrupt only the newly built, currently unused acceptance module. Restore exact bytes in finally.
 module='/opt/panel/php-extensions/php-8.3.33/redis/6.3.0/redis.so'
 mutation="""import pathlib,sys,json
x=json.loads(sys.stdin.read());p=pathlib.Path(x['path']);backup=p.with_suffix('.acceptance-backup')
if x['action']=='corrupt':
 assert not backup.exists();backup.write_bytes(p.read_bytes());p.write_bytes(p.read_bytes()+b'extension-acceptance-corruption')
else:
 assert backup.exists();p.write_bytes(backup.read_bytes());backup.unlink()
"""
 def mutate(action):p.vm('sudo','python3','-c',mutation,input=json.dumps({'path':module,'action':action}))
 original=next(x for x in report['versions'] if x['release_id']=='php-8.3.33')['manifest']['module_sha256']
 mutate('corrupt')
 try:
  row=p.api('/php/extensions/php-8.3.33')[0];assert row['status']=='needs_attention' and 'SHA-256' in row['error'],row
  retained=site_now()['runtime_instance_id'];job=switch('php-8.3.33','failed');assert site_now()['runtime_instance_id']==retained;actual('8.4.25')
 finally:mutate('restore')
 row=p.api('/php/extensions/php-8.3.33')[0];assert row['status']=='installed' and row['manifest']['module_sha256']==original
 p.api('/jobs/'+job+'/retry',{});p.wait(job);actual('8.3.33');switch('php-8.4.25')
 report['checks'].append('Corrupt target module is reported and rejected before changing traffic or CLI; exact restoration allows same failed task to succeed')
 # Force actual HTTP failure after the extension candidate starts; old pool and extension remain intact.
 old=site_now()['runtime_instance_id'];configure({**options,'memory_mb':384},'proxy','http://127.0.0.1:18089/','failed');assert site_now()['runtime_instance_id']==old;actual('8.4.25');configure(options)
 report['checks'].append('Unreachable upstream after candidate startup rolls back Nginx, pool, limits and extension selection')
 configure(None);actual('8.4.25',False);configure(options);actual('8.4.25')
 report['checks'].append('Disabling/re-enabling extensions changes only the selected site and its bound CLI')
 assert others=={s['id']:(s['php_version_id'],s['runtime_instance_id'],s['settings']) for s in p.api('/sites') if s['id']!=site['id']}
 report['site']=site_now();report['actual']=actual('8.4.25')
 report_path.write_text(json.dumps(report,ensure_ascii=False,indent=2));print('PASS independent extensions on four PHP versions, FPM/CLI, crash retry, tamper guard and rollback',flush=True)
finally:p.close()
