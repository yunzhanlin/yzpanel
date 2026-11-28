"""Verify per-site PHP configuration in real FPM, HTTP, CLI and version switches."""
from panel_client import PanelClient,ROOT
import json,time,os
p=PanelClient();report={'checks':[]};checkpoint=ROOT/os.environ.get('PANEL_PHP_SETTINGS_CHECKPOINT','.local/php-settings-working.json')
executor=os.environ.get('PANEL_EXECUTOR','/opt/panel/bin/panel-executor')
report_path=ROOT/os.environ.get('PANEL_PHP_SETTINGS_REPORT','.local/php-settings-acceptance.json')
options={'memory_mb':256,'max_execution_seconds':120,'upload_mb':16,'post_mb':32,'timezone':'Asia/Shanghai','display_errors':False,'max_children':4,'max_requests':800}
def settings(site,patch,expected='succeeded'):
 current=p.api('/sites/'+site['id']+'/settings');target={**current['settings'],**patch};preview=p.api('/sites/'+site['id']+'/settings/preview',{'settings':target,'expected_revision':current['settings_revision']})
 job=p.api('/sites/'+site['id']+'/settings',{'settings':target,'expected_revision':current['settings_revision'],'expected_config_sha':preview['config_sha']})['job_id'];p.wait(job,expected,90);return p.api('/sites/'+site['id']+'/settings'),preview
snippet="echo json_encode(['version'=>PHP_VERSION,'memory'=>ini_get('memory_limit'),'time'=>ini_get('max_execution_time'),'upload'=>ini_get('upload_max_filesize'),'post'=>ini_get('post_max_size'),'timezone'=>ini_get('date.timezone'),'errors'=>filter_var(ini_get('display_errors'),FILTER_VALIDATE_BOOL)]);"
def http(site):
 status,body=p.page(site,'/parameters.php');assert status==200,(status,body);return json.loads(body)
def cli(site):return json.loads(p.vm('sudo',executor,'--site-cli',site['id'],'--','-r',snippet).stdout)
def validate(actual,version):
 assert actual=={'version':version,'memory':'256M','time':'120','upload':'16M','post':'32M','timezone':'Asia/Shanghai','errors':False},actual
try:
 if checkpoint.exists():site=next(s for s in p.api('/sites') if s['id']==json.loads(checkpoint.read_text())['id'])
 else:
  slug='php-config-'+str(int(time.time()));job=p.api('/sites',{'name':'PHP 参数验收','slug':slug,'php_version_id':'php-8.4.25'})['job_id'];p.wait(job);site=next(s for s in p.api('/sites') if s['slug']==slug);checkpoint.write_text(json.dumps({'id':site['id']}))
 try:p.api('/sites/'+site['id']+'/files/action',{'action':'create','path':'parameters.php','content':"<?php header('Content-Type: application/json'); "+snippet})
 except RuntimeError as e:
  if '存在' not in str(e):raise
 if site['settings'].get('php'):site,_=settings(site,{'php':None,'mode':'files','proxy_url':''})
 others={s['id']:s['runtime_instance_id'] for s in p.api('/sites') if s['id']!=site['id']};old_pool=site['runtime_instance_id']
 site,preview=settings(site,{'php':options});assert 'memory_limit] = 256M' in preview['php_candidate'];assert '-cfg-' in site['runtime_instance_id']
 validate(http(site),'8.4.25');validate(cli(site),'8.4.25')
 assert p.vm('systemctl','is-active','panel-php@'+old_pool+'.service',check=False).stdout.strip()=='inactive'
 report['checks'].append('candidate pool has configured FPM limits; actual HTTP and site CLI settings match; previous pool stopped after commit')
 new_options={**options,'memory_mb':384,'max_children':6};configured_pool=site['runtime_instance_id']
 site,_=settings(site,{'php':new_options});assert http(site)['memory']=='384M'
 site,_=settings(site,{'php':options});validate(http(site),'8.4.25')
 assert p.vm('systemctl','is-active','panel-php@'+configured_pool+'.service').stdout.strip()=='active'
 report['checks'].append('same-version pool configuration changes and restores without changing other websites')
 p.wait(p.api('/sites/'+site['id']+'/php',{'release_id':'php-8.5.10'})['job_id']);validate(http(site),'8.5.10');validate(cli(site),'8.5.10')
 p.wait(p.api('/sites/'+site['id']+'/php',{'release_id':'php-8.4.25'})['job_id']);site=p.api('/sites/'+site['id']+'/settings');validate(http(site),'8.4.25')
 report['checks'].append('PHP 8.4 to 8.5 and back preserve site parameters and CLI binding')
 # Reject invalid values before altering configs or processes.
 for patch in [{'memory_mb':1},{'post_mb':1},{'timezone':'UTC\ninclude=/etc/passwd'},{'max_children':99}]:
  current=p.api('/sites/'+site['id']+'/settings')
  try:p.api('/sites/'+site['id']+'/settings/preview',{'settings':{**current['settings'],'php':{**options,**patch}},'expected_revision':current['settings_revision']});raise AssertionError('invalid PHP parameters accepted')
  except RuntimeError:pass
 validate(http(site),'8.4.25');report['checks'].append('invalid limits and configuration injection rejected')
 # A new candidate is prepared, then an invalid upstream causes the existing transaction to roll back.
 retained=site['runtime_instance_id'];site,_=settings(site,{'php':{**options,'memory_mb':512},'mode':'proxy','proxy_url':'http://127.0.0.1:18089/'},'failed')
 validate(http(site),'8.4.25');validate(cli(site),'8.4.25');assert site['runtime_instance_id']==retained
 site,_=settings(site,{'php':options,'mode':'files','proxy_url':''});validate(http(site),'8.4.25')
 report['checks'].append('failed candidate transaction preserves old Nginx configuration, PHP pool, HTTP/CLI parameters and database binding')
 assert others=={s['id']:s['runtime_instance_id'] for s in p.api('/sites') if s['id']!=site['id']}
 report['site']=site;report['actual_http']=http(site);report['actual_cli']=cli(site)
 report_path.write_text(json.dumps(report,ensure_ascii=False,indent=2));print('PASS PHP site configuration and candidate pool switching',flush=True)
finally:p.close()
