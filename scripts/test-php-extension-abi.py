"""Corrupt only the ABI metadata of a task-built, unused extension; always restore."""
from panel_client import PanelClient,ROOT
import json,os
p=PanelClient();report_path=ROOT/os.environ.get('PANEL_PHP_EXTENSIONS_REPORT','.local/php-extensions-acceptance.json');report=json.loads(report_path.read_text());site=report['site'];release='php-8.3.33'
mutation="""import pathlib,json,sys
x=json.loads(sys.stdin.read());p=pathlib.Path('/opt/panel/php-extensions/php-8.3.33/redis/6.3.0/.panel-extension.json');b=p.with_suffix('.abi-acceptance-backup')
if x['mode']=='corrupt':
 assert not b.exists();b.write_bytes(p.read_bytes());b.chmod(0o600);m=json.loads(p.read_text());m['abi']['extension_build']='no-debug-non-zts-19990101';p.write_text(json.dumps(m))
else:p.write_bytes(b.read_bytes());b.unlink()
"""
def mutate(mode):p.vm('sudo','python3','-c',mutation,input=json.dumps({'mode':mode}))
def switch(release,expected):
 job=p.api('/sites/'+site['id']+'/php',{'release_id':release})['job_id'];p.wait(job,expected,120);return job
try:
 before=p.api('/sites/'+site['id']+'/settings');assert before['php_version_id']=='php-8.4.25'
 mutate('corrupt')
 try:
  row=p.api('/php/extensions/'+release)[0];assert row['status']=='needs_attention' and 'ABI' in row['error'],row
  job=switch(release,'failed');now=p.api('/sites/'+site['id']+'/settings');assert now['runtime_instance_id']==before['runtime_instance_id']
  code,body=p.page(site,'/extensions.php');assert code==200 and json.loads(body)['php']=='8.4.25'
 finally:mutate('restore')
 assert p.api('/php/extensions/'+release)[0]['status']=='installed';p.api('/jobs/'+job+'/retry',{});p.wait(job);switch('php-8.4.25','succeeded')
 report['checks'].append('Actual ABI metadata mismatch is rejected in inventory and candidate startup; original module restores and same task retry succeeds')
 report_path.write_text(json.dumps(report,ensure_ascii=False,indent=2));print('PASS actual PHP ABI mismatch and restoration',flush=True)
finally:p.close()
