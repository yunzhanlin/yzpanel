#!/usr/bin/env python3
"""Regression for the worker/site safety changes included in the frozen release."""
import json, os, pathlib, time
from panel_client import PanelClient
assert os.environ.get('PANEL_VM')=='panel-compat-ubuntu24','Isolated Ubuntu24 QA required'
root=pathlib.Path(__file__).resolve().parents[1]
state=json.loads((root/os.environ['RELIABILITY_QA_STATE']).read_text())
assert state['passed'] and not state.get('cleaned_up')
p=PanelClient();site=next(s for s in p.api('/sites') if s['id']==state['source']);worker=None;checks=[]
assert site['slug'].startswith('reliability-')
base='/sites/'+site['id']+'/php-workers'
def operation(path,body,method=None):
 value=p.api(path,body,method=method);deadline=time.monotonic()+90
 while value.get('state') in ('queued','running'):
  assert time.monotonic()<deadline,'worker operation deadline'
  time.sleep(.25);value=p.api(base+'/operations/'+value['id']+'/status')
 assert value['state']=='succeeded',value.get('error')
 return value.get('worker')
def current():return next(w for w in p.api(base)['workers'] if w['id']==worker['id'])
try:
 for id in ('file-monitor','website-tamper-proof','enterprise-tamper-proof'):
  assert not next(x for x in p.api('/app-modules/'+id+'/policies',{})['policies'] if x['site_id']==site['id'])['enabled']
 p.wait(p.api('/sites/'+site['id']+'/php',{'release_id':'php-8.4.25'})['job_id'],timeout=120)
 p.api('/sites/'+site['id']+'/files/action',{'action':'create','path':'reliability-worker.php','content':"<?php file_put_contents(__DIR__.'/reliability-worker-proof.txt',PHP_VERSION); while(true){sleep(1);}"})
 worker=operation(base,{'name':'qa-reliability-worker','entry':'reliability-worker.php','arguments':[],'restart_policy':'always','memory_mb':128,'tasks_max':32,'stop_seconds':5})
 assert worker['pid']>0 and worker['observed_release_id']=='php-8.4.25'
 assert p.api('/sites/'+site['id']+'/files/text?path=reliability-worker-proof.txt')['content']=='8.4.25'
 checks.append('real PHP8.4 non-root worker writes exact engine version')
 p.wait(p.api('/sites/'+site['id']+'/disable',{})['job_id'],timeout=90)
 value=current();assert value['pid']==0 and value['enabled'] and value['site_paused']
 p.wait(p.api('/sites/'+site['id']+'/enable',{})['job_id'],timeout=90)
 assert current()['pid']>0
 checks.append('site disable drains and pauses worker; enable restores the enabled worker')
 operation(base+'/'+worker['id']+'/stop',{})
 p.wait(p.api('/sites/'+site['id']+'/disable',{})['job_id'],timeout=90)
 p.wait(p.api('/sites/'+site['id']+'/enable',{})['job_id'],timeout=90)
 value=current();assert value['pid']==0 and not value['enabled']
 checks.append('manual worker stop stays stopped through site disable/enable')
finally:
 if worker:operation(base+'/'+worker['id'],{'confirm_name':worker['name']},'DELETE')
 live=next(s for s in p.api('/sites') if s['id']==site['id'])
 if live['status']=='stopped':p.wait(p.api('/sites/'+site['id']+'/enable',{})['job_id'],timeout=90)
 if live['php_version_id']:p.wait(p.api('/sites/'+site['id']+'/php',{'release_id':''})['job_id'],timeout=120)
 p.close()
(root/'.local/app-worker-transition-functions4.json').write_text(json.dumps({'passed':True,'checks':checks,'worker_removed':True},indent=2)+'\n')
print(json.dumps({'passed':True,'checks':checks}),flush=True)
