#!/usr/bin/env python3
"""Crash-window simulation: recovery works with API and executor both stopped."""
from panel_client import PanelClient,ROOT
import json,time,uuid,os
p=PanelClient();state=p.api('/runtimes');current=state['active_nginx'];assert current=='nginx-1.30.4'
sites=p.api('/sites');job=uuid.uuid4().hex;guard={'job_id':job,'old_id':'nginx-system','new_id':current,'state':'pending'}
script="""import os,json,pathlib
v=json.loads(input());active=json.loads(pathlib.Path('/etc/panel/nginx/active.json').read_text());assert active['id']==v['new_id']
p=pathlib.Path('/var/lib/panel-executor/nginx-switches')/(v['job_id']+'.json')
f=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600);os.write(f,json.dumps(v).encode());os.close(f)
"""
p.vm('sudo','python3','-c',script,input=json.dumps(guard))
p.vm('sudo','systemctl','start','panel-nginx-rollback@'+job+'.timer')
start=time.monotonic()
try:
 p.vm('sudo','systemctl','stop','panel','panel-executor');print('Management services stopped; independent rollback timer remains active',flush=True)
 assert p.vm('systemctl','is-active','panel',check=False).stdout.strip()=='inactive'
 for s in sites:assert p.page(s)[0]==(200 if s['status']=='running' else 404)
 deadline=time.monotonic()+65
 while time.monotonic()<deadline:
  result=json.loads(p.vm('sudo','cat','/var/lib/panel-executor/nginx-switches/'+job+'.json').stdout)
  if result['state']=='rolled_back':break
  time.sleep(2)
 else:raise AssertionError('independent recovery deadline exceeded')
 pid=p.vm('systemctl','show','-p','MainPID','--value','nginx').stdout.strip()
 assert p.vm('sudo','readlink','/proc/'+pid+'/exe').stdout.strip()=='/usr/sbin/nginx'
 for s in sites:assert p.page(s)[0]==(200 if s['status']=='running' else 404)
 print('PASS independent timer restored actual Nginx process and all websites',flush=True)
finally:
 p.vm('sudo','systemctl','start','panel-executor','panel')
for _ in range(20):
 try:
  p=PanelClient();break
 except Exception:time.sleep(.5)
assert p.api('/runtimes')['active_nginx']=='nginx-system'
p.wait(p.api('/runtimes/nginx/switch',{'release_id':current})['job_id'],timeout=60)
(ROOT/os.environ.get('PANEL_NGINX_RECOVERY_REPORT','.local/nginx-recovery-acceptance.json')).write_text(json.dumps({'independent_recovery':'passed','management_services':'both stopped during timer','elapsed_seconds':round(time.monotonic()-start,2),'sites_verified':len(sites),'restored_binary':'/usr/sbin/nginx','final_active':current},indent=2));p.close()
