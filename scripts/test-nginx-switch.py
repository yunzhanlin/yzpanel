#!/usr/bin/env python3
from panel_client import PanelClient,ROOT
import json,os
p=PanelClient();sites=p.api('/sites');report=[]
report_path=ROOT/os.environ.get('PANEL_NGINX_SWITCH_REPORT','.local/nginx-switch-acceptance.json')
for target in ['nginx-1.30.4','nginx-1.31.5','nginx-system','nginx-1.30.4']:
 j=p.wait(p.api('/runtimes/nginx/switch',{'release_id':target})['job_id'],timeout=80)
 state=p.api('/runtimes');assert state['active_nginx']==target
 selected=next(r for r in state['installed'] if r['id']==target)
 pid=p.vm('systemctl','show','-p','MainPID','--value','nginx').stdout.strip()
 actual=p.vm('sudo','readlink','/proc/'+pid+'/exe').stdout.strip();assert actual==selected['binary'],(actual,selected)
 for s in sites:
  code,body=p.page(s);assert code==(200 if s['status']=='running' else 404)
  if s['php_version_id'] and s['name'].endswith('验收'):assert 'data-php-runtime="'+s['php_version_id'][4:]+'"' in body
 report.append({'target':target,'actual_binary':actual,'sites_verified':len(sites),'job_id':j['id']});print('PASS actual Nginx entry and all sites:',target,flush=True)
report_path.write_text(json.dumps(report,indent=2));p.close()
