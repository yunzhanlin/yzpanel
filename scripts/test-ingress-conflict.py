"""Foreign listener preflight must reject deployment before touching running panel services."""
from panel_client import PanelClient,ROOT
import json,time
p=PanelClient()
def snapshot():return json.loads(p.vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py').stdout)
def pids():return p.vm('systemctl','show','panel','panel-executor','--property=MainPID','--value').stdout
try:
 assert not [j for j in p.api('/jobs') if j['state'] in ('queued','running','needs_attention')]
 before=snapshot();processes=pids();cfg=p.vm('sudo','sha256sum','/etc/nginx/nginx.conf','/opt/panel/bin/panel','/opt/panel/bin/panel-executor').stdout
 print('Briefly stopping only development Nginx to inject port-80 conflict; panel API stays running',flush=True)
 try:
  p.vm('sudo','systemctl','stop','nginx')
  p.vm('sudo','systemd-run','--unit=panel-ingress-conflict','--property=RuntimeMaxSec=30','--property=User=www-data','--property=AmbientCapabilities=CAP_NET_BIND_SERVICE','/usr/bin/python3','/workspace/scripts/fixture-ingress-conflict.py')
  for _ in range(30):
   if ':80 ' in p.vm('ss','-H','-ltn','( sport = :80 )').stdout:break
   time.sleep(.1)
  else:raise AssertionError('test listener not running')
  rejected=p.vm('sudo','/bin/bash','/workspace/dev/provision-app.sh',check=False)
  assert rejected.returncode!=0 and '已被其他程序占用' in rejected.stderr,(rejected.returncode,rejected.stderr)
  assert pids()==processes
  assert p.vm('sudo','sha256sum','/etc/nginx/nginx.conf','/opt/panel/bin/panel','/opt/panel/bin/panel-executor').stdout==cfg
  assert p.api('/health')['status']=='ok'
 finally:
  p.vm('sudo','systemctl','stop','panel-ingress-conflict',check=False)
  p.vm('sudo','systemctl','start','nginx')
 after=snapshot();assert before==after
 standard=json.loads(p.vm('sudo','python3','/workspace/scripts/check-standard-ingress.py').stdout)
 report={'foreign_port_rejected':True,'panel_processes_unchanged':True,'binaries_and_config_unchanged':True,'resource_snapshots_match':True,'standard_ingress_restored':True,'sites':standard['sites_checked']}
 (ROOT/'.local/ingress-conflict-acceptance.json').write_text(json.dumps(report,indent=2));print('PASS occupied standard port rejected before deployment; original Nginx, panel processes and resource state restored',flush=True)
finally:p.close()
