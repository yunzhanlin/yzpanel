"""Reboot the dedicated VM and compare certificates, site resources and database checksums."""
from panel_client import PanelClient,ROOT,DEV
import json,os,subprocess
p=PanelClient()
try:
 assert not [j for j in p.api('/jobs') if j['state'] in ('queued','running','needs_attention')]
 before=json.loads(p.vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py').stdout)
 (ROOT/'.local/m8-before-reboot-state.json').write_text(json.dumps(before,sort_keys=True))
 https_before=json.loads(p.vm('sudo','python3','/workspace/scripts/check-https.py').stdout);assert len(https_before)>=3
 env={**os.environ,'LIMA_HOME':str(DEV/'lima')};ctl=str(DEV/'tools/lima/bin/limactl')
 print('Certificate and resource snapshots saved; rebooting dedicated VM',flush=True)
 for args in [['stop','panel-dev'],['start','--tty=false','panel-dev']]:subprocess.run([ctl]+args,check=True,env=env,capture_output=True,text=True,timeout=90)
 subprocess.run(['python3',str(ROOT/'scripts/wait-ready.py')],check=True,timeout=65)
 after=json.loads(p.vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py').stdout)
 (ROOT/'.local/m8-after-reboot-state.json').write_text(json.dumps(after,sort_keys=True));assert before==after,'Resource state changed after reboot'
 https_after=json.loads(p.vm('sudo','python3','/workspace/scripts/check-https.py').stdout);assert https_before==https_after
 report={'resource_snapshots_match':True,'https':https_after,'sites':len(after['sites']),'php_bindings':len(after['php_services']),'mysql_instances':len(after['mysql_servers']),'certificates':after['certificates']['rows']}
 (ROOT/'.local/certificates-reboot-acceptance.json').write_text(json.dumps(report,indent=2))
 print('PASS actual VM reboot preserves encrypted certificate records, private root files, served fingerprints, sites, PHP and MySQL',flush=True)
finally:p.close()
