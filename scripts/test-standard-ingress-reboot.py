"""Reboot only the dedicated VM; retain real HTTPS, website ingress and ACME schedules."""
from acme_acceptance import ACMEAcceptance,ROOT
from panel_client import DEV
import json,os,subprocess
c=ACMEAcceptance();p=c.p
try:
 pending=p.vm('sudo','python3','-',input="import sqlite3\ns=sqlite3.connect('/var/lib/panel/panel.db')\nfor t in ['jobs','runtime_jobs','mysql_jobs','acme_orders']:\n assert s.execute('SELECT count(*) FROM '+t+\" WHERE state IN ('queued','running','needs_attention')\").fetchone()[0]==0,t\n");assert pending.returncode==0
 state=json.loads((ROOT/'.local/acme-working.json').read_text());sid=state['site'];c.verify(c.site(sid))
 before=json.loads(p.vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py').stdout)
 (ROOT/'.local/m10-before-reboot-state.json').write_text(json.dumps(before,sort_keys=True))
 https_before=json.loads(p.vm('sudo','python3','/workspace/scripts/check-https.py').stdout)
 standard_before=json.loads(p.vm('sudo','python3','/workspace/scripts/check-standard-ingress.py').stdout)
 env={**os.environ,'LIMA_HOME':str(DEV/'lima')};ctl=str(DEV/'tools/lima/bin/limactl')
 print('ACME, certificate and resource snapshots saved; rebooting dedicated VM',flush=True)
 for args in [['stop','panel-dev'],['start','--tty=false','panel-dev']]:subprocess.run([ctl]+args,check=True,env=env,capture_output=True,text=True,timeout=90)
 subprocess.run(['python3',str(ROOT/'scripts/wait-ready.py')],check=True,timeout=65)
 after=json.loads(p.vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py').stdout)
 (ROOT/'.local/m10-after-reboot-state.json').write_text(json.dumps(after,sort_keys=True))
 assert before==after,'resource state changed after reboot'
 https_after=json.loads(p.vm('sudo','python3','/workspace/scripts/check-https.py').stdout);assert https_before==https_after
 standard_after=json.loads(p.vm('sudo','python3','/workspace/scripts/check-standard-ingress.py').stdout);assert standard_before==standard_after
 certificate=c.verify(c.site(sid));c.remember_ca()
 for unit in ['panel','panel-executor','panel-pebble','panel-pebble-dns','nginx']:assert p.vm('systemctl','is-active',unit).stdout.strip()=='active'
 report={'resource_snapshots_match':True,'standard_ingress':standard_after,'listeners':after['ingress_listeners'],'https':https_after,'acme':after['acme'],'sites':len(after['sites']),'php_bindings':len(after['php_services']),'mysql_instances':len(after['mysql_servers']),'certificates':after['certificates']['rows'],'served_certificate':certificate,'public_ca':False}
 (ROOT/'.local/standard-ingress-reboot-acceptance.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
 print('PASS actual VM reboot preserves standard IPv4/IPv6 ingress, ACME rules, TLS, sites and databases',flush=True)
finally:c.close()
