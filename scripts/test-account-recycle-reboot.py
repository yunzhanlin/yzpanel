"""Reboot only the dedicated VM; verify recycled accounts remain locked and recover with original credentials."""
from acme_acceptance import ACMEAcceptance,ROOT
from panel_client import DEV
from account_acceptance import AccountAcceptance
import hashlib,time
import json,os,subprocess
c=ACMEAcceptance();p=c.p;accounts=AccountAcceptance();credential_checks=[];retired_credentials={};restore_jobs=[]
try:
 # Preserve at least one disabled identity per version through a real reboot.
 checkpoint=ROOT/'.local/database-accounts-reboot-working.json'
 saved=json.loads(checkpoint.read_text()) if checkpoint.exists() else {}
 for fixture in json.loads((ROOT/'.local/database-accounts-acceptance.json').read_text())['results']:
  version=fixture['version'];original=accounts.account(fixture['account']['id'])
  if version not in saved:
   name='重启停用账号 '+version+' '+str(int(time.time()))
   job=p.api('/databases/accounts',{'server_id':original['server_id'],'name':name,'role':'readonly','database_ids':original['database_ids']})['job_id'];p.wait(job,timeout=90)
   a=next(a for a in p.api('/databases/accounts') if a['name']==name);saved[version]=a['id'];checkpoint.write_text(json.dumps(saved,indent=2))
  a=accounts.account(saved[version])
  if a['enabled']:a,_=accounts.change(a,'disable')
 for fixture in json.loads((ROOT/'.local/account-recycle-acceptance.json').read_text())['results']:
  a=accounts.account(fixture['account']['id'])
  if a['status']=='quarantined':a,_=accounts.change(a,'restore')
  retired_credentials[a['id']]=accounts.credentials(a['id'])
  a,_=accounts.change(a,'quarantine')
 for a in p.api('/databases/accounts'):
  assert a['status'] in ['ready','quarantined'],a['id']
  if a['status']=='quarantined':
   credential=retired_credentials[a['id']]
   try:accounts.credentials(a['id']);raise AssertionError('recycled credentials exposed')
   except RuntimeError as e:assert '409' in str(e)
  else:credential=accounts.credentials(a['id'])
  credential_checks.append({'id':a['id'],'enabled':a['enabled'] and a['status']!='quarantined','status':a['status'],'sha256':hashlib.sha256(json.dumps(credential,sort_keys=True).encode()).hexdigest()})
 pending=p.vm('sudo','python3','-',input="import sqlite3\ns=sqlite3.connect('/var/lib/panel/panel.db')\nfor t in ['jobs','runtime_jobs','mysql_jobs','acme_orders']:\n assert s.execute('SELECT count(*) FROM '+t+\" WHERE state IN ('queued','running','needs_attention')\").fetchone()[0]==0,t\n");assert pending.returncode==0
 state=json.loads((ROOT/'.local/acme-working.json').read_text());sid=state['site'];c.verify(c.site(sid))
 before=json.loads(p.vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py').stdout)
 (ROOT/'.local/m11-account-recycle-before-reboot-state.json').write_text(json.dumps(before,sort_keys=True))
 https_before=json.loads(p.vm('sudo','python3','/workspace/scripts/check-https.py').stdout)
 standard_before=json.loads(p.vm('sudo','python3','/workspace/scripts/check-standard-ingress.py').stdout)
 env={**os.environ,'LIMA_HOME':str(DEV/'lima')};ctl=str(DEV/'tools/lima/bin/limactl')
 print('ACME, certificate and resource snapshots saved; rebooting dedicated VM',flush=True)
 for args in [['stop','panel-dev'],['start','--tty=false','panel-dev']]:subprocess.run([ctl]+args,check=True,env=env,capture_output=True,text=True,timeout=90)
 subprocess.run(['python3',str(ROOT/'scripts/wait-ready.py')],check=True,timeout=65)
 after=json.loads(p.vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py').stdout)
 (ROOT/'.local/m11-account-recycle-after-reboot-state.json').write_text(json.dumps(after,sort_keys=True))
 assert before==after,'resource state changed after reboot'
 https_after=json.loads(p.vm('sudo','python3','/workspace/scripts/check-https.py').stdout);assert https_before==https_after
 standard_after=json.loads(p.vm('sudo','python3','/workspace/scripts/check-standard-ingress.py').stdout);assert standard_before==standard_after
 certificate=c.verify(c.site(sid));c.remember_ca()
 dbs={d['id']:d for d in p.api('/databases')['databases']}
 for check in credential_checks:
  a=accounts.account(check['id'])
  assert a['status']==check['status']
  if check['status']=='quarantined':
   credential=retired_credentials[a['id']]
   try:accounts.credentials(a['id']);raise AssertionError('recycled credentials exposed after reboot')
   except RuntimeError as e:assert '409' in str(e)
  else:credential=accounts.credentials(a['id'])
  if check['status']!='quarantined':assert hashlib.sha256(json.dumps(credential,sort_keys=True).encode()).hexdigest()==check['sha256'],a['id']
  # Recycled accounts deny API credential reads; private files and authentication
  # state are independently compared by the full root snapshot above.
  result=accounts.probe(a,dbs[a['database_ids'][0]]['name'],'SELECT 1;\n',credential=credential)
  if check['enabled']:assert result['rc']==0 and result['output']=='1',result
  else:assert result['error_code']==3118,result
 for aid,old_credential in retired_credentials.items():
  a,job=accounts.change(accounts.account(aid),'restore');restore_jobs.append(job)
  credential=accounts.credentials(aid);assert credential['password']==old_credential['password'] and credential['enabled']==old_credential['enabled']
  result=accounts.probe(a,dbs[a['database_ids'][0]]['name'],'SELECT 1;\n',credential=credential)
  if credential['enabled']:assert result['rc']==0 and result['output']=='1'
  else:assert result['error_code']==3118
 for unit in ['panel','panel-executor','panel-pebble','panel-pebble-dns','nginx']:assert p.vm('systemctl','is-active',unit).stdout.strip()=='active'
 report={'resource_snapshots_match':True,'standard_ingress':standard_after,'listeners':after['ingress_listeners'],'https':https_after,'acme':after['acme'],'sites':len(after['sites']),'php_bindings':len(after['php_services']),'mysql_instances':len(after['mysql_servers']),'certificates':after['certificates']['rows'],'served_certificate':certificate,'public_ca':False,'mysql_databases':len(after['mysql_databases']),'sql_imports':len(after.get('mysql_imports',[])),'sql_import_files':len(after.get('mysql_import_files',{})),'mysql_metadata_files':len(after.get('mysql_metadata_files',{})),'mysql_accounts':len(after['mysql_accounts']),'account_grants_match':True,'account_credentials_and_login':credential_checks,'recycled_accounts':len(retired_credentials),'restored_after_reboot_jobs':restore_jobs,'original_password_and_state_restored':True}
 (ROOT/'.local/account-recycle-reboot-acceptance.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
 print('PASS actual VM reboot preserves recycled account zero grants, locked authentication and original-credential restoration; other resources unchanged',flush=True)
finally:accounts.close();c.close()
