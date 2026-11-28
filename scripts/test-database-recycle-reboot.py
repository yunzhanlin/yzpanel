"""Reboot with both database versions and dependent accounts recycled, then restore in order."""
from acme_acceptance import ACMEAcceptance,ROOT
from account_acceptance import AccountAcceptance
from panel_client import DEV
import json,os,subprocess,hashlib
c=ACMEAcceptance();p=c.p;accounts=AccountAcceptance();private={};restored=[]
def db(id):return next(d for d in p.api('/databases')['databases'] if d['id']==id)
def change(d,action):
 job=p.api('/databases/items/'+d['id']+'/'+action,{'revision':d['revision'],'confirm_name':d['name']})['job_id'];p.wait(job,timeout=90);return db(d['id']),job
def forbidden(endpoint,body=None):
 try:p.api(endpoint,body or {});raise AssertionError('recycled resource action accepted')
 except RuntimeError as e:assert '409' in str(e)
def backup_bytes(backup):
 with p.http.open(p.base+'/api/databases/backups/'+backup['id']+'/download',timeout=30) as r:raw=r.read()
 assert len(raw)==backup['bytes'] and hashlib.sha256(raw).hexdigest()==backup['sha256']
 return hashlib.sha256(raw).hexdigest()
try:
 fixtures=json.loads((ROOT/'.local/database-recycle-acceptance.json').read_text())['results']
 for f in fixtures:
  d=db(f['database']['id']);a=accounts.account(f['account_id'])
  if d['status']=='quarantined':d,_=change(d,'recover')
  if a['status']=='quarantined':a,_=accounts.change(a,'restore')
  private[d['id']]={'database':p.api('/databases/items/'+d['id']+'/credentials',{}),'account':accounts.credentials(a['id'])}
  a,_=accounts.change(a,'quarantine');d,_=change(d,'quarantine');backup_bytes(f['backup'])
  forbidden('/databases/items/'+d['id']+'/credentials');forbidden('/databases/accounts/'+a['id']+'/credentials')
 before=json.loads(p.vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py').stdout)
 pending=p.vm('sudo','python3','-',input="import sqlite3\ns=sqlite3.connect('/var/lib/panel/panel.db')\nfor t in ['jobs','runtime_jobs','mysql_jobs','acme_orders']:\n assert s.execute('SELECT count(*) FROM '+t+\" WHERE state IN ('queued','running','needs_attention')\").fetchone()[0]==0,t\n");assert pending.returncode==0
 sid=json.loads((ROOT/'.local/acme-working.json').read_text())['site'];c.verify(c.site(sid))
 https_before=json.loads(p.vm('sudo','python3','/workspace/scripts/check-https.py').stdout);standard_before=json.loads(p.vm('sudo','python3','/workspace/scripts/check-standard-ingress.py').stdout)
 (ROOT/'.local/m11-database-recycle-before-reboot-state.json').write_text(json.dumps(before,sort_keys=True))
 print('Recycled databases/accounts and full resource snapshot saved; rebooting dedicated VM',flush=True)
 env={**os.environ,'LIMA_HOME':str(DEV/'lima')};ctl=str(DEV/'tools/lima/bin/limactl')
 for args in [['stop','panel-dev'],['start','--tty=false','panel-dev']]:subprocess.run([ctl]+args,check=True,env=env,capture_output=True,text=True,timeout=90)
 subprocess.run(['python3',str(ROOT/'scripts/wait-ready.py')],check=True,timeout=65)
 after=json.loads(p.vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py').stdout);(ROOT/'.local/m11-database-recycle-after-reboot-state.json').write_text(json.dumps(after,sort_keys=True));assert before==after,'resource state changed after reboot'
 https_after=json.loads(p.vm('sudo','python3','/workspace/scripts/check-https.py').stdout);assert https_before==https_after
 standard_after=json.loads(p.vm('sudo','python3','/workspace/scripts/check-standard-ingress.py').stdout);assert standard_before==standard_after
 certificate=c.verify(c.site(sid));c.remember_ca()
 for f in fixtures:
  d=db(f['database']['id']);a=accounts.account(f['account_id']);saved=private[d['id']]
  assert d['status']=='quarantined' and a['status']=='quarantined'
  forbidden('/databases/items/'+d['id']+'/credentials');forbidden('/databases/accounts/'+a['id']+'/credentials');forbidden('/databases/accounts/'+a['id']+'/restore',{'revision':a['revision'],'confirm_name':a['name']})
  assert accounts.probe(d,d['name'],'SELECT 1;\n',credential=saved['database'])['error_code']==3118
  assert accounts.probe(a,d['name'],'SELECT 1;\n',credential=saved['account'])['error_code']==3118
  backup_sha=backup_bytes(f['backup'])
  d,db_job=change(d,'recover');credential=p.api('/databases/items/'+d['id']+'/credentials',{});assert credential['password']==saved['database']['password']
  result=accounts.probe(d,d['name'],'SELECT COUNT(*) FROM notes; CALL note_count(); SELECT COUNT(*) FROM note_view;\n',credential=credential);assert result['rc']==0 and result['output']=='2\n2\n2',result
  assert accounts.account(a['id'])['status']=='quarantined'
  a,account_job=accounts.change(a,'restore');credential=accounts.credentials(a['id']);assert credential['password']==saved['account']['password'] and credential['enabled']==saved['account']['enabled']
  assert accounts.probe(a,d['name'],'SELECT COUNT(*) FROM notes;\n',credential=credential)['output']=='2'
  restored.append({'version':f['version'],'database_id':d['id'],'account_id':a['id'],'database_job':db_job,'account_job':account_job,'backup_sha256':backup_sha,'original_data_view_routine_password_verified':True})
 for unit in ['panel','panel-executor','panel-pebble','panel-pebble-dns','nginx']:assert p.vm('systemctl','is-active',unit).stdout.strip()=='active'
 report={'resource_snapshots_match':True,'recycled_databases_during_reboot':len(fixtures),'recycled_accounts_during_reboot':len(fixtures),'restored_after_reboot':restored,'sites':len(after['sites']),'php_bindings':len(after['php_services']),'mysql_instances':len(after['mysql_servers']),'mysql_databases':len(after['mysql_databases']),'mysql_accounts':len(after['mysql_accounts']),'mysql_lifecycle_records':len(after['mysql_database_lifecycle']),'mysql_metadata_files':len(after['mysql_metadata_files']),'certificates':after['certificates']['rows'],'standard_ingress':standard_after,'https':https_after,'served_certificate':certificate,'public_ca':False}
 (ROOT/'.local/database-recycle-reboot-acceptance.json').write_text(json.dumps(report,ensure_ascii=False,indent=2));print('PASS reboot preserves recycled databases, data checksums, credentials, account ordering, backups and all prior resources; restored afterward',flush=True)
finally:accounts.close();c.close()
