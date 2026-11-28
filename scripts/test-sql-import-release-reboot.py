"""Reboot with durable cleanup intentions on both sides of unlink, then resume safely."""
from acme_acceptance import ACMEAcceptance,ROOT
from panel_client import DEV
import json,os,subprocess,hashlib
c=ACMEAcceptance();p=c.p;pending=[];fault=None

def snapshot():return json.loads(p.vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py').stdout)
def check_db(v):
 sql='SELECT COUNT(*) FROM `'+v['name']+'`.notes; CALL `'+v['name']+'`.note_count(); SELECT COUNT(*) FROM `'+v['name']+'`.note_view;\n'
 r=p.vm('sudo','/opt/panel/bin/panel-executor','--database-cli',v['server_id'],'--','--batch','--skip-column-names',input=sql,check=False)
 assert r.returncode==0,'SQL fixture query failed'
 return r.stdout.strip()
try:
 fixtures=json.loads((ROOT/'.local/sql-import-acceptance.json').read_text())['results']
 for i,f in enumerate(fixtures):
  v=p.api('/databases/imports/'+f['import_id']);assert v['state']=='succeeded'
  sql='/var/lib/panel-executor/mysql-imports/'+v['id']+'.sql';fault=sql
  p.vm('sudo','chattr','+i',sql)
  try:
   try:p.api('/databases/imports/'+v['id']+'/release',{'confirm_name':v['name']});raise AssertionError('immutable SQL removed')
   except RuntimeError as e:assert '409' in str(e)
  finally:p.vm('sudo','chattr','-i',sql);fault=None
  marker=json.loads(p.vm('sudo','cat','/var/lib/panel-executor/mysql-imports/'+v['id']+'.release.json').stdout);assert not marker['completed'] and marker['import']['job_id']==v['job_id']
  if i:
   # Dedicated fixture only: reproduce process death after unlink but before final publication.
   p.vm('sudo','python3','-',input="import pathlib,json,os\nassert pathlib.Path('/etc/panel-development-vm').exists()\nb=pathlib.Path('/var/lib/panel-executor/mysql-imports')\nid="+repr(v['id'])+"\nm=json.loads((b/(id+'.release.json')).read_text())\nassert not m['completed'] and m['import']['id']==id\np=b/(id+'.sql');assert p.is_file() and not p.is_symlink() and p.stat().st_nlink==1\np.unlink()\nf=os.open(b,os.O_RDONLY);os.fsync(f);os.close(f)\n")
  pending.append({'import':v,'phase':'after-unlink' if i else 'before-unlink','database_id':f['database_id']})
 # Preserve actual content snapshots instead of assuming fixture rows remained unchanged after account tests.
 before=snapshot()
 p.vm('sudo','python3','-',input="import sqlite3\ns=sqlite3.connect('/var/lib/panel/panel.db')\nfor t in ['jobs','runtime_jobs','mysql_jobs','acme_orders']:\n assert s.execute('SELECT count(*) FROM '+t+\" WHERE state IN ('queued','running','needs_attention')\").fetchone()[0]==0,t\n")
 sid=json.loads((ROOT/'.local/acme-working.json').read_text())['site'];c.verify(c.site(sid))
 https_before=json.loads(p.vm('sudo','python3','/workspace/scripts/check-https.py').stdout);standard_before=json.loads(p.vm('sudo','python3','/workspace/scripts/check-standard-ingress.py').stdout)
 (ROOT/'.local/m11-sql-release-before-reboot-state.json').write_text(json.dumps(before,sort_keys=True))
 (ROOT/'.local/sql-import-release-reboot-working.json').write_text(json.dumps({'pending':pending},ensure_ascii=False,indent=2))
 print('Cleanup intent before/after unlink and all resources saved; rebooting dedicated VM',flush=True)
 env={**os.environ,'LIMA_HOME':str(DEV/'lima')};ctl=str(DEV/'tools/lima/bin/limactl')
 for args in [['stop','panel-dev'],['start','--tty=false','panel-dev']]:subprocess.run([ctl]+args,check=True,env=env,capture_output=True,text=True,timeout=90)
 subprocess.run(['python3',str(ROOT/'scripts/wait-ready.py')],check=True,timeout=65)
 after=snapshot();(ROOT/'.local/m11-sql-release-after-reboot-state.json').write_text(json.dumps(after,sort_keys=True));assert before==after,'resource state changed after reboot'
 https_after=json.loads(p.vm('sudo','python3','/workspace/scripts/check-https.py').stdout);assert https_before==https_after
 standard_after=json.loads(p.vm('sudo','python3','/workspace/scripts/check-standard-ingress.py').stdout);assert standard_before==standard_after
 certificate=c.verify(c.site(sid));c.remember_ca()
 for sample in pending:
  v=sample['import'];out=p.api('/databases/imports/'+v['id']+'/release',{'confirm_name':v['name']});assert out['completed'];assert p.api('/databases/imports/'+v['id'])['state']=='released'
  replay=p.vm('sudo','env','PANEL_RELEASED_IMPORT_JOB='+v['job_id'],'/workspace/.build/executor-linux.test','-test.run','^TestReleasedImportActualReplay$','-test.v');assert 'PASS' in replay.stdout
  sample['completed_after_reboot']=out
 final=snapshot()
 for key in before:
  if key not in ['mysql_imports','mysql_import_files']:assert final[key]==before[key],key+' changed during resumed cleanup'
 completed=json.loads((ROOT/'.local/sql-import-release-acceptance.json').read_text());browser=json.loads((ROOT/'.local/sql-import-release-browser.json').read_text())
 ids=[x['import']['id'] for x in completed['samples']]+[completed['large']['import']['id']]+[x['import_id'] for x in browser['reports']]+[x['import']['id'] for x in pending]
 for id in ids:
  assert p.api('/databases/imports/'+id)['state']=='released';assert id+'.sql' not in final['mysql_import_files'];assert id+'.release.json' in final['mysql_import_files']
 report={'resource_snapshots_match':True,'resumed_cleanups':pending,'verified_released_ids':ids,'completed_source_files_absent':True,'all_database_data_and_private_files_preserved':True,'sites':len(after['sites']),'php_bindings':len(after['php_services']),'mysql_instances':len(after['mysql_servers']),'mysql_databases':len(after['mysql_databases']),'mysql_accounts':len(after['mysql_accounts']),'mysql_imports':len(after['mysql_imports']),'mysql_import_files':len(after['mysql_import_files']),'mysql_metadata_files':len(after['mysql_metadata_files']),'certificates':after['certificates']['rows'],'https':https_after,'standard_ingress':standard_after,'served_certificate':certificate,'public_ca':False}
 (ROOT/'.local/sql-import-release-reboot-acceptance.json').write_text(json.dumps(report,ensure_ascii=False,indent=2));print('PASS reboot preserves released sources and resumes both interrupted phases; all database data and other resources unchanged',flush=True)
finally:
 if fault:p.vm('sudo','chattr','-i',fault,check=False)
 c.close()
