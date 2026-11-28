"""Force-stop the dedicated VM with partial SQL, then verify boot recovery."""
from overwrite_acceptance import OverwriteAcceptance,ROOT
from panel_client import DEV
from acme_acceptance import ACMEAcceptance
import json,time,os,subprocess,sys
if len(sys.argv)!=2 or sys.argv[1] not in ['8.0.46','8.4.11']:
 raise SystemExit('Pass one version: 8.0.46 or 8.4.11. The database worker is serial; run the two reboot cases sequentially.')
version=sys.argv[1];prefix='database-overwrite-reboot-'+version
c=OverwriteAcceptance();p=c.p;pending=[];credentials={};suspended=[];powered_off=False
def snapshot():return json.loads(p.vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py').stdout)
def save(): (ROOT/('.local/'+prefix+'-working.json')).write_text(json.dumps({'pending':pending},ensure_ascii=False,indent=2))
try:
 p.vm('sudo','python3','-',input="import sqlite3,pathlib\nassert pathlib.Path('/etc/panel-development-vm').exists()\ns=sqlite3.connect('/var/lib/panel/panel.db')\nfor t in ['jobs','runtime_jobs','mysql_jobs','acme_orders']:\n assert s.execute('SELECT count(*) FROM '+t+\" WHERE state IN ('queued','running','needs_attention')\").fetchone()[0]==0,t\n")
 before=snapshot();(ROOT/('.local/'+prefix+'-before-state.json')).write_text(json.dumps(before,sort_keys=True))
 https=json.loads(p.vm('sudo','python3','/workspace/scripts/check-https.py').stdout)
 standard=json.loads(p.vm('sudo','python3','/workspace/scripts/check-standard-ingress.py').stdout)
 boot_id=p.vm('cat','/proc/sys/kernel/random/boot_id').stdout.strip()
 for f in json.loads((ROOT/'.local/database-overwrite-browser.json').read_text())['reports']:
  if f['version']!=version:continue
  d=c.database(f['database']['id']);credential=c.credentials(d);credentials[d['id']]=credential
  expected=c.probe(d,f['version'],credential,'SELECT id,body FROM ui_replacement ORDER BY id;\n');assert expected['rc']==0 and expected['output'].startswith('1\t') and '2\t' in expected['output']
  upload=c.upload(d,'CREATE TABLE boot_partial(id INT PRIMARY KEY); INSERT INTO boot_partial VALUES(1); SELECT SLEEP(180); INSERT INTO boot_partial VALUES(2);\n')
  job=c.start(upload);sample={'version':f['version'],'database':d,'import':upload,'expected_data':expected};pending.append(sample);save();j=c.phase(job,'importing')
  deadline=time.monotonic()+10
  while time.monotonic()<deadline:
   r=p.vm('sudo','/opt/panel/bin/panel-executor','--database-cli',d['server_id'],'--','--batch','--skip-column-names',input='SELECT COUNT(*) FROM `'+d['name']+'`.boot_partial;\n',check=False)
   if r.returncode==0 and r.stdout.strip()=='1':break
   time.sleep(.1)
  else:raise AssertionError('partial database row not observed')
  assert c.probe(d,f['version'],credential,'SELECT 1;\n')['rc']!=0
  p.vm('sudo','systemctl','kill','--kill-whom=all','--signal=SIGSTOP','panel-mysql-job@'+job+'.service');suspended.append(job)
  sample['backup']=j['backup'];sample['phase_before_power_off']='importing';sample['partial_row_observed']=True;save()
 assert len(pending)==1
 print(version,'contains partial SQL with application access isolated; force-stopping only panel-dev VM',flush=True)
 ctl=str(DEV/'tools/lima/bin/limactl');env={**os.environ,'LIMA_HOME':str(DEV/'lima')}
 subprocess.run([ctl,'stop','--force','panel-dev'],capture_output=True,text=True,check=True,env=env,timeout=60);powered_off=True;suspended=[]
 subprocess.run([ctl,'start','--tty=false','panel-dev'],capture_output=True,text=True,check=True,env=env,timeout=90);powered_off=False
 subprocess.run(['python3',str(ROOT/'scripts/wait-ready.py')],check=True,timeout=65)
 after_boot=p.vm('cat','/proc/sys/kernel/random/boot_id').stdout.strip();assert after_boot!=boot_id
 for f in pending:
  d=f['database'];job=f['import']['job_id'];p.wait(job,'failed',timeout=90);current=c.ready(d,timeout=120)
  assert current==d,(d,current)
  assert c.journal(job)['phase']=='rolled_back'
  assert c.probe(d,f['version'],credentials[d['id']],'SELECT id,body FROM ui_replacement ORDER BY id;\n')==f['expected_data']
  assert c.query(d,"SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='"+d['name']+"' AND TABLE_NAME='boot_partial';\n")=='0'
  assert c.private_sha('/var/backups/panel/mysql/'+d['server_id']+'/'+job+'.sql')==f['backup']['sha256']
  f['boot_restored_original_data_password_revision']=True;save()
 after=snapshot();(ROOT/('.local/'+prefix+'-after-state.json')).write_text(json.dumps(after,sort_keys=True))
 added_lists={'mysql_imports','mysql_import_targets','mysql_jobs','mysql_backups'}
 added_maps={'mysql_import_files','mysql_overwrite_files'}
 for key in before:
  if key in added_lists:
   original={r[0]:r for r in before[key]};current={r[0]:r for r in after[key]}
   assert all(current.get(k)==v for k,v in original.items()),key+' altered a pre-existing record'
  elif key in added_maps:
   assert all(after[key].get(k)==v for k,v in before[key].items()),key+' altered a pre-existing private file'
  else:assert before[key]==after[key],key+' changed after power interruption'
 assert json.loads(p.vm('sudo','python3','/workspace/scripts/check-https.py').stdout)==https
 assert json.loads(p.vm('sudo','python3','/workspace/scripts/check-standard-ingress.py').stdout)==standard
 acme=ACMEAcceptance()
 try:
  sid=json.loads((ROOT/'.local/acme-working.json').read_text())['site'];acme.verify(acme.site(sid));acme.remember_ca()
 finally:acme.close()
 # Replaying either already-rolled-back operation must preserve a later app write.
 for f in pending:
  d=f['database'];job=f['import']['job_id']
  assert c.probe(d,f['version'],credentials[d['id']],"INSERT INTO ui_replacement VALUES(3,'重启恢复后的新写入');\n")['rc']==0
  replay=p.vm('sudo','/opt/panel/bin/panel-executor','--database-job',job,check=False);assert replay.returncode!=0
  assert c.probe(d,f['version'],credentials[d['id']],'SELECT GROUP_CONCAT(id ORDER BY id) FROM ui_replacement;\n')['output']=='1,2,3'
  c.denied('/databases/imports/'+f['import']['id']+'/start',{'confirm_name':d['name']})
  f['replay_preserved_later_application_write']=True
 for unit in ['panel','panel-executor','nginx','panel-mysql-overwrite-recovery.timer']:
  assert p.vm('systemctl','is-active',unit).stdout.strip()=='active'
 report={'force_stop':True,'boot_id_changed':True,'restored':pending,'all_pre_existing_records_files_and_database_checksums_preserved':True,'sites':len(after['sites']),'php_bindings':len(after['php_services']),'mysql_instances':len(after['mysql_servers']),'databases':len(after['mysql_databases']),'accounts':len(after['mysql_accounts']),'certificates':after['certificates']['rows'],'standard_ingress':standard,'https':https,'public_ca':False}
 (ROOT/('.local/'+prefix+'-acceptance.json')).write_text(json.dumps(report,ensure_ascii=False,indent=2));save();print('PASS',version,'force-stop/boot recovers partial SQL, preserves all existing resources, and does not replay SQL over new writes',flush=True)
finally:
 if powered_off:
  subprocess.run([str(DEV/'tools/lima/bin/limactl'),'start','--tty=false','panel-dev'],capture_output=True,text=True,env={**os.environ,'LIMA_HOME':str(DEV/'lima')},timeout=90)
 for job in suspended:p.vm('sudo','systemctl','kill','--kill-whom=all','--signal=SIGCONT','panel-mysql-job@'+job+'.service',check=False)
 c.close()
