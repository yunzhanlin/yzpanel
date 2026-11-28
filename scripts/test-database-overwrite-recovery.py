"""Real dependency, immutable-file and killed-process recovery on both MySQL versions."""
from overwrite_acceptance import OverwriteAcceptance,ROOT
import json,time
c=OverwriteAcceptance();p=c.p;report={'samples':[]};fault=None;api_stopped=False
checkpoint=ROOT/'.local/database-overwrite-recovery-working.json'
def save():checkpoint.write_text(json.dumps(report,ensure_ascii=False,indent=2))
try:
 fixtures=json.loads((ROOT/'.local/database-overwrite-acceptance.json').read_text())['samples']
 for index,f in enumerate(fixtures):
  d=c.database(f['database']['id']);version=f['version'];credential=c.credentials(d);c.check(d,version,credential)
  sample={'version':version,'database_id':d['id'],'cases':[]};report['samples'].append(sample);save()
  # Each generated dependency has an explicit finally cleanup.
  other='overwrite_refs_'+str(int(time.time()));p.wait(p.api('/databases/instances/'+d['server_id']+'/databases',{'name':other})['job_id'],timeout=60)
  for kind,create,drop in [
   ('view','CREATE VIEW `'+other+'`.external_view AS SELECT * FROM `'+d['name']+'`.replacement;','DROP VIEW IF EXISTS `'+other+'`.external_view;'),
   ('foreign-key','CREATE TABLE `'+other+'`.external_fk(id INT PRIMARY KEY,FOREIGN KEY(id) REFERENCES `'+d['name']+'`.replacement(id));','DROP TABLE IF EXISTS `'+other+'`.external_fk;'),
   ('event','CREATE EVENT `'+d['name']+'`.retained_event ON SCHEDULE EVERY 1 HOUR DISABLE DO SELECT 1;','DROP EVENT IF EXISTS `'+d['name']+'`.retained_event;'),
  ]:
   try:c.query(d,create+'\n');c.denied('/databases/items/'+d['id']+'/overwrite-plan');sample['cases'].append({'kind':kind,'blocked':True})
   finally:c.query(d,drop+'\n')
  p.api('/databases/items/'+d['id']+'/overwrite-plan');save()
  # Failure to create a backup must restore access without replacing current data.
  sql='CREATE TABLE unwanted(id INT); INSERT INTO unwanted VALUES(100);\n'
  upload=c.upload(d,sql);folder='/var/backups/panel/mysql/'+d['server_id'];fault=folder;p.vm('sudo','chattr','+i',folder)
  try:
   job=c.start(upload);report['pending']={'database':d,'import':upload,'case':'backup-write-failure'};save();p.wait(job,'failed',timeout=90)
   current=c.ready(d);assert current['revision']==d['revision'];c.check(d,version,credential)
   assert c.journal(job)['phase']=='rolled_back' and not c.journal(job)['backup']['id']
  finally:p.vm('sudo','chattr','-i',folder);fault=None
  sample['cases'].append({'kind':'backup-write-failure','job_id':job,'current_data_and_access_preserved':True});save()
  manifest='/etc/panel/mysql/'+d['server_id']+'/databases/'+d['id']+'.json';before=c.private_sha(manifest)
  upload=c.upload(d,sql);fault=manifest;p.vm('sudo','chattr','+i',manifest)
  try:
   job=c.start(upload);report['pending']={'database':d,'import':upload,'case':'manifest-publication-failure'};save();p.wait(job,'failed',timeout=90)
   current=c.ready(d);assert current['revision']==d['revision'];c.check(d,version,credential)
   assert c.journal(job)['phase']=='rolled_back' and c.private_sha(manifest)==before
  finally:p.vm('sudo','chattr','-i',manifest);fault=None
  sample['cases'].append({'kind':'manifest-publication-failure','job_id':job,'old_manifest_bytes_and_data_password_preserved':True});save()
  # Leave a committed partial table and a live SQL connection, then kill its unit.
  upload=c.upload(d,'CREATE TABLE interrupted(id INT); INSERT INTO interrupted VALUES(1); SELECT SLEEP(90); INSERT INTO interrupted VALUES(2);\n')
  job=c.start(upload);report['pending']={'database':d,'import':upload,'case':'killed-client'};save();c.phase(job,'importing')
  deadline=time.monotonic()+10
  while time.monotonic()<deadline:
   r=p.vm('sudo','/opt/panel/bin/panel-executor','--database-cli',d['server_id'],'--','--batch','--skip-column-names',input='SELECT COUNT(*) FROM `'+d['name']+'`.interrupted;\n',check=False)
   if r.returncode==0 and r.stdout.strip()=='1':break
   time.sleep(.1)
  else:raise AssertionError('partial SQL not observed')
  c.denied('/databases/items/'+d['id']+'/credentials',{})
  probe=c.probe(d,version,credential,'SELECT 1;\n');assert probe['rc']!=0 and probe['error_code'] in [1045,3118]
  if index==0:p.vm('sudo','systemctl','stop','panel');api_stopped=True
  p.vm('sudo','systemctl','kill','--kill-whom=all','--signal=SIGKILL','panel-mysql-job@'+job+'.service',check=False)
  p.vm('sudo','systemctl','start','panel-mysql-overwrite-recovery.service')
  assert c.journal(job)['phase']=='rolled_back';c.check(d,version,credential)
  if api_stopped:p.vm('sudo','systemctl','start','panel');api_stopped=False;time.sleep(2)
  p.wait(job,'failed',timeout=90);current=c.ready(d,timeout=45);assert current['revision']==d['revision']
  c.check(d,version,credential)
  sample['cases'].append({'kind':'killed-client','job_id':job,'partial_row_observed':True,'original_password_denied_during_import':True,'recovered_without_api':index==0,'independent_service_recovered':True,'core_status_reconciled':True});save()
  print('PASS',version,'cross-view/FK/event dependencies, backup and manifest write faults, killed partial SQL and independent recovery',flush=True)
 report.pop('pending',None);save();(ROOT/'.local/database-overwrite-recovery-acceptance.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
finally:
 if fault:p.vm('sudo','chattr','-i',fault,check=False)
 if api_stopped:p.vm('sudo','systemctl','start','panel',check=False)
 c.close()
