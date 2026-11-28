"""Real API restart, final-result publication gaps, and interrupted large restore."""
from overwrite_acceptance import OverwriteAcceptance,ROOT
import json,time
c=OverwriteAcceptance();p=c.p;report={'samples':[]};fault=None;api_stopped=False;timer_stopped=False
checkpoint=ROOT/'.local/database-overwrite-durability-working.json'
def save():checkpoint.write_text(json.dumps(report,ensure_ascii=False,indent=2))
def terminal(job,phase,timeout=120):
 deadline=time.monotonic()+timeout
 while time.monotonic()<deadline:
  j=c.journal(job)
  if j and j['phase']==phase:return j
  time.sleep(.2)
 raise AssertionError('terminal phase timeout: '+phase)
def rawjob(job):return json.loads(p.vm('sudo','cat','/var/lib/panel-executor/mysql-jobs/'+job+'.json').stdout)
try:
 fixtures=json.loads((ROOT/'.local/database-overwrite-acceptance.json').read_text())['samples']
 for index,f in enumerate(fixtures):
  d=c.database(f['database']['id']);version=f['version'];credential=c.credentials(d);c.check(d,version,credential)
  sample={'version':version,'database_id':d['id']};report['samples'].append(sample);save()
  name='覆盖依赖 '+version+' '+str(int(time.time()))
  account_job=p.api('/databases/accounts',{'server_id':d['server_id'],'name':name,'role':'readonly','database_ids':[d['id']]})['job_id'];p.wait(account_job,timeout=90)
  account=next(a for a in p.api('/databases/accounts') if a['name']==name)
  c.denied('/databases/items/'+d['id']+'/overwrite-plan')
  c.denied('/databases/items/'+d['id']+'/overwrite-upload',{'revision':d['revision'],'bytes':1})
  recycle=p.api('/databases/accounts/'+account['id']+'/quarantine',{'revision':account['revision'],'confirm_name':name})['job_id'];p.wait(recycle,timeout=90)
  p.api('/databases/items/'+d['id']+'/overwrite-plan');sample['managed_account']={'id':account['id'],'active_binding_blocked':True,'quarantine_job':recycle};save()
  # The root job completes while the panel API is down; startup must adopt it.
  sql='CREATE TABLE replacement(id INT PRIMARY KEY,body TEXT); SELECT SLEEP(8); INSERT INTO replacement VALUES(7,\'seven\'),(8,\'eight\'); CREATE VIEW replacement_view AS SELECT * FROM replacement; CREATE PROCEDURE replacement_count() SELECT COUNT(*) FROM replacement;\n'
  upload=c.upload(d,sql);job=c.start(upload);report['pending']={'database':d,'import':upload,'case':'api-restart-success'};save();c.phase(job,'importing')
  p.vm('sudo','systemctl','stop','panel');api_stopped=True
  terminal(job,'completed');c.check(d,version,credential)
  p.vm('sudo','systemctl','start','panel');api_stopped=False;time.sleep(2)
  p.wait(job,timeout=90);current=c.ready(d);assert current['revision']==d['revision']+1;d=current
  sample['api_restart_success']={'job_id':job,'completed_with_api_stopped':True,'revision':d['revision'],'original_password_preserved':True};save()
  # Freeze only this task's outer result file, after it enters SQL. Internal
  # overwrite state/data complete normally while final job publication fails.
  success=index==0
  sql='CREATE TABLE result_gap(id INT PRIMARY KEY); INSERT INTO result_gap VALUES(1); SELECT SLEEP(6); '+('INSERT INTO result_gap VALUES(2);' if success else 'THIS IS INVALID SQL;')+'\n'
  upload=c.upload(d,sql);job=c.start(upload);report['pending']={'database':d,'import':upload,'case':'terminal-result-gap'};save();c.phase(job,'importing')
  fault='/var/lib/panel-executor/mysql-jobs/'+job+'.json';p.vm('sudo','chattr','+i',fault)
  expected='completed' if success else 'rolled_back';terminal(job,expected)
  assert rawjob(job)['result']['state']=='running'
  # Exercise a genuine application write after access is reopened. Reconciliation
  # must publish only the result, preserving this write beyond the saved image.
  statement="INSERT INTO result_gap VALUES(3); SELECT GROUP_CONCAT(id ORDER BY id) FROM result_gap;\n" if success else "INSERT INTO replacement VALUES(9,'post-recovery write'); SELECT GROUP_CONCAT(id ORDER BY id) FROM replacement;\n"
  probe=c.probe(d,version,credential,statement);assert probe['rc']==0 and probe['output']==('1,2,3' if success else '7,8,9'),probe
  p.vm('sudo','chattr','-i',fault);fault=None
  p.vm('sudo','systemctl','start','panel-mysql-overwrite-recovery.service')
  p.wait(job,'succeeded' if success else 'failed',timeout=90);current=c.ready(d);assert current['revision']==d['revision']+(1 if success else 0)
  probe=c.probe(d,version,credential,'SELECT GROUP_CONCAT(id ORDER BY id) FROM '+('result_gap' if success else 'replacement')+';\n');assert probe['rc']==0 and probe['output']==('1,2,3' if success else '7,8,9'),probe
  before=c.private_sha('/var/lib/panel-executor/mysql-jobs/'+job+'.json');p.vm('sudo','systemctl','start','panel-mysql-overwrite-recovery.service');assert c.private_sha('/var/lib/panel-executor/mysql-jobs/'+job+'.json')==before
  sample['terminal_result_gap']={'job_id':job,'phase':expected,'outer_result_was_running':True,'post_recovery_application_write_preserved':True,'repeat_guard_did_not_rewrite_result':True,'revision':current['revision']};save()
  print('PASS',version,'account dependency, successful API restart, terminal result gap with later app write',flush=True)
 # Large target is the earlier imported 33.4 MiB fixture, not its source DB.
 large=json.loads((ROOT/'.local/sql-import-large-acceptance.json').read_text())
 d=next(d for d in p.api('/databases')['databases'] if d['name']==large['import']['name'] and d['server_id']==large['import']['server_id'])
 version='8.4.11';credential=c.credentials(d)
 sql='SELECT COUNT(*) FROM recovery_probe; CHECKSUM TABLE recovery_probe EXTENDED;\n'
 before=c.probe(d,version,credential,sql);assert before['rc']==0 and before['output'].startswith('50001\n') and before['output'].endswith('1675001574'),before
 upload=c.upload(d,'CREATE TABLE interrupted(id INT); INSERT INTO interrupted VALUES(1); SELECT SLEEP(120);\n');job=c.start(upload);report['pending']={'database':d,'import':upload,'case':'large-restore-interrupted-again'};save();j=c.phase(job,'importing');backup=j['backup'];assert backup['bytes']>30*1024*1024
 p.vm('sudo','systemctl','stop','panel-mysql-overwrite-recovery.timer');timer_stopped=True
 p.vm('sudo','systemctl','stop','panel');api_stopped=True
 p.vm('sudo','systemctl','kill','--kill-whom=all','--signal=SIGKILL','panel-mysql-job@'+job+'.service',check=False)
 # Watch the trusted backup file descriptor position inside the recovery cgroup.
 # Kill after real bytes are consumed, before EOF, without changing SQL/journals.
 observer=r'''
import subprocess,pathlib,json,time,os
v=json.loads(input());assert pathlib.Path('/etc/panel-development-vm').exists()
unit='panel-mysql-overwrite-recovery.service'
subprocess.run(['systemctl','start','--no-block',unit],check=True)
deadline=time.monotonic()+30
while time.monotonic()<deadline:
 j=json.loads(pathlib.Path(v['journal']).read_text())
 if j['phase']=='rolled_back':raise SystemExit('recovery finished before mid-copy interruption; no acceptance claim')
 if j['phase']=='rolling_back':
  group=pathlib.Path('/sys/fs/cgroup/system.slice/'+unit+'/cgroup.procs')
  if group.exists():
   for pid in group.read_text().split():
    try:
     fd=pathlib.Path('/proc/'+pid+'/fd/0')
     if os.readlink(fd)!=v['backup']:continue
     info=pathlib.Path('/proc/'+pid+'/fdinfo/0').read_text()
     pos=int(next(x.split()[1] for x in info.splitlines() if x.startswith('pos:')))
     if not 0<pos<v['bytes']:continue
     subprocess.run(['systemctl','kill','--kill-whom=all','--signal=SIGKILL',unit],check=True)
     print(json.dumps({'phase':j['phase'],'backup_bytes_consumed':pos,'backup_bytes':v['bytes'],'killed_restore_client':True}));raise SystemExit(0)
    except (FileNotFoundError,ProcessLookupError):pass
 time.sleep(.002)
raise SystemExit('did not observe recovery consuming trusted backup')
'''
 backup_path='/var/backups/panel/mysql/'+d['server_id']+'/'+backup['id']+'.sql'
 observed=p.vm('sudo','python3','-c',observer,input=json.dumps({'journal':'/var/lib/panel-executor/mysql-overwrites/'+job+'.json','backup':backup_path,'bytes':backup['bytes']}))
 interruption=json.loads(observed.stdout);assert c.journal(job)['phase']=='rolling_back'
 denied=c.probe(d,version,credential,'SELECT 1;\n');assert denied['rc']!=0
 assert c.private_sha(backup_path)==backup['sha256']
 p.vm('sudo','systemctl','start','panel-mysql-overwrite-recovery.service');terminal(job,'rolled_back')
 after=c.probe(d,version,credential,sql);assert after==before,(before,after)
 p.vm('sudo','systemctl','start','panel');api_stopped=False;time.sleep(2);p.wait(job,'failed',timeout=90);assert c.ready(d)['revision']==d['revision']
 p.vm('sudo','systemctl','start','panel-mysql-overwrite-recovery.timer');timer_stopped=False
 report['large']={'database_id':d['id'],'job_id':job,'backup':backup,'interruption':interruption,'original_password_denied_while_partial':True,'rows':50001,'checksum':'1675001574','backup_sha_preserved':True,'recovered_without_api':True}
 report.pop('pending',None);save();(ROOT/'.local/database-overwrite-durability-acceptance.json').write_text(json.dumps(report,ensure_ascii=False,indent=2));print('PASS 33.4 MiB backup restore killed during real file consumption and independently resumed; 50001 rows/checksum/password preserved',flush=True)
finally:
 if fault:p.vm('sudo','chattr','-i',fault,check=False)
 if api_stopped:p.vm('sudo','systemctl','start','panel',check=False)
 if timer_stopped:p.vm('sudo','systemctl','start','panel-mysql-overwrite-recovery.timer',check=False)
 c.close()
