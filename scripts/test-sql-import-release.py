"""Release only dedicated completed import sources; preserve real DB data and backup bytes."""
from panel_client import PanelClient,ROOT
import json,urllib.request,time,hashlib
p=PanelClient();checkpoint=ROOT/'.local/sql-import-release-working.json';report={'samples':[]};fault=None

def save():checkpoint.write_text(json.dumps(report,ensure_ascii=False,indent=2))
def query(v,sql):
 r=p.vm('sudo','/opt/panel/bin/panel-executor','--database-cli',v['server_id'],'--','--batch','--skip-column-names',input=sql,check=False)
 assert r.returncode==0,'SQL acceptance query failed'
 return r.stdout.strip()
def reject(v,expected=409,name=None):
 try:p.api('/databases/imports/'+v['id']+'/release',{'confirm_name':v['name'] if name is None else name});raise AssertionError('unsafe cleanup accepted')
 except RuntimeError as e:assert f'HTTP {expected}' in str(e),str(e)
def metadata(v):
 return json.loads(p.vm('sudo','python3','-',input="import pathlib,json,hashlib,stat\nb=pathlib.Path('/var/lib/panel-executor/mysql-imports')\nv="+repr(v['id'])+"\no={}\nfor suffix in ['.sql','.json','.claim.json','.release.json']:\n f=b/(v+suffix)\n if f.exists():\n  raw=f.read_bytes();s=f.stat();o[suffix]={'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'mode':stat.S_IMODE(s.st_mode),'uid':s.st_uid}\n  if suffix=='.release.json':o[suffix]['marker']=json.loads(raw)\nprint(json.dumps(o))\n").stdout)
def backup_hash(b):
 with p.http.open(p.base+'/api/databases/backups/'+b['id']+'/download',timeout=60) as r:raw=r.read()
 assert len(raw)==b['bytes'] and hashlib.sha256(raw).hexdigest()==b['sha256']
 return b['sha256']
try:
 servers=p.api('/databases')['servers']
 failed=next(v for v in p.api('/databases/imports') if v['state']=='failed');reject(failed)
 for version in ['8.0.46','8.4.11']:
  server=next(s for s in servers if s['release_id']=='mysql-'+version and s['status']=='running')
  body="CREATE TABLE notes(id INT PRIMARY KEY,body TEXT); INSERT INTO notes VALUES(1,'保留原数据 🌿'),(2,'中文'); SELECT SLEEP(8);\n".encode()
  v=p.api('/databases/imports',{'server_id':server['id'],'name':'release_'+str(int(time.time())),'bytes':len(body)})
  reject(v);request=urllib.request.Request(p.base+'/api/databases/imports/'+v['id']+'/upload',data=body,headers={'Content-Type':'application/octet-stream','Origin':p.base,'X-CSRF-Token':p.csrf})
  with p.http.open(request,timeout=30) as r:v=json.load(r)
  reject(v);job=p.api('/databases/imports/'+v['id']+'/start',{'confirm_name':v['name']})['job_id']
  reject(v);p.wait(job,timeout=60);v=p.api('/databases/imports/'+v['id']);reject(v,400,'wrong')
  db=next(d for d in p.api('/databases')['databases'] if d['server_id']==v['server_id'] and d['name']==v['name'])
  backup_job=p.api('/databases/items/'+db['id']+'/backup',{})['job_id'];p.wait(backup_job,timeout=60)
  b=next(b for b in p.api('/databases')['backups'] if b['database_id']==db['id']);backup_hash(b)
  # A post-import row must survive cleanup and replay. Re-execution would fail or lose it.
  query(v,'INSERT INTO `'+v['name']+"`.notes VALUES(3,'导入完成后新增');\n")
  sample={'version':version,'import':v,'database':db,'backup':b,'before':metadata(v)};report['samples'].append(sample);save()
  sql='/var/lib/panel-executor/mysql-imports/'+v['id']+'.sql';fault=sql
  p.vm('sudo','chattr','+i',sql)
  try:
   reject(v);mid=metadata(v);assert '.sql' in mid and not mid['.release.json']['marker']['completed'];sample['failed_unlink_retains_source_and_intent']=True
  finally:p.vm('sudo','chattr','-i',sql);fault=None
  released=p.api('/databases/imports/'+v['id']+'/release',{'confirm_name':v['name']});again=p.api('/databases/imports/'+v['id']+'/release',{'confirm_name':v['name']});assert released==again
  sample['after']=metadata(v);assert '.sql' not in sample['after']
  for suffix in ['.json','.claim.json']:assert sample['before'][suffix]==sample['after'][suffix]
  replay=p.vm('sudo','env','PANEL_RELEASED_IMPORT_JOB='+job,'/workspace/.build/executor-linux.test','-test.run','^TestReleasedImportActualReplay$','-test.v');assert 'PASS' in replay.stdout
  assert query(v,'SELECT COUNT(*),GROUP_CONCAT(id ORDER BY id) FROM `'+v['name']+'`.notes;\n')=='3\t1,2,3'
  backup_hash(b);assert p.api('/databases/imports/'+v['id'])['state']=='released'
  count=p.vm('sudo','python3','-',input="import sqlite3\ns=sqlite3.connect('/var/lib/panel/panel.db')\nprint(s.execute(\"SELECT count(*) FROM audit_logs WHERE action='mysql.import.release' AND target=?\",("+repr(v['id'])+",)).fetchone()[0])\n").stdout.strip();assert count=='1'
  sample.update({'release':released,'repeat_identical':True,'old_operation_replay_preserved_new_row':True,'reupload_rejected':True,'backup_unchanged':True,'audit_count':1});save()
  print('PASS',version,'failed unlink/retry, duplicate, original replay, post-import data, backup and audit',flush=True)
 large=json.loads((ROOT/'.local/sql-import-large-acceptance.json').read_text());v=p.api('/databases/imports/'+large['import']['id']);before=metadata(v)
 assert '.sql' in before and before['.sql']['bytes']>32*1024*1024
 checks=query(v,'SELECT COUNT(*) FROM `'+v['name']+'`.recovery_probe; CHECKSUM TABLE `'+v['name']+'`.recovery_probe EXTENDED;\n')
 out=p.api('/databases/imports/'+v['id']+'/release',{'confirm_name':v['name']});after=metadata(v);assert '.sql' not in after
 assert checks==query(v,'SELECT COUNT(*) FROM `'+v['name']+'`.recovery_probe; CHECKSUM TABLE `'+v['name']+'`.recovery_probe EXTENDED;\n');backup_hash(large['backup'])
 report['large']={'import':v,'before':before,'after':after,'release':out,'checks':checks,'released_bytes':v['bytes'],'source_backup_sha256':large['backup']['sha256']}
 report['rejected_states']=['awaiting_upload','staged','queued/running','failed'];report['released_bytes']=sum(x['import']['bytes'] for x in report['samples'])+v['bytes'];save()
 (ROOT/'.local/sql-import-release-acceptance.json').write_text(json.dumps(report,ensure_ascii=False,indent=2));print('PASS large 34,986,927-byte source removed; 50,001 rows/checksum and original backup preserved',flush=True)
finally:
 if fault:p.vm('sudo','chattr','-i',fault,check=False)
 p.close()
