"""Real existing-database overwrite, original password, rollback and backup acceptance."""
from panel_client import PanelClient,ROOT
from account_acceptance import AccountAcceptance
import json,time,urllib.request,hashlib
p=PanelClient();accounts=AccountAcceptance();report={'samples':[]};checkpoint=ROOT/'.local/database-overwrite-working.json'
def save():checkpoint.write_text(json.dumps(report,ensure_ascii=False,indent=2))
def database(id):return next(d for d in p.api('/databases')['databases'] if d['id']==id)
def query(d,sql):
 r=p.vm('sudo','/opt/panel/bin/panel-executor','--database-cli',d['server_id'],'--','--batch','--skip-column-names',input=sql,check=False)
 assert r.returncode==0,'acceptance SQL failed'
 return r.stdout.strip()
def denied(path,body,code=409):
 try:p.api(path,body);raise AssertionError('unsafe request accepted')
 except RuntimeError as e:assert 'HTTP '+str(code) in str(e),str(e)
def upload(d,body):
 raw=body.encode();v=p.api('/databases/items/'+d['id']+'/overwrite-upload',{'revision':d['revision'],'bytes':len(raw)})
 assert v['target_database_id']==d['id'] and v['target_revision']==d['revision']
 req=urllib.request.Request(p.base+'/api/databases/imports/'+v['id']+'/upload',data=raw,headers={'Content-Type':'application/octet-stream','X-CSRF-Token':p.csrf,'Origin':p.base})
 with p.http.open(req,timeout=30) as r:v=json.load(r)
 assert v['sha256']==hashlib.sha256(raw).hexdigest()
 return v
def run(d,body,expected):
 v=upload(d,body);denied('/databases/imports/'+v['id']+'/start',{'confirm_name':'wrong'},400)
 job=p.api('/databases/imports/'+v['id']+'/start',{'confirm_name':d['name']})['job_id'];v['job_id']=job
 report['pending']={'import':v,'database':d};save()
 done=p.wait(job,expected,timeout=180);return v,done
def backup_bytes(b):
 with p.http.open(p.base+'/api/databases/backups/'+b['id']+'/download',timeout=30) as r:raw=r.read()
 assert len(raw)==b['bytes'] and hashlib.sha256(raw).hexdigest()==b['sha256']
 return b['sha256']
try:
 for version in ['8.0.46','8.4.11']:
  server=next(s for s in p.api('/databases')['servers'] if s['release_id']=='mysql-'+version and s['status']=='running')
  name='overwrite_'+str(int(time.time()));p.wait(p.api('/databases/instances/'+server['id']+'/databases',{'name':name})['job_id'],timeout=60)
  d=next(d for d in p.api('/databases')['databases'] if d['name']==name);credential=p.api('/databases/items/'+d['id']+'/credentials',{})
  sql="CREATE TABLE notes(id INT PRIMARY KEY,body TEXT); INSERT INTO notes VALUES(1,'原数据 🌿'),(2,'保留'); CREATE VIEW note_view AS SELECT * FROM notes; CREATE PROCEDURE note_count() SELECT COUNT(*) FROM notes;\n"
  result=accounts.probe(d,d['name'],sql,credential=credential);assert result['rc']==0,result
  query(d,'ALTER DATABASE `'+d['name']+'` CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;\n')
  plan=p.api('/databases/items/'+d['id']+'/overwrite-plan');assert plan['revision']==1 and plan['collation']=='utf8mb4_bin'
  new="CREATE TABLE replacement(id INT PRIMARY KEY,body TEXT); INSERT INTO replacement VALUES(7,'新内容 🌿'),(8,'导入'); CREATE VIEW replacement_view AS SELECT * FROM replacement;\nDELIMITER ;;\nCREATE PROCEDURE replacement_count() BEGIN SELECT COUNT(*) FROM replacement; END;;\nDELIMITER ;\n"
  v,job=run(d,new,'succeeded');d=database(d['id']);assert d['status']=='ready' and d['revision']==2
  current=p.api('/databases/items/'+d['id']+'/credentials',{});assert current['username']==credential['username'] and current['password']==credential['password']
  result=accounts.probe(d,d['name'],'SELECT GROUP_CONCAT(id ORDER BY id) FROM replacement; CALL replacement_count(); SELECT COUNT(*) FROM replacement_view;\n',credential=credential);assert result['rc']==0 and result['output']=='7,8\n2\n2',result
  assert query(d,"SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA='"+d['name']+"' AND TABLE_NAME='notes';\n")=='0'
  b=next(b for b in p.api('/databases')['backups'] if b['id']==v['job_id']);backup_bytes(b)
  sample={'version':version,'database':d,'success_import':v,'before_backup':b,'original_password_preserved':True,'new_table_view_routine_verified':True,'failures':[]};report['samples'].append(sample);save()
  # A fresh external SQL attempt must restore the successfully replaced current data.
  for kind,body in [('syntax',"CREATE TABLE partial(id INT); INSERT INTO partial VALUES(1); INVALID SQL;\n"),('event',"CREATE EVENT forbidden_event ON SCHEDULE EVERY 1 SECOND DO SELECT 1;\n"),('root-definer',"CREATE DEFINER='root'@'localhost' VIEW forbidden_view AS SELECT 1;\n")]:
   failed,done=run(d,body,'failed');after=database(d['id']);assert after['status']=='ready' and after['revision']==d['revision']
   current=p.api('/databases/items/'+d['id']+'/credentials',{});assert current['password']==credential['password']
   result=accounts.probe(d,d['name'],'SELECT GROUP_CONCAT(id ORDER BY id) FROM replacement; CALL replacement_count(); SELECT COUNT(*) FROM replacement_view;\n',credential=credential);assert result['rc']==0 and result['output']=='7,8\n2\n2',result
   assert query(d,"SELECT DEFAULT_COLLATION_NAME FROM information_schema.SCHEMATA WHERE SCHEMA_NAME='"+d['name']+"';\n")=='utf8mb4_bin'
   fb=next(b for b in p.api('/databases')['backups'] if b['id']==failed['job_id']);backup_bytes(fb)
   denied('/databases/imports/'+failed['id']+'/release',{'confirm_name':d['name']})
   sample['failures'].append({'kind':kind,'import':failed,'backup':fb,'original_current_data_password_and_revision_restored':True});save()
  cleaned=p.api('/databases/imports/'+v['id']+'/release',{'confirm_name':d['name']});assert cleaned['completed'];sample['successful_source_released']=True
  print('PASS',version,'existing database replaced; original password, data/view/routine and backups verified; three failure paths restored',flush=True)
 report.pop('pending',None);save();(ROOT/'.local/database-overwrite-acceptance.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
finally:accounts.close();p.close()
