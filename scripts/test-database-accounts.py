"""Real accounts and privilege changes on both supported MySQL versions."""
from account_acceptance import AccountAcceptance,ROOT
import json,time
c=AccountAcceptance();p=c.p;checkpoint=ROOT/'.local/database-accounts-working.json';state=json.loads(checkpoint.read_text()) if checkpoint.exists() else {};results=[]
def save():checkpoint.write_text(json.dumps(state,ensure_ascii=False,indent=2))
try:
 fixtures=json.loads((ROOT/'.local/sql-import-acceptance.json').read_text())['results'];data=p.api('/databases');dbs={d['id']:d for d in data['databases']}
 for f in fixtures:
  version=f['version'];db=dbs[f['database_id']];key=version
  if key not in state:
   name='权限验收 '+version+' '+str(int(time.time()));job=p.api('/databases/accounts',{'server_id':db['server_id'],'name':name,'role':'readonly','database_ids':[db['id']]})['job_id'];state[key]={'name':name,'create_job':job,'database_id':db['id']};save()
  v=state[key];p.wait(v['create_job'],timeout=90);a=next(a for a in p.api('/databases/accounts') if a['name']==v['name']);v['account_id']=a['id'];save()
  assert a['status']=='ready' and a['enabled']
  if a['role']!='readonly':a,_=c.change(a,'permissions',role='readonly',database_ids=[db['id']])
  read=c.probe(a,db['name'],'SELECT COUNT(*) FROM notes;\n');assert read['rc']==0 and read['output']=='2',read
  rejected=c.probe(a,db['name'],"INSERT INTO notes VALUES(9001,'permission probe');\n");assert rejected['rc']!=0 and rejected['error_code']==1142,rejected
  a,write_job=c.change(a,'permissions',role='readwrite',database_ids=[db['id']]);write=c.probe(a,db['name'],"START TRANSACTION; INSERT INTO notes VALUES(9001,'permission probe'); UPDATE notes SET body='updated' WHERE id=9001; DELETE FROM notes WHERE id=9001; COMMIT; SELECT COUNT(*) FROM notes;\n");assert write['rc']==0 and write['output']=='2',write
  ddl=c.probe(a,db['name'],'CREATE TABLE account_ddl_probe(id INT);\n');assert ddl['rc']!=0 and ddl['error_code']==1142,ddl
  a,manager_job=c.change(a,'permissions',role='manager',database_ids=[db['id']]);ddl=c.probe(a,db['name'],'CREATE TABLE account_ddl_probe(id INT); ALTER TABLE account_ddl_probe ADD value VARCHAR(10); DROP TABLE account_ddl_probe;\n');assert ddl['rc']==0,ddl
  global_denied=c.probe(a,db['name'],"CREATE USER 'account_scope_escape'@'localhost' IDENTIFIED BY 'test-only';\n");assert global_denied['rc']!=0,global_denied
  old=c.credentials(a['id']);a,rotate_job=c.change(a,'rotate-password');new=c.credentials(a['id']);assert old['password']!=new['password']
  denied=c.probe(a,db['name'],'SELECT 1;\n',credential=old);assert denied['rc']!=0 and denied['error_code']==1045,denied
  allowed=c.probe(a,db['name'],'SELECT COUNT(*) FROM notes;\n',credential=new);assert allowed['rc']==0 and allowed['output']=='2',allowed;del old,new
  a,disable_job=c.change(a,'disable');locked=c.probe(a,db['name'],'SELECT 1;\n');assert locked['rc']!=0 and locked['error_code']==3118,locked
  a,enable_job=c.change(a,'enable');assert c.probe(a,db['name'],'SELECT 1;\n')['rc']==0
  a,read_job=c.change(a,'permissions',role='readonly',database_ids=[db['id']]);assert c.probe(a,db['name'],'SELECT COUNT(*) FROM notes;\n')['output']=='2'
  results.append({'version':version,'account':a,'jobs':[v['create_job'],write_job,manager_job,rotate_job,disable_job,enable_job,read_job],'checks':['readonly select / write denied','readwrite DML / DDL denied','manager DDL / global privilege denied','old password denied after rotation','lock rejects real login','enable restores login','fixture returns to 2 original rows']})
 (ROOT/'.local/database-accounts-acceptance.json').write_text(json.dumps({'results':results},ensure_ascii=False,indent=2));print('PASS MySQL 8.0 and 8.4 real account privileges, password rotation, disabled login and re-enable',flush=True)
finally:c.close()
