"""Database recycle preserves data/backup and enforces account dependency ordering."""
from account_acceptance import AccountAcceptance,ROOT
import json,time,uuid,hashlib,urllib.request,urllib.error
c=AccountAcceptance();p=c.p;checkpoint=ROOT/'.local/database-recycle-working.json';state=json.loads(checkpoint.read_text()) if checkpoint.exists() else {'fixtures':{}};flagpath=''
def save():checkpoint.write_text(json.dumps(state,ensure_ascii=False,indent=2))
def vm(*args,input=None):
 r=p.vm(*args,input=input,check=False)
 if r.returncode:raise RuntimeError('database acceptance VM command failed: '+r.stderr[:200])
 return r.stdout.strip()
def db(id):return next(d for d in p.api('/databases')['databases'] if d['id']==id)
def query(d,sql):return vm('sudo','/opt/panel/bin/panel-executor','--database-cli',d['server_id'],'--','--batch','--skip-column-names',input=sql)
def request(path,body,status=202,key=None):
 req=urllib.request.Request(p.base+'/api'+path,data=json.dumps(body).encode(),headers={'Content-Type':'application/json','Origin':p.base,'X-CSRF-Token':p.csrf,'Idempotency-Key':key or str(uuid.uuid4())})
 try:r=p.http.open(req,timeout=30)
 except urllib.error.HTTPError as e:r=e
 with r:assert r.status==status,(path,r.status,status);return json.load(r)
def credential(d):return p.api('/databases/items/'+d['id']+'/credentials',{})
def change(d,action,expected='succeeded'):
 job=request('/databases/items/'+d['id']+'/'+action,{'revision':d['revision'],'confirm_name':d['name']})['job_id'];p.wait(job,expected=expected,timeout=90);return db(d['id']),job
def login(d,cred,sql):return c.probe(d,d['name'],sql,credential=cred)
def locked(d,cred):
 assert login(d,cred,'SELECT 1;\n')['error_code']==3118
 assert query(d,"SELECT COUNT(*) FROM mysql.db WHERE User='"+d['username']+"';\n")=='0'
 assert query(d,"SELECT COUNT(*) FROM mysql.user WHERE User='"+d['username']+"' AND account_locked='Y';\n")=='2'
def fault(d,action,cred):
 global flagpath
 path='/etc/panel/mysql/'+d['server_id']+'/databases/'+d['id']+'.json';before=vm('sudo','sha256sum',path).split()[0]
 try:
  flagpath=path;vm('sudo','chattr','+i',path);failed,job=change(d,action,'failed');state['last_fault_job']=job;save();assert failed['status']=='needs_attention' and failed['revision']==d['revision'];assert vm('sudo','sha256sum',path).split()[0]==before
  if action=='recover':locked(d,cred)
  else:assert login(d,cred,'SELECT COUNT(*) FROM notes;\n')['output']=='2'
 finally:vm('sudo','chattr','-i',path);flagpath=''
 p.api('/jobs/'+job+'/retry',{});p.wait(job,timeout=90);return db(d['id']),job
try:
 if 'before' not in state:state['before']=json.loads(vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py'));save()
 sources=json.loads((ROOT/'.local/database-accounts-acceptance.json').read_text())['results'];results=[]
 for source in sources:
  version=source['version'];server=source['account']['server_id']
  f=state['fixtures'].setdefault(version,{})
  for kind in ['main','other']:
   if kind not in f:
    name='recycle_'+kind+'_'+str(int(time.time()));job=p.api('/databases/instances/'+server+'/databases',{'name':name})['job_id'];p.wait(job,timeout=90);f[kind]=next(d['id'] for d in p.api('/databases')['databases'] if d['name']==name and d['server_id']==server);save()
  d=db(f['main']);other=db(f['other'])
  if d['status']=='quarantined':d,_=change(d,'recover')
  cred=credential(d)
  if not f.get('data_ready'):
   sql='CREATE TABLE notes(id INT PRIMARY KEY,msg VARCHAR(100)); INSERT INTO notes VALUES(1,\'回收前数据😀\'),(2,\'保留第二行\'); CREATE VIEW note_view AS SELECT * FROM notes; CREATE PROCEDURE note_count() SELECT COUNT(*) FROM notes;\n'
   result=login(d,cred,sql);assert result['rc']==0,result;f['data_ready']=True;save()
  assert login(d,cred,'SELECT COUNT(*) FROM notes; CALL note_count(); SELECT COUNT(*) FROM note_view;\n')['output']=='2\n2\n2'
  prefix='`'+other['name']+'`.';view='panel_recycle_cross_'+d['id'][:12]
  query(d,'DROP VIEW IF EXISTS '+prefix+'`'+view+'`;\n')
  try:
   query(d,'CREATE DEFINER=\''+d['username']+'\'@\'127.0.0.1\' SQL SECURITY DEFINER VIEW '+prefix+'`'+view+'` AS SELECT * FROM `'+d['name']+'`.notes;\n')
   plan=p.api('/databases/items/'+d['id']+'/removal-plan');assert any(r['kind']=='view' and r['database']==other['name'] for r in plan['references']) and plan['blocked_reasons'],plan
   request('/databases/items/'+d['id']+'/quarantine',{'revision':d['revision'],'confirm_name':d['name']},409)
  finally:query(d,'DROP VIEW IF EXISTS '+prefix+'`'+view+'`;\n')
  external="'"+other['username']+"'@'127.0.0.1'"
  try:
   query(d,'GRANT SELECT ON `'+d['name']+'`.* TO '+external+';\n')
   plan=p.api('/databases/items/'+d['id']+'/removal-plan');assert any(r['kind']=='grant' for r in plan['references']) and plan['blocked_reasons'],plan
   request('/databases/items/'+d['id']+'/quarantine',{'revision':d['revision'],'confirm_name':d['name']},409)
  finally:query(d,'REVOKE SELECT ON `'+d['name']+'`.* FROM '+external+';\n')
  if 'account' not in f:
   name='库依赖验收 '+version+' '+str(int(time.time()));job=p.api('/databases/accounts',{'server_id':server,'name':name,'role':'readonly','database_ids':[d['id']]})['job_id'];p.wait(job,timeout=90);f['account']=next(a['id'] for a in p.api('/databases/accounts') if a['name']==name);save()
  a=c.account(f['account'])
  if a['status']=='quarantined':a,_=c.change(a,'restore')
  app_cred=c.credentials(a['id']);plan=p.api('/databases/items/'+d['id']+'/removal-plan');assert plan['blocked_reasons'] and any(x['id']==a['id'] for x in plan['accounts'])
  request('/databases/items/'+d['id']+'/quarantine',{'revision':d['revision'],'confirm_name':d['name']},409)
  a,account_quarantine=c.change(a,'quarantine');plan=p.api('/databases/items/'+d['id']+'/removal-plan');assert not plan['blocked_reasons'] and any(r['kind']=='recycled_account' for r in plan['references']),plan
  if 'backup' not in f:
   job=p.api('/databases/items/'+d['id']+'/backup',{})['job_id'];p.wait(job,timeout=90);f['backup']=next(b['id'] for b in p.api('/databases')['backups'] if b['database_id']==d['id']);save()
  backup=next(b for b in p.api('/databases')['backups'] if b['id']==f['backup'])
  request('/databases/items/'+d['id']+'/quarantine',{'revision':d['revision'],'confirm_name':'wrong'},400)
  key=str(uuid.uuid4());body={'revision':d['revision'],'confirm_name':d['name']};job=request('/databases/items/'+d['id']+'/quarantine',body,key=key)['job_id'];p.wait(job,timeout=90);d=db(d['id']);assert d['status']=='quarantined';locked(d,cred)
  assert request('/databases/items/'+d['id']+'/quarantine',body,key=key)['job_id']==job
  request('/databases/items/'+d['id']+'/credentials',{},409);request('/databases/items/'+d['id']+'/backup',{},409);request('/databases/instances/'+server+'/databases',{'name':d['name']},409)
  request('/databases/accounts/'+a['id']+'/restore',{'revision':a['revision'],'confirm_name':a['name']},409)
  with p.http.open(p.base+'/api/databases/backups/'+backup['id']+'/download',timeout=30) as response:content=response.read()
  assert len(content)==backup['bytes'] and hashlib.sha256(content).hexdigest()==backup['sha256']
  assert query(d,'SELECT COUNT(*) FROM `'+d['name']+'`.notes;\n')=='2'
  d,recover_fault=fault(d,'recover',cred);assert login(d,cred,'CALL note_count(); SELECT COUNT(*) FROM note_view;\n')['output']=='2\n2';assert credential(d)['password']==cred['password']
  a,account_restore=c.change(a,'restore');assert c.credentials(a['id'])['password']==app_cred['password'];assert c.probe(a,d['name'],'SELECT COUNT(*) FROM notes;\n')['output']=='2'
  a,_=c.change(a,'quarantine');d,quarantine_fault=fault(d,'quarantine',cred);locked(d,cred);d,recover_job=change(d,'recover');a,_=c.change(a,'restore');assert credential(d)['password']==cred['password'];assert login(d,cred,'SELECT COUNT(*) FROM notes;\n')['output']=='2'
  results.append({'version':version,'database':d,'other_database_id':other['id'],'account_id':a['id'],'backup':backup,'quarantine_job':job,'recover_job':recover_job,'account_order_jobs':[account_quarantine,account_restore],'publication_fault_retry_jobs':[recover_fault,quarantine_fault],'data_view_routine_password_preserved':True,'backup_download_while_recycled':True,'account_restore_order_enforced':True,'cross_database_definer_and_external_grant_blocked':True});del cred,app_cred
 after=json.loads(vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py'))
 for key in ['site_configs','php_configs','mysql_services','nginx_config','ingress_listeners']:assert state['before'][key]==after[key],key
 for key in ['mysql_checksums','mysql_account_grants','mysql_metadata_files']:
  for id,v in state['before'][key].items():
   if key=='mysql_checksums':
    assert after[key][id]['identity']==v['identity']
    for table,check in v['tables'].items():assert after[key][id]['tables'][table]==check,(id,table)
   else:assert after[key][id]==v,(key,id)
 (ROOT/'.local/database-recycle-acceptance.json').write_text(json.dumps({'results':results,'old_resources_unchanged':True},ensure_ascii=False,indent=2));print('PASS both MySQL versions: data/backup preserved, account ordering, external reference guards and publication rollback/retry',flush=True)
finally:
 if flagpath:vm('sudo','chattr','-i',flagpath)
 c.close()
