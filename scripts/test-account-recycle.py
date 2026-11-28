"""Real account recycle/restore, DEFINER reference guards and publication fault recovery."""
from account_acceptance import AccountAcceptance,ROOT
import json,time,uuid,urllib.request,urllib.error
c=AccountAcceptance();p=c.p;checkpoint=ROOT/'.local/account-recycle-working.json'
state=json.loads(checkpoint.read_text()) if checkpoint.exists() else {'accounts':{}}
flagpath=''
def save():checkpoint.write_text(json.dumps(state,ensure_ascii=False,indent=2))
def vm(*args,input=None):
 r=p.vm(*args,input=input,check=False)
 if r.returncode:raise RuntimeError('VM acceptance command failed: '+r.stderr[:200])
 return r.stdout.strip()
def query(a,sql):return vm('sudo','/opt/panel/bin/panel-executor','--database-cli',a['server_id'],'--','--batch','--skip-column-names',input=sql)
def request(path,body,status=202,key=None):
 req=urllib.request.Request(p.base+'/api'+path,data=json.dumps(body).encode(),headers={'Content-Type':'application/json','Origin':p.base,'X-CSRF-Token':p.csrf,'Idempotency-Key':key or str(uuid.uuid4())})
 try:r=p.http.open(req,timeout=30)
 except urllib.error.HTTPError as e:r=e
 with r:
  assert r.status==status,(path,r.status,status)
  return json.load(r)
def locked(a,credential,db):
 assert c.probe(a,db['name'],'SELECT 1;\n',credential=credential)['error_code']==3118
 assert query(a,"SELECT COUNT(*) FROM mysql.user WHERE User='"+a['username']+"' AND account_locked='Y';\n")=='2'
 assert query(a,"SELECT COUNT(*) FROM mysql.db WHERE User='"+a['username']+"';\n")=='0'
def fault(a,action,credential,db):
 global flagpath
 manifest='/etc/panel/mysql/'+a['server_id']+'/accounts/'+a['id']+'/manifest.json'
 original=vm('sudo','sha256sum',manifest).split()[0]
 try:
  flagpath=manifest;vm('sudo','chattr','+i',manifest)
  job=request('/databases/accounts/'+a['id']+'/'+action,{'revision':a['revision'],'confirm_name':a['name']})['job_id'];state['last_fault_job']=job;save();p.wait(job,expected='failed',timeout=90)
  assert vm('sudo','sha256sum',manifest).split()[0]==original
  request('/databases/accounts/'+a['id']+'/credentials',{},409)
  if action=='quarantine':assert c.probe(a,db['name'],'SELECT 1;\n',credential=credential)['output']=='1'
  else:locked(a,credential,db)
 finally:
  vm('sudo','chattr','-i',manifest);flagpath=''
 p.api('/jobs/'+job+'/retry',{});p.wait(job,timeout=90)
 return c.account(a['id']),job
try:
 if 'before' not in state:state['before']=json.loads(vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py'));save()
 fixtures=json.loads((ROOT/'.local/database-accounts-acceptance.json').read_text())['results'];dbs={d['id']:d for d in p.api('/databases')['databases']};results=[]
 for fixture in fixtures:
  version=fixture['version'];base=c.account(fixture['account']['id']);db=dbs[base['database_ids'][0]]
  if version not in state['accounts']:
   name='回收验收 '+version+' '+str(int(time.time()));job=p.api('/databases/accounts',{'server_id':base['server_id'],'name':name,'role':'readonly','database_ids':[db['id']]})['job_id'];p.wait(job,timeout=90);a=next(a for a in p.api('/databases/accounts') if a['name']==name);state['accounts'][version]=a['id'];save()
  a=c.account(state['accounts'][version])
  if a['status']=='quarantined':a,_=c.change(a,'restore')
  if not a['enabled']:a,_=c.change(a,'enable')
  assert a['status']=='ready' and a['role']=='readonly'
  credential=c.credentials(a['id']);plan=p.api('/databases/accounts/'+a['id']+'/removal-plan');assert not plan['blocked_reasons'] and not plan['references']
  request('/databases/accounts/'+a['id']+'/quarantine',{'revision':a['revision'],'confirm_name':'wrong'},400)
  request('/databases/accounts/'+a['id']+'/quarantine',{'revision':a['revision']-1,'confirm_name':a['name']},409)
  # All four DEFINER object kinds must block, even though these objects are not
  # represented in panel metadata. Only this script's unique temporary names are used.
  suffix=a['id'][:12];prefix='`'+db['name']+'`.';identity="'"+a['username']+"'@'127.0.0.1'"
  objects={k:'panel_recycle_'+k+'_'+suffix for k in ['view','routine','trigger','event']}
  cleanup='\n'.join('DROP '+{'view':'VIEW','routine':'PROCEDURE','trigger':'TRIGGER','event':'EVENT'}[k]+' IF EXISTS '+prefix+'`'+v+'`;' for k,v in objects.items())
  query(a,cleanup)
  try:
   query(a,'CREATE DEFINER='+identity+' SQL SECURITY DEFINER VIEW '+prefix+'`'+objects['view']+'` AS SELECT id FROM '+prefix+'`notes`;\nCREATE DEFINER='+identity+' PROCEDURE '+prefix+'`'+objects['routine']+'`() SELECT 1;\nCREATE DEFINER='+identity+' TRIGGER '+prefix+'`'+objects['trigger']+'` BEFORE INSERT ON '+prefix+'`notes` FOR EACH ROW SET NEW.id=NEW.id;\nCREATE DEFINER='+identity+' EVENT '+prefix+'`'+objects['event']+'` ON SCHEDULE AT CURRENT_TIMESTAMP + INTERVAL 1 YEAR DISABLE DO SELECT 1;\n')
   blocked=p.api('/databases/accounts/'+a['id']+'/removal-plan');assert {r['kind'] for r in blocked['references']}==set(objects) and blocked['blocked_reasons'],blocked
   request('/databases/accounts/'+a['id']+'/quarantine',{'revision':a['revision'],'confirm_name':a['name']},409)
   assert c.account(a['id'])['status']=='ready' and c.account(a['id'])['revision']==a['revision']
  finally:query(a,cleanup)
  key=str(uuid.uuid4());body={'revision':a['revision'],'confirm_name':a['name']};job=request('/databases/accounts/'+a['id']+'/quarantine',body,key=key)['job_id'];p.wait(job,timeout=90);a=c.account(a['id']);assert a['status']=='quarantined' and a['enabled'];locked(a,credential,db)
  assert request('/databases/accounts/'+a['id']+'/quarantine',body,key=key)['job_id']==job
  request('/databases/accounts/'+a['id']+'/credentials',{},409)
  for action in ['enable','disable','rotate-password','permissions']:
   request('/databases/accounts/'+a['id']+'/'+action,{'revision':a['revision'],'confirm_name':a['name'],'role':'manager','database_ids':[db['id']]},409)
  a,restore_job=c.change(a,'restore');assert c.credentials(a['id'])['password']==credential['password'];assert c.probe(a,db['name'],'SELECT COUNT(*) FROM notes;\n',credential=credential)['output']=='2'
  a,disable_job=c.change(a,'disable');a,disabled_recycle=c.change(a,'quarantine');locked(a,credential,db);a,disabled_restore=c.change(a,'restore');assert not a['enabled'] and c.probe(a,db['name'],'SELECT 1;\n',credential=credential)['error_code']==3118;a,enable_job=c.change(a,'enable')
  a,quarantine_fault=fault(a,'quarantine',credential,db);locked(a,credential,db)
  a,restore_fault=fault(a,'restore',credential,db);assert a['status']=='ready' and a['enabled'];assert c.credentials(a['id'])['password']==credential['password'];assert c.probe(a,db['name'],'SELECT COUNT(*) FROM notes;\n',credential=credential)['output']=='2'
  results.append({'version':version,'account':a,'reference_types_blocked':sorted(objects),'quarantine_job':job,'restore_job':restore_job,'disabled_jobs':[disable_job,disabled_recycle,disabled_restore,enable_job],'publication_fault_retry_jobs':[quarantine_fault,restore_fault],'original_password_and_data_preserved':True,'ordinary_actions_cannot_restore':True})
  del credential
 after=json.loads(vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py'))
 for key in ['site_configs','php_configs','mysql_services','nginx_config','ingress_listeners']:assert state['before'][key]==after[key],key
 for key in ['mysql_checksums','mysql_account_grants','mysql_metadata_files']:
  for id,v in state['before'][key].items():assert after[key][id]==v,(key,id)
 report={'results':results,'old_resources_unchanged':True};(ROOT/'.local/account-recycle-acceptance.json').write_text(json.dumps(report,ensure_ascii=False,indent=2));print('PASS both MySQL versions: DEFINER guards, recycle/restore, disabled state, immutable publication rollback and same-task retry',flush=True)
finally:
 if flagpath:vm('sudo','chattr','-i',flagpath)
 c.close()
