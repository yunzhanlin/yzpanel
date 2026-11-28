"""Account scope changes, live-connection disable, publication fault/retry and idempotency."""
from account_acceptance import AccountAcceptance,ROOT
import json,time,uuid,urllib.request,urllib.error,hashlib
c=AccountAcceptance();p=c.p;checkpoint=ROOT/'.local/database-accounts-recovery-working.json';state=json.loads(checkpoint.read_text()) if checkpoint.exists() else {}
def save():checkpoint.write_text(json.dumps(state,ensure_ascii=False,indent=2))
def vm(*args,input=None):
 r=p.vm(*args,input=input,check=False)
 if r.returncode:raise RuntimeError('acceptance VM action failed: '+r.stderr[:250])
 return r.stdout

def request(path,body,key,expected=202):
 req=urllib.request.Request(p.base+'/api'+path,data=json.dumps(body).encode(),headers={'Content-Type':'application/json','Origin':p.base,'X-CSRF-Token':p.csrf,'Idempotency-Key':key})
 try:r=p.http.open(req,timeout=30)
 except urllib.error.HTTPError as e:r=e
 with r:assert r.status==expected,(r.status,expected);return json.load(r)
def root_query(server,statement):return vm('sudo','/opt/panel/bin/panel-executor','--database-cli',server,'--','--batch','--skip-column-names',input=statement).strip()
BACKGROUND=r'''
import sys,json,os,pwd,fcntl,subprocess,pathlib
v=json.load(sys.stdin);c=v['credential'];u=pwd.getpwnam('panel-import');fd=os.memfd_create('panel-held-account',os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
os.write(fd,('[client]\nuser='+c['username']+'\npassword='+c['password']+'\nprotocol=TCP\nhost=127.0.0.1\nport='+str(c['port'])+'\n').encode());os.fchown(fd,u.pw_uid,u.pw_gid);os.fchmod(fd,0o400);fcntl.fcntl(fd,fcntl.F_ADD_SEALS,fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_SEAL)
folder=pathlib.Path('/var/lib/panel-executor/account-acceptance');folder.mkdir(mode=0o700,exist_ok=True);path=folder/(v['id']+'.log');out=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600);prefix='/opt/panel/runtimes/mysql/'+v['version']
def drop():os.setgroups([]);os.setgid(u.pw_gid);os.setuid(u.pw_uid)
p=subprocess.Popen([prefix+'/bin/mysql','--defaults-file=/proc/self/fd/'+str(fd),'--batch','--binary-mode','--skip-reconnect','--database='+v['database']],stdin=subprocess.PIPE,stdout=out,stderr=out,pass_fds=(fd,),preexec_fn=drop,start_new_session=True,env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','MYSQL_HISTFILE':'/dev/null','LD_LIBRARY_PATH':prefix+'/lib/private:'+prefix+'/lib'})
p.stdin.write(b'SELECT SLEEP(90);\n');p.stdin.close();os.close(fd);os.close(out);print(json.dumps({'pid':p.pid,'log':str(path),'user':'panel-import'}))
'''
flagpath=''
try:
 base=next(r for r in json.loads((ROOT/'.local/database-accounts-acceptance.json').read_text())['results'] if r['version']=='8.4.11');a=c.account(base['account']['id']);data=p.api('/databases');dbs={d['id']:d for d in data['databases']};primary=dbs[a['database_ids'][0]];secondary=next(d for d in data['databases'] if d['server_id']==a['server_id'] and d['status']=='ready' and d['name'].startswith('ui_sql_'));foreign=next(d for d in data['databases'] if d['server_id']!=a['server_id'] and d['status']=='ready')
 if 'before' not in state:state['before']=json.loads(vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py'));save()
 if a['database_ids']!=[primary['id']] or a['role']!='readonly':a,_=c.change(a,'permissions',role='readonly',database_ids=[primary['id']])
 denied=c.probe(a,secondary['name'],'SELECT DATABASE();\n');assert denied['rc']!=0 and denied['error_code']==1044,denied
 a,multi_job=c.change(a,'permissions',role='readonly',database_ids=[primary['id'],secondary['id']]);assert c.probe(a,secondary['name'],'SELECT COUNT(*) FROM messages;\n')['output']=='1'
 a,revoke_job=c.change(a,'permissions',role='readonly',database_ids=[primary['id']]);assert c.probe(a,secondary['name'],'SELECT 1;\n')['error_code']==1044
 request('/databases/accounts/'+a['id']+'/permissions',{'revision':a['revision'],'confirm_name':a['name'],'role':'readonly','database_ids':[foreign['id']]},str(uuid.uuid4()),409)
 # Idempotency returns the original task, while a changed scope is rejected.
 if 'idempotent' not in state:
  body={'server_id':a['server_id'],'name':'幂等账号 '+str(int(time.time())),'role':'readonly','database_ids':[primary['id']]};state['idempotent']={'body':body,'key':str(uuid.uuid4())};save()
 idem=state['idempotent'];j=request('/databases/accounts',idem['body'],idem['key'])['job_id'];assert request('/databases/accounts',idem['body'],idem['key'])['job_id']==j;request('/databases/accounts',{**idem['body'],'role':'manager'},idem['key'],409);p.wait(j,timeout=90);assert request('/databases/accounts',idem['body'],idem['key'])['job_id']==j
 # Hold one authenticated direct connection, then stop it through the real account job.
 held=json.loads(vm('sudo','python3','-c',BACKGROUND,input=json.dumps({'credential':c.credentials(a['id']),'id':uuid.uuid4().hex,'version':'8.4.11','database':primary['name']})));state['held_connection']=held;save()
 deadline=time.monotonic()+15
 while root_query(a['server_id'],"SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE USER='"+a['username']+"' AND INFO='SELECT SLEEP(90)';\n")!='1':
  assert time.monotonic()<deadline,'held connection not visible';time.sleep(.2)
 a,disable_job=c.change(a,'disable');assert root_query(a['server_id'],"SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE USER='"+a['username']+"';\n")=='0'
 log=vm('sudo','cat',held['log']);assert 'Lost connection' in log or 'ERROR 2013' in log,log
 a,enable_job=c.change(a,'enable')
 # Make only this account's old manifest immutable. SQL changes can occur, but
 # final publication must fail; old metadata still refers to the old credential.
 manifest='/etc/panel/mysql/'+a['server_id']+'/accounts/'+a['id']+'/manifest.json';flagpath=manifest
 old=c.credentials(a['id']);old_meta_sha=vm('sudo','python3','-c',"import pathlib,hashlib;print(hashlib.sha256(pathlib.Path("+repr(manifest)+").read_bytes()).hexdigest())").strip()
 vm('sudo','chattr','+i',manifest)
 fault_job=p.api('/databases/accounts/'+a['id']+'/rotate-password',{'revision':a['revision'],'confirm_name':a['name']})['job_id'];state['publication_job']=fault_job;save();p.wait(fault_job,expected='failed',timeout=90)
 assert vm('sudo','python3','-c',"import pathlib,hashlib;print(hashlib.sha256(pathlib.Path("+repr(manifest)+").read_bytes()).hexdigest())").strip()==old_meta_sha
 try:c.credentials(a['id']);raise AssertionError('uncommitted credential exposed')
 except RuntimeError as e:assert '409' in str(e)
 candidate=manifest.removesuffix('manifest.json')+'pending-'+fault_job+'.json'
 candidate_sha=vm('sudo','python3','-c',"import pathlib,json,hashlib;v=json.loads(pathlib.Path("+repr(candidate)+").read_text());print(hashlib.sha256(v['password'].encode()).hexdigest())").strip()
 restored=c.probe(a,primary['name'],'SELECT 1;\n',credential=old);assert restored['rc']==0 and restored['output']=='1',restored
 vm('sudo','chattr','-i',manifest);flagpath='';p.api('/jobs/'+fault_job+'/retry',{});p.wait(fault_job,timeout=90);a=c.account(a['id']);new=c.credentials(a['id']);assert hashlib.sha256(new['password'].encode()).hexdigest()==candidate_sha and new['password']!=old['password'];assert c.probe(a,primary['name'],'SELECT COUNT(*) FROM notes;\n',credential=new)['output']=='2';del old,new
 after=json.loads(vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py'))
 for key in ['site_configs','php_configs','mysql_services','nginx_config','ingress_listeners']:assert state['before'][key]==after[key],key
 for key,v in state['before']['mysql_checksums'].items():assert after['mysql_checksums'][key]==v,key
 report={'account_id':a['id'],'multi_database_jobs':[multi_job,revoke_job],'idempotency_job':j,'held_connection':held,'disable_enable_jobs':[disable_job,enable_job],'publication_failure_retry_job':fault_job,'candidate_password_sha256':candidate_sha,'old_metadata_preserved_on_failure':True,'old_password_restored_on_failure':True,'old_resources_unchanged':True,'account':a};(ROOT/'.local/database-accounts-recovery-acceptance.json').write_text(json.dumps(report,ensure_ascii=False,indent=2));print('PASS multi-database grants, idempotency, live connection termination and immutable-manifest password publication rollback/retry',flush=True)
finally:
 if flagpath:vm('sudo','chattr','-i',flagpath)
 c.close()
