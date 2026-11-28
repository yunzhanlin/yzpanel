"""Both-version SQL permission failures and durable import restart/kill recovery."""
from panel_client import PanelClient,ROOT
import json,time,uuid,urllib.request,hashlib
p=PanelClient();checkpoint=ROOT/'.local/sql-import-recovery-working.json';state=json.loads(checkpoint.read_text()) if checkpoint.exists() else {};report=[]
def save():checkpoint.write_text(json.dumps(state,ensure_ascii=False,indent=2))
def vm(*args,input=None):
 r=p.vm(*args,input=input,check=False)
 if r.returncode:raise RuntimeError('VM command failed: '+r.stderr[:400])
 return r.stdout

def stage(server,name,body):
 raw=body.encode();v=p.api('/databases/imports',{'server_id':server,'name':name,'bytes':len(raw)})
 req=urllib.request.Request(p.base+'/api/databases/imports/'+v['id']+'/upload',data=raw,headers={'Content-Type':'application/octet-stream','Origin':p.base,'X-CSRF-Token':p.csrf})
 with p.http.open(req,timeout=60) as r:out=json.load(r)
 assert out['sha256']==hashlib.sha256(raw).hexdigest()
 out['job_id']=p.api('/databases/imports/'+v['id']+'/start',{'confirm_name':name})['job_id'];return out

def query(s,sql):return vm('sudo','/opt/panel/bin/panel-executor','--database-cli',s,'--','--batch','--skip-column-names',input=sql).strip()
def database(v):return next(d for d in p.api('/databases')['databases'] if d['server_id']==v['server_id'] and d['name']==v['name'])
def denied_credentials(v):
 try:p.api('/databases/items/'+database(v)['id']+'/credentials',{});raise AssertionError('unpublished credentials exposed')
 except RuntimeError as e:assert '409' in str(e)
def wait_sleep(v):
 until=time.monotonic()+40
 while time.monotonic()<until:
  if query(v['server_id'],"SELECT COUNT(*) FROM information_schema.PROCESSLIST WHERE USER LIKE 'db_%' AND INFO LIKE 'SELECT SLEEP%';\n")!='0':return
  time.sleep(.2)
 raise RuntimeError('import never reached SQL sleep')
try:
 if 'before' not in state:state['before']=json.loads(vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py'));save()
 servers={v:next(s for s in p.api('/databases')['servers'] if s['release_id']=='mysql-'+v and s['status']=='running') for v in ['8.0.46','8.4.11']}
 vm('sudo','python3','-',input="from pathlib import Path\np=Path('/opt/panel/test-tools/import-source-fixture.sql');p.write_text('CREATE TABLE source_escape(id INT);\\n');p.chmod(0o644)\n")
 cases={'syntax':"CREATE TABLE partial_data(id INT); INSERT INTO partial_data VALUES(1); THIS IS INVALID SQL;\n",'cross_database':"CREATE TABLE mysql.import_escape(id INT);\n",'global_grant':"CREATE USER 'panel_import_escape'@'localhost' IDENTIFIED BY 'test-only-never-created';\n",'shell':"\\! /bin/true\n",'source':"source /opt/panel/test-tools/import-source-fixture.sql\n",'local_infile':"CREATE TABLE uploads(line TEXT); LOAD DATA LOCAL INFILE '/etc/passwd' INTO TABLE uploads;\n",'root_definer':"CREATE DEFINER='root'@'localhost' VIEW forbidden AS SELECT 1;\n"}
 for version,server in servers.items():
  for kind,body in cases.items():
   key=version+'-'+kind
   if key not in state:state[key]=stage(server['id'],'sql_fail_'+str(int(time.time()))+'_'+uuid.uuid4().hex[:4],body);save()
   v=state[key];j=p.wait(v['job_id'],expected='failed',timeout=60);denied_credentials(v)
   assert 'SQL 导入或认证失败' in j['error'],j['error']
   assert query(server['id'],"SELECT COUNT(*) FROM mysql.user WHERE User='panel_import_escape';\n")=='0'
   report.append({'version':version,'case':kind,'job_id':v['job_id'],'state':j['state'],'error':j['error']})
 # API restart resumes the original detached task and file identity.
 server=servers['8.4.11'];key='api_restart'
 if key not in state:
  state[key]=stage(server['id'],'sql_resume_'+str(int(time.time())),"CREATE TABLE resume_probe(id INT PRIMARY KEY); INSERT INTO resume_probe VALUES(1); SELECT SLEEP(18); INSERT INTO resume_probe VALUES(2);\n");save()
  v=state[key];wait_sleep(v);denied_credentials(v)
  # Observe only executable path and OS user, not client arguments or SQL data.
  observation=vm('sudo','python3','-',input="import subprocess,json,pathlib,pwd\nxs=[]\nfor p in pathlib.Path('/proc').iterdir():\n if not p.name.isdigit():continue\n try:\n  exe=str((p/'exe').readlink());uid=p.stat().st_uid\n  if exe.endswith('/bin/mysql') and pwd.getpwuid(uid).pw_name=='panel-import':xs.append({'binary':exe,'uid':uid,'user':'panel-import'})\n except (OSError,KeyError):pass\nprint(json.dumps(xs))\n")
  state['observed_import_clients']=json.loads(observation);assert state['observed_import_clients'];save();vm('sudo','systemctl','restart','panel');time.sleep(1)
 v=state[key];p.wait(v['job_id'],timeout=90);assert query(v['server_id'],f"SELECT GROUP_CONCAT(id ORDER BY id) FROM `{v['name']}`.resume_probe;\n")=='1,2'
 # A killed executor keeps the partial resource unpublished; retry resets only it.
 key='killed_job'
 if key not in state:
  state[key]=stage(server['id'],'sql_retry_'+str(int(time.time())),"CREATE TABLE retry_probe(id INT PRIMARY KEY); INSERT INTO retry_probe VALUES(1); SELECT SLEEP(15); INSERT INTO retry_probe VALUES(2);\n");save()
  v=state[key];wait_sleep(v);denied_credentials(v);vm('sudo','systemctl','kill','--signal=KILL','panel-mysql-job@'+v['job_id']+'.service');p.wait(v['job_id'],expected='failed',timeout=60);denied_credentials(v)
  state['partial_rows']=query(v['server_id'],f"SELECT COUNT(*) FROM `{v['name']}`.retry_probe;\n");assert state['partial_rows']=='1';save()
  p.api('/jobs/'+v['job_id']+'/retry',{});state['retried']=True;save()
 v=state[key];p.wait(v['job_id'],timeout=90);assert query(v['server_id'],f"SELECT GROUP_CONCAT(id ORDER BY id) FROM `{v['name']}`.retry_probe;\n")=='1,2'
 after=json.loads(vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py'))
 for key in ['site_configs','php_configs','mysql_services','nginx_config','ingress_listeners']:assert state['before'][key]==after[key],key
 for key,value in state['before']['mysql_checksums'].items():
  assert after['mysql_checksums'][key]['identity']==value['identity'],key
  for table,record in value['tables'].items():assert after['mysql_checksums'][key]['tables'][table]==record,table
 (ROOT/'.local/sql-import-recovery-acceptance.json').write_text(json.dumps({'rejections':report,'api_restart_job':state['api_restart']['job_id'],'killed_retry_job':state['killed_job']['job_id'],'partial_rows':state['partial_rows'],'observed_import_clients':state['observed_import_clients'],'old_resources_unchanged':True},ensure_ascii=False,indent=2));print('PASS both-version SQL permissions and client command boundaries, API restart, killed job retry and old resource checks',flush=True)
finally:p.close()
