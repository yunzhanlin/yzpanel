"""Real MySQL SQL imports into isolated new databases; never prints SQL data or credentials."""
from panel_client import PanelClient,ROOT
import json,time,uuid,urllib.request,hashlib
p=PanelClient();checkpoint=ROOT/'.local/sql-import-working.json';state=json.loads(checkpoint.read_text()) if checkpoint.exists() else {};results=[]
def save():checkpoint.write_text(json.dumps(state,ensure_ascii=False,indent=2))
def sql(server,statement):
 r=p.vm('sudo','/opt/panel/bin/panel-executor','--database-cli',server,'--','--batch','--skip-column-names',input=statement,check=False)
 if r.returncode:raise RuntimeError('read-only SQL check failed: '+r.stderr[:200])
 return r.stdout.strip()
def stage(server,name,body):
 raw=body.encode();v=p.api('/databases/imports',{'server_id':server,'name':name,'bytes':len(raw)})
 req=urllib.request.Request(p.base+'/api/databases/imports/'+v['id']+'/upload',data=raw,headers={'Content-Type':'application/octet-stream','Origin':p.base,'X-CSRF-Token':p.csrf})
 with p.http.open(req,timeout=60) as r:out=json.load(r)
 assert out['sha256']==hashlib.sha256(raw).hexdigest() and out['bytes']==len(raw)
 return out
try:
 data=p.api('/databases');servers={v:next(s for s in data['servers'] if s['release_id']=='mysql-'+v and s['status']=='running') for v in ['8.0.46','8.4.11']}
 if 'before' not in state:
  state['before']=json.loads(p.vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py').stdout);save()
 for version,server in servers.items():
  key='valid-'+version
  if key not in state:
   name='sql_import_'+str(int(time.time()))+'_'+version.replace('.','')
   body="CREATE TABLE notes(id INT PRIMARY KEY, body TEXT); INSERT INTO notes VALUES(1,'中文导入与 emoji 🌿'),(2,'second');\nDELIMITER $$\nCREATE PROCEDURE count_notes() BEGIN SELECT COUNT(*) FROM notes; END$$\nDELIMITER ;\nCREATE VIEW note_ids AS SELECT id FROM notes;\n"
   v=stage(server['id'],name,body);state[key]=v;save()
  v=state[key]
  if not v.get('job_id'):
   v['job_id']=p.api('/databases/imports/'+v['id']+'/start',{'confirm_name':v['name']})['job_id'];save()
  p.wait(v['job_id'],timeout=90)
  db=next(d for d in p.api('/databases')['databases'] if d['name']==v['name'] and d['server_id']==server['id']);v['database_id']=db['id'];save()
  result=sql(server['id'],f"SELECT COUNT(*),HEX(MAX(CASE WHEN id=1 THEN body END)) FROM `{db['name']}`.notes; CALL `{db['name']}`.count_notes(); SELECT COUNT(*) FROM `{db['name']}`.note_ids;\n")
  assert result.splitlines()[0]=='2\t'+'中文导入与 emoji 🌿'.encode().hex().upper() and result.splitlines()[1:]==['2','2']
  cred=p.api('/databases/items/'+db['id']+'/credentials',{});assert cred['username']==db['username'];del cred
  try:p.api('/databases/imports',{'server_id':server['id'],'name':v['name'],'bytes':5});raise AssertionError('existing DB import allowed')
  except RuntimeError as e:assert '409' in str(e)
  results.append({'version':version,'import_id':v['id'],'database_id':db['id'],'job_id':v['job_id'],'checks':['table rows','Unicode text','delimiter procedure','definer view','application credentials','existing database rejected']})
 after=json.loads(p.vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py').stdout)
 for key in ['site_configs','php_configs','mysql_services','nginx_config','ingress_listeners']:assert state['before'][key]==after[key],key
 for key,value in state['before']['mysql_checksums'].items():
  assert after['mysql_checksums'][key]['identity']==value['identity'],key
  for table,record in value['tables'].items():assert after['mysql_checksums'][key]['tables'][table]==record,table
 (ROOT/'.local/sql-import-acceptance.json').write_text(json.dumps({'results':results,'old_resources_unchanged':True},ensure_ascii=False,indent=2));print('PASS SQL imports on 8.0 and 8.4 with tables, Unicode, routines, views and old resources intact',flush=True)
finally:p.close()
