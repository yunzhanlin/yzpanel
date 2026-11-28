from panel_client import PanelClient,ROOT
import json,time,os
p=PanelClient();report={'instances':[],'checks':[]}
executor=os.environ.get('PANEL_EXECUTOR','/opt/panel/bin/panel-executor')
report_path=ROOT/os.environ.get('PANEL_MYSQL_INSTANCE_REPORT','.local/mysql-instance-acceptance.json')
root_prefix=[] if os.environ.get('PANEL_VM_LOCAL')=='1' and os.geteuid()==0 else ['sudo']
def sql(server,query):
 return p.vm(*root_prefix,executor,'--database-cli',server['id'],'--','--batch','--skip-column-names','--default-character-set=utf8mb4',input=query).stdout.strip()
def run(path,body={}):return p.wait(p.api(path,body)['job_id'],timeout=300)
try:
 for i,release in enumerate(['mysql-8.4.11','mysql-8.0.46']):
  servers=p.api('/databases')['servers'];server=next((s for s in servers if s['name']=='验收 '+release),None)
  if not server:
   run('/databases/instances',{'name':'验收 '+release,'release_id':release,'port':13306+i})
   server=next(s for s in p.api('/databases')['servers'] if s['name']=='验收 '+release)
  assert sql(server,'SELECT VERSION();')==release.replace('mysql-','')
  db=next((d for d in p.api('/databases')['databases'] if d['server_id']==server['id'] and d['name']=='panel_acceptance'),None)
  if not db:
   run('/databases/instances/'+server['id']+'/databases',{'name':'panel_acceptance'})
   db=next(d for d in p.api('/databases')['databases'] if d['server_id']==server['id'] and d['name']=='panel_acceptance')
  # These tables belong only to this explicitly named development fixture.
  sql(server,"USE panel_acceptance; CREATE TABLE IF NOT EXISTS panel_probe(id INT PRIMARY KEY,label VARCHAR(120) NOT NULL) ENGINE=InnoDB; REPLACE INTO panel_probe VALUES (1,'中文备份 "+release+"'),(2,'isolated instance'); CREATE OR REPLACE VIEW panel_probe_view AS SELECT id,label FROM panel_probe; SELECT COUNT(*) FROM panel_probe;")
  sibling=next((d for d in p.api('/databases')['databases'] if d['server_id']==server['id'] and d['name']=='panelxacceptance'),None)
  if not sibling:run('/databases/instances/'+server['id']+'/databases',{'name':'panelxacceptance'})
  sql(server,"CREATE TABLE IF NOT EXISTS panelxacceptance.panel_probe(id INT PRIMARY KEY); REPLACE INTO panelxacceptance.panel_probe VALUES (99);")
  before=sql(server,'SELECT id,label FROM panel_acceptance.panel_probe ORDER BY id;')
  bjob=run('/databases/items/'+db['id']+'/backup')
  backup=next(b for b in p.api('/databases')['backups'] if b['database_id']==db['id'])
  sql(server,"UPDATE panel_acceptance.panel_probe SET label='changed after backup' WHERE id=1;")
  assert sql(server,'SELECT id,label FROM panel_acceptance.panel_probe ORDER BY id;')!=before
  run('/databases/items/'+db['id']+'/restore',{'backup_id':backup['id'],'confirm_name':db['name']})
  assert sql(server,'SELECT id,label FROM panel_acceptance.panel_probe ORDER BY id;')==before
  assert sql(server,'SELECT COUNT(*) FROM panel_acceptance.panel_probe_view;')=='2'
  report['instances'].append({'server':server,'database':db,'backup':backup,'rows':before})
  report_path.write_text(json.dumps(report,ensure_ascii=False,indent=2))
  print('PASS',release,'exact SQL version, independent database, UTF-8 data and view backup/restore',flush=True)
 a,b=report['instances'];assert a['server']['id']!=b['server']['id'] and a['server']['port']!=b['server']['port']
 run('/databases/instances/'+a['server']['id']+'/stop')
 assert sql(b['server'],'SELECT COUNT(*) FROM panel_acceptance.panel_probe;')=='2'
 run('/databases/instances/'+a['server']['id']+'/start')
 assert sql(a['server'],'SELECT id,label FROM panel_acceptance.panel_probe ORDER BY id;')==a['rows']
 report['checks']+=['two versions coexist','stopping one preserves other','restart preserves data']
 # Connection files are created privately in the VM. No passwords are output.
 script=r'''
import json,pathlib,subprocess,tempfile,sys
s=json.loads(sys.stdin.read());cfg=pathlib.Path('/etc/panel/mysql')/s['server']['id'];db=s['database'];cred=json.loads((cfg/'databases'/(db['id']+'.credential.json')).read_text());version=s['server']['release_id'].removeprefix('mysql-');prefix='/opt/panel/runtimes/mysql/'+version
with tempfile.NamedTemporaryFile(mode='w',prefix='panel-mysql-acceptance-',delete=True) as f:
 f.write('[client]\nuser='+cred['username']+'\npassword='+cred['password']+'\nprotocol=TCP\nhost=127.0.0.1\nport='+str(s['server']['port'])+'\n');f.flush()
 def query(sql):return subprocess.run([prefix+'/bin/mysql','--defaults-file='+f.name,'--batch','--skip-column-names'],input=sql,text=True,capture_output=True,env={'PATH':'/usr/bin:/bin','LD_LIBRARY_PATH':prefix+'/lib/private:'+prefix+'/lib'})
 own=query('SELECT COUNT(*) FROM panel_acceptance.panel_probe;');assert own.returncode==0,own.stderr
 denied=query('SELECT COUNT(*) FROM mysql.user;');assert denied.returncode!=0 and ('1142' in denied.stderr or '1044' in denied.stderr)
 # partial_revokes=ON makes underscore in schema privileges literal.
 denied=query('SELECT COUNT(*) FROM panelxacceptance.panel_probe;');assert denied.returncode!=0 and ('1142' in denied.stderr or '1044' in denied.stderr)
 print('PASS application account SQL and cross-database rejection')
'''
 for item in report['instances']:print(p.vm(*root_prefix,'python3','-c',script,input=json.dumps(item)).stdout.strip())
 report['checks'].append('private application credentials work; system and other database access denied')
 report['actual']=p.api('/databases')['actual']
 report_path.write_text(json.dumps(report,ensure_ascii=False,indent=2))
 print('PASS all MySQL instance acceptance',flush=True)
finally:p.close()
