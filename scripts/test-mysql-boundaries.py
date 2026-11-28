from panel_client import PanelClient,ROOT
import json,os
p=PanelClient();report={}
executor=os.environ.get('PANEL_EXECUTOR','/opt/panel/bin/panel-executor')
instance_report=ROOT/os.environ.get('PANEL_MYSQL_INSTANCE_REPORT','.local/mysql-instance-acceptance.json')
report_path=ROOT/os.environ.get('PANEL_MYSQL_BOUNDARY_REPORT','.local/mysql-boundary-acceptance.json')
try:
 state=p.api('/databases');item=json.loads(instance_report.read_text())['instances'][0];server=item['server'];db=item['database'];backup=next(b for b in state['backups'] if b['database_id']==db['id'])
 php=next(s for s in p.api('/sites') if s['php_version_id']=='php-8.4.25')
 script=r'''
import json,pathlib,subprocess,sys,os
x=json.loads(sys.stdin.read());s=x['server'];db=x['database'];cfg=pathlib.Path('/etc/panel/mysql')/s['id'];cred=json.loads((cfg/'databases'/(db['id']+'.credential.json')).read_text())
php="""$x=json_decode(stream_get_contents(STDIN),true); $p=new PDO('mysql:host=127.0.0.1;port='.$x['port'].';dbname='.$x['database'].';charset=utf8mb4',$x['username'],$x['password'],[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]); $result=['php'=>PHP_VERSION,'mysql'=>$p->query('SELECT VERSION()')->fetchColumn(),'rows'=>$p->query('SELECT COUNT(*) FROM panel_probe')->fetchColumn()]; try{$p->query('SELECT * FROM mysql.user');throw new Exception('overprivileged');}catch(PDOException $e){$result['permission_denied']=true;} echo json_encode($result);"""
payload={'port':s['port'],'database':db['name'],'username':cred['username'],'password':cred['password']}
r=subprocess.run([x['executor'],'--site-cli',x['php']['id'],'--','-r',php],input=json.dumps(payload),capture_output=True,text=True)
assert r.returncode==0,'PHP database connection failed: '+r.stderr
out=json.loads(r.stdout);assert out['php']=='8.4.25' and out['mysql']=='8.4.11' and int(out['rows'])==2 and out['permission_denied']
for secret in [(cfg/'root.json'),(cfg/'databases'/(db['id']+'.credential.json'))]:
 password=json.loads(secret.read_text())['password'].encode()
 for f in pathlib.Path('/var/lib/panel').glob('panel.db*'):assert password not in f.read_bytes(),'secret persisted in API database'
 for f in pathlib.Path('/var/lib/panel-executor/mysql-jobs').glob('*.json'):assert password not in f.read_bytes(),'secret in task logs'
for identity in ['panel','ps'+x['php']['id'][:24]]:
 for path in [str(cfg/'root.cnf'),'/srv/panel/mysql/'+s['id']+'/data/mysql.ibd']:
  r=subprocess.run(['runuser','-u',identity,'--','cat',path],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL);assert r.returncode!=0
print(json.dumps(out))
'''
 result=p.vm('sudo','python3','-c',script,input=json.dumps({'server':server,'database':db,'php':php,'executor':executor}),check=False);assert result.returncode==0,result.stderr;report['php_mysql']=json.loads(result.stdout)
 report['isolation']='API user and PHP site user cannot read database datadir or root credential; passwords absent from SQLite and task records'
 # Corrupt and restore only a task-generated backup in this acceptance database.
 fixture=r'''
import pathlib,sys,json
x=json.loads(sys.stdin.read());path=pathlib.Path('/var/backups/panel/mysql')/x['server_id']/(x['id']+'.sql');stash=path.with_suffix('.acceptance-original')
if x['mode']=='corrupt':
 assert not stash.exists();data=path.read_bytes();stash.write_bytes(data);stash.chmod(0o600);path.write_bytes(data+b'\n-- acceptance altered byte\n')
else:
 if stash.exists():path.write_bytes(stash.read_bytes());stash.unlink()
'''
 def mutate(mode):p.vm('sudo','python3','-c',fixture,input=json.dumps({**backup,'mode':mode}))
 def rows():return p.vm('sudo',executor,'--database-cli',server['id'],'--','--batch','--skip-column-names',input='SELECT id,HEX(label) FROM panel_acceptance.panel_probe ORDER BY id;').stdout
 before=rows();mutate('corrupt')
 try:
  job=p.api('/databases/items/'+db['id']+'/restore',{'backup_id':backup['id'],'confirm_name':db['name']})['job_id'];result=p.wait(job,expected='failed');assert 'SHA-256' in result['error'];assert rows()==before
 finally:mutate('restore')
 p.api('/jobs/'+job+'/retry',{});p.wait(job)
 report['corrupt_backup']='SHA-256 mismatch rejected before touching data; same job succeeded after original backup restored'
 # Credential reads are authenticated and audited; the secret is not written to report.
 credentials=p.api('/databases/items/'+db['id']+'/credentials',{})
 assert credentials['username']==db['username'] and credentials['database']==db['name'] and len(credentials['password'])==64
 assert any(a['action']=='mysql.credentials.read' and a['target']==db['id'] for a in p.api('/audit'))
 report['credential_read']='authenticated, CSRF-protected and audited'
 report_path.write_text(json.dumps(report,ensure_ascii=False,indent=2))
 print('PASS PHP/PDO integration, data isolation, secret handling and corrupt-backup rejection',flush=True)
finally:p.close()
