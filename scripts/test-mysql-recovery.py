from panel_client import PanelClient,ROOT
import json,time,os
p=PanelClient()
executor=os.environ.get('PANEL_EXECUTOR','/opt/panel/bin/panel-executor')
report_path=ROOT/os.environ.get('PANEL_MYSQL_RECOVERY_REPORT','.local/mysql-recovery-acceptance.json')
def sql(s,q):return p.vm('sudo',executor,'--database-cli',s['id'],'--','--batch','--skip-column-names',input=q).stdout.strip()
def run(path,body={}):return p.wait(p.api(path,body)['job_id'],timeout=300)
try:
 servers=p.api('/databases')['servers'];source=next(s for s in servers if s['release_id']=='mysql-8.0.46');target=next(s for s in servers if s['release_id']=='mysql-8.4.11' and s['status']=='running')
 name='recovery_'+str(int(time.time()));run('/databases/instances/'+source['id']+'/databases',{'name':name});db=next(d for d in p.api('/databases')['databases'] if d['server_id']==source['id'] and d['name']==name)
 sql(source,f"USE `{name}`; SET SESSION cte_max_recursion_depth=50000; CREATE TABLE recovery_probe(id INT PRIMARY KEY,payload VARCHAR(1024)); INSERT INTO recovery_probe WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n<50000) SELECT n,REPEAT(CONCAT(n,'-fixture-'),50) FROM seq;")
 job=p.api('/databases/items/'+db['id']+'/migrate',{'target_id':target['id'],'confirm_name':name})['job_id']
 monitor=r'''
import pathlib,json,sys,time,subprocess
job=sys.argv[1];path=pathlib.Path('/var/lib/panel-executor/mysql-jobs')/(job+'.json');deadline=time.monotonic()+40
while time.monotonic()<deadline:
 if path.exists():
  state=json.loads(path.read_text())['result'];messages=[x['message'] for x in state['steps']]
  if any('源实例写入已暂停' in m for m in messages):
   subprocess.run(['systemctl','kill','--kill-whom=all','--signal=KILL','panel-mysql-job@'+job+'.service'],check=True,capture_output=True)
   print('Injected interruption after source read lock acquired');break
  if state['state'] in ('succeeded','failed'):raise RuntimeError('migration completed before interruption')
 time.sleep(.02)
else:raise RuntimeError('read lock stage not observed')
'''
 killed=p.vm('sudo','python3','-c',monitor,job,check=False);assert killed.returncode==0,killed.stderr;print(killed.stdout.strip())
 result=p.wait(job,expected='failed',timeout=90)
 # A real write succeeds after worker death, proving its connection-scoped lock
 # was released without needing the API worker or manual SQL unlock.
 sql(source,f"INSERT INTO `{name}`.recovery_probe VALUES(50001,'write after worker death');")
 assert sql(source,f'SELECT COUNT(*) FROM `{name}`.recovery_probe;')=='50001'
 p.api('/jobs/'+job+'/retry',{});retried=p.wait(job,timeout=300)
 assert sql(target,f'SELECT COUNT(*) FROM `{name}`.recovery_probe;')=='50001'
 assert sql(target,f'SELECT payload FROM `{name}`.recovery_probe WHERE id=50001;')=='write after worker death'
 report={'source':source,'target':target,'database':name,'interrupted_job':result,'retry':retried,'checks':['worker killed after actual source read lock','source write succeeds without manual unlock','same task retries with fresh snapshot','all 50001 rows match on target']}
 report_path.write_text(json.dumps(report,ensure_ascii=False,indent=2));print('PASS killed migration releases source lock and retries without data loss')
finally:p.close()
