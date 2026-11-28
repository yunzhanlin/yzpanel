#!/usr/bin/env python3
import json,sys,time,pathlib
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from panel_client import PanelClient
p=PanelClient(); stamp=hex(int(time.time()*1000))[2:]; report={'checks':[]}; instance=database=schedule=remote=None

def sql(text,check=True):
 c=p.api('/mariadb/databases/'+database['id']+'/credentials',{})
 return p.vm('sudo','env','MYSQL_PWD='+c['password'],'/opt/panel/runtimes/mariadb/11.8.9/bin/mariadb','--protocol=TCP','-h127.0.0.1','-P'+str(instance['port']),'-u'+c['username'],database['name'],'-N','-e',text,check=check)
def wait_run():
 queued=p.api('/schedules/'+schedule['id']+'/run',{})
 deadline=time.time()+120; run=copy=None
 while time.time()<deadline:
  runs=p.api('/schedules/runs?limit=100')['runs']; run=next((x for x in runs if x['id']==queued['id'] and x['state'] in ('succeeded','failed')),None)
  if run and run['state']=='failed': raise RuntimeError(run)
  if run and run['state']=='succeeded':
   copy=next((x for x in p.api('/backups/remote-copies')['copies'] if x['artifact_id']==run['artifact_id'] and x['remote_id']==remote['id']),None)
   if copy and copy['state']=='failed': raise RuntimeError(copy)
   if copy and copy['state']=='succeeded': return run,copy
  time.sleep(.5)
 raise RuntimeError('MariaDB schedule or remote timeout')
try:
 p.vm('sudo','systemctl','stop','panel-test-webdav.service',check=False)
 p.vm('sudo','rm','-rf','/var/lib/panel-webdav-mariadb-test')
 p.vm('sudo','systemd-run','--unit=panel-test-webdav.service','--property=Restart=on-failure','/usr/bin/python3','/workspace/scripts/test-webdav-server.py','--root','/var/lib/panel-webdav-mariadb-test','--port','19091','--username','panel-test','--password','dav-test-secret')

 for _ in range(40):
  if ':19091' in p.vm('sudo','ss','-ltn').stdout: break
  time.sleep(.1)
 else: raise RuntimeError('WebDAV fixture did not listen')
 remote=p.api('/backups/remotes',{'name':'MariaDB计划验收 '+stamp,'base_url':'http://127.0.0.1:19091','username':'panel-test','password':'dav-test-secret','path_prefix':'mariadb-'+stamp,'enabled':True})
 p.api('/backups/remotes/'+remote['id']+'/test',{})
 instance=p.api('/mariadb/instances',{'name':'m26-'+stamp,'release_id':'mariadb-11.8.9','port':13000,'memory_mb':128})
 database=p.api('/mariadb/instances/'+instance['id']+'/databases',{'name':'m26_'+stamp[-10:]})
 sql("CREATE TABLE probe(id INT PRIMARY KEY,body VARCHAR(80)); INSERT INTO probe VALUES(1,'计划备份原值');")
 schedule=p.api('/schedules',{'name':'MariaDB自动备份 '+stamp,'kind':'database_backup','database_engine':'mariadb','target_id':database['id'],'remote_id':remote['id'],'schedule_type':'daily','timezone':'Asia/Shanghai','minute':17,'hour':4,'weekday':1,'retention_count':2,'enabled':False})
 assert schedule['database_engine']=='mariadb' and schedule['instance_id']==instance['id'] and schedule['release_id']=='mariadb-11.8.9'
 report['checks'].append('schedule stored exact MariaDB database, instance and release identity')
 copies=[]
 for i in range(3):
  sql(f"UPDATE probe SET body='计划备份值{i+1}' WHERE id=1;")
  run,copy=wait_run();copies.append(copy)
  remote_file='/var/lib/panel-webdav-mariadb-test/'+copy['remote_path'].lstrip('/')
  actual=p.vm('sudo','sha256sum',remote_file).stdout.split()[0]
  assert actual==copy['sha256']
 report['checks'] += ['three manual schedule runs produced verified SQL backups','every successful local backup automatically produced a verified WebDAV copy']
 deadline=time.time()+30
 while time.time()<deadline:
  items=[x for x in p.api('/backups')['backups'] if x['kind']=='mariadb' and x.get('schedule')==schedule['name']]
  if len(items)==2: break
  time.sleep(.5)
 assert len(items)==2,items
 report['checks'].append('retention kept the newest two plan-owned backups after three runs')
 chosen=items[-1]; sql("UPDATE probe SET body='恢复前新值' WHERE id=1;")
 p.api('/mariadb/databases/'+database['id']+'/restore',{'backup_id':chosen['id'],'confirm_name':database['name']})
 restored=sql('SELECT body FROM probe WHERE id=1;').stdout.strip(); assert restored.startswith('计划备份值') and restored!='恢复前新值'
 report['checks'].append('backup center artifact restored real MariaDB data after an automatic safety backup')
 report.update({'schedule_id':schedule['id'],'database_id':database['id'],'remote_id':remote['id'],'copies':[x['id'] for x in copies]})
finally:
 try:
  if schedule:
   current=next((x for x in p.api('/schedules')['schedules'] if x['id']==schedule['id']),None)
   if current:p.api('/schedules/'+schedule['id'],{'revision':current['revision'],'confirm_name':current['name']},method='DELETE')
  if database:
   for b in list(p.api('/mariadb/backups')['backups']):
    if b['database_id']==database['id']:
     try:p.api('/mariadb/backups/'+b['id'],{'confirm_name':database['name']},method='DELETE')
     except Exception as e: report.setdefault('cleanup_errors',[]).append(str(e))
   p.api('/mariadb/databases/'+database['id'],{'confirm_name':database['name']},method='DELETE')
  if instance:p.api('/mariadb/instances/'+instance['id'],{'confirm_name':instance['name']},method='DELETE')
  if remote:p.api('/backups/remotes/'+remote['id'],{'name':remote['name'],'base_url':remote['base_url'],'username':remote['username'],'password':'','path_prefix':remote['path_prefix'],'enabled':False},method='PUT')
 except Exception as e: report.setdefault('cleanup_errors',[]).append(str(e))
 p.vm('sudo','systemctl','stop','panel-test-webdav.service',check=False)
pathlib.Path('.local/m26-mariadb-schedules-acceptance.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
print(json.dumps({'ok':not report.get('cleanup_errors'),'checks':len(report['checks']),'cleanup_errors':report.get('cleanup_errors',[])} ,ensure_ascii=False))
