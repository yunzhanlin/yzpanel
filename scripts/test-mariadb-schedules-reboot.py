#!/usr/bin/env python3
from panel_client import PanelClient,ROOT,DEV
import json,os,shlex,socket,subprocess,time
INSTANCE=os.environ.get('PANEL_VM','panel-install-x86');LIMA=DEV/'tools/lima/bin/limactl';SSH=DEV/f'lima/{INSTANCE}/ssh.config'
def ssh(*args):return subprocess.run(['ssh','-F',str(SSH),'lima-'+INSTANCE,shlex.join(args)],text=True,capture_output=True,check=True)
def sql(p,i,d,text):
 c=p.api('/mariadb/databases/'+d['id']+'/credentials',{});v=i['release_id'].removeprefix('mariadb-');return p.vm('sudo','env','MYSQL_PWD='+c['password'],f'/opt/panel/runtimes/mariadb/{v}/bin/mariadb','--protocol=TCP','-h127.0.0.1','-P'+str(i['port']),'-u'+c['username'],d['name'],'-N','-e',text).stdout.strip()
def wait_run(p,sid,rid):
 end=time.time()+120
 while time.time()<end:
  r=next((x for x in p.api('/schedules/runs?limit=100')['runs'] if x['id']==rid),None)
  if r and r['state']=='succeeded':return r
  if r and r['state']=='failed':raise RuntimeError(r)
  time.sleep(.5)
 raise RuntimeError('schedule timeout')
p=PanelClient();tunnel=None;i=d=s=None;report={'checks':[]}
try:
 stamp=hex(int(time.time()*1000))[2:];before=ssh('cat','/proc/sys/kernel/random/boot_id').stdout.strip()
 i=p.api('/mariadb/instances',{'name':'m26-reboot-'+stamp,'release_id':'mariadb-11.8.9','port':13063,'memory_mb':128});d=p.api('/mariadb/instances/'+i['id']+'/databases',{'name':'m26boot_'+stamp[-9:]});sql(p,i,d,"CREATE TABLE probe(id INT PRIMARY KEY,body VARCHAR(80));INSERT INTO probe VALUES(1,'计划重启前');")
 s=p.api('/schedules',{'name':'MariaDB重启验收 '+stamp,'kind':'database_backup','database_engine':'mariadb','target_id':d['id'],'schedule_type':'daily','timezone':'Asia/Shanghai','minute':19,'hour':4,'weekday':1,'retention_count':2,'enabled':False});queued=p.api('/schedules/'+s['id']+'/run',{});run=wait_run(p,s['id'],queued['id']);backup=next(x for x in p.api('/backups')['backups'] if x['id']==run['artifact_id']);sql(p,i,d,"UPDATE probe SET body='重启后恢复前' WHERE id=1;")
 p.close();p=None;env={**os.environ,'LIMA_HOME':str(DEV/'lima')};subprocess.run([str(LIMA),'stop',INSTANCE],check=True,env=env,capture_output=True,text=True,timeout=120);subprocess.run([str(LIMA),'start','--tty=false',INSTANCE],check=True,env=env,capture_output=True,text=True,timeout=180)
 after=ssh('cat','/proc/sys/kernel/random/boot_id').stdout.strip();assert after!=before
 sock=socket.socket();alive=sock.connect_ex(('127.0.0.1',19129))==0;sock.close()
 if not alive:tunnel=subprocess.Popen(['ssh','-F',str(SSH),'-o','ControlMaster=no','-o','ControlPath=none','-o','ExitOnForwardFailure=yes','-N','-L','127.0.0.1:19129:127.0.0.1:19100','lima-'+INSTANCE],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
 for _ in range(150):
  try:p=PanelClient();break
  except Exception:time.sleep(.4)
 if p is None:raise RuntimeError('panel unavailable after reboot')
 for _ in range(180):
  live=next((x for x in p.api('/mariadb/instances')['instances'] if x['id']==i['id']),None)
  if live and live['status']=='running':break
  time.sleep(.5)
 assert live and live['status']=='running';assert next(x for x in p.api('/schedules')['schedules'] if x['id']==s['id'])['database_engine']=='mariadb';assert any(x['id']==backup['id'] and x['sha256']==backup['sha256'] for x in p.api('/backups')['backups']);assert sql(p,live,d,'SELECT body FROM probe WHERE id=1;')=='重启后恢复前'
 report['checks']+=['whole-machine boot ID changed','MariaDB schedule target and verified artifact persisted','managed MariaDB instance and current data returned after reboot']
 p.api('/mariadb/databases/'+d['id']+'/restore',{'backup_id':backup['id'],'confirm_name':d['name']});assert sql(p,live,d,'SELECT body FROM probe WHERE id=1;')=='计划重启前';report['checks'].append('pre-reboot scheduled backup restored after reboot')
 current=next(x for x in p.api('/schedules')['schedules'] if x['id']==s['id']);p.api('/schedules/'+s['id'],{'revision':current['revision'],'confirm_name':current['name']},method='DELETE');s=None
 for b in list(p.api('/mariadb/backups')['backups']):
  if b['instance_id']==i['id']:p.api('/mariadb/backups/'+b['id'],{'confirm_name':b['database_name']},method='DELETE')
 p.api('/mariadb/databases/'+d['id'],{'confirm_name':d['name']},method='DELETE');d=None;p.api('/mariadb/instances/'+i['id'],{'confirm_name':i['name']},method='DELETE');i=None;report['checks'].append('schedule and all temporary resources cleaned after reboot')
 (ROOT/'.local/m26-mariadb-schedules-reboot-acceptance.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n');print(json.dumps({'ok':True,'checks':len(report['checks']),'boot_changed':True}))
finally:
 if p:
  try:
   if s:
    x=next((x for x in p.api('/schedules')['schedules'] if x['id']==s['id']),None)
    if x:p.api('/schedules/'+x['id'],{'revision':x['revision'],'confirm_name':x['name']},method='DELETE')
   if i:
    for b in p.api('/mariadb/backups')['backups']:
     if b['instance_id']==i['id']:p.api('/mariadb/backups/'+b['id'],{'confirm_name':b['database_name']},method='DELETE')
   if d:p.api('/mariadb/databases/'+d['id'],{'confirm_name':d['name']},method='DELETE')
   if i:p.api('/mariadb/instances/'+i['id'],{'confirm_name':i['name']},method='DELETE')
  except Exception as e:print('cleanup',e)
 if tunnel:
  tunnel.terminate()
  try:tunnel.wait(timeout=5)
  except subprocess.TimeoutExpired:tunnel.kill()
