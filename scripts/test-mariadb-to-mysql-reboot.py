#!/usr/bin/env python3
"""Verify a MariaDB-to-MySQL migration and its source across a whole x86 reboot."""
from panel_client import PanelClient, ROOT, DEV
import json, os, shlex, socket, subprocess, time

INSTANCE=os.environ.get('PANEL_VM','panel-install-x86'); LIMA=DEV/'tools/lima/bin/limactl'; SSH_CONFIG=DEV/f'lima/{INSTANCE}/ssh.config'

def ssh(*args): return subprocess.run(['ssh','-F',str(SSH_CONFIG),'lima-'+INSTANCE,shlex.join(args)],text=True,capture_output=True,check=True)
def maria(p,i,sql):
 v=i['release_id'].removeprefix('mariadb-'); return p.vm('sudo',f'/opt/panel/runtimes/mariadb/{v}/bin/mariadb','--no-defaults',f"--socket=/run/panel-mariadb-{i['id']}/mariadb.sock",'--user=root','--batch','--skip-column-names','-e',sql).stdout.strip()
def mysql(p,s,sql):
 v=s['release_id'].removeprefix('mysql-'); return p.vm('sudo',f'/opt/panel/runtimes/mysql/{v}/bin/mysql',f"--defaults-file=/etc/panel/mysql/{s['id']}/root.cnf",'--batch','--skip-column-names','-e',sql).stdout.strip()

p=PanelClient(); tunnel=None; instance=source=target_db=None; report={'checks':[]}
try:
 stamp=hex(int(time.time()*1000))[2:]; boot_before=ssh('cat','/proc/sys/kernel/random/boot_id').stdout.strip()
 target=next(x for x in p.api('/databases')['servers'] if x['release_id']=='mysql-8.4.11' and x['status']=='running')
 instance=p.api('/mariadb/instances',{'name':'m25-reverse-reboot-'+stamp,'release_id':'mariadb-11.8.9','port':13062,'memory_mb':128})
 source=p.api(f"/mariadb/instances/{instance['id']}/databases",{'name':'reverse_reboot_'+stamp})
 maria(p,instance,f"USE `{source['name']}`; CREATE TABLE probe(id INT PRIMARY KEY,body VARCHAR(64)) ENGINE=InnoDB; INSERT INTO probe VALUES(1,'persisted-across-reboot'),(2,'源库保留');")
 target_name='reverse_boot_'+stamp; queued=p.api(f"/mariadb/databases/{source['id']}/migrations/mysql",{'target_server_id':target['id'],'target_name':target_name,'confirm_name':source['name']}); p.wait(queued['job_id'],timeout=300)
 target_db=next(x for x in p.api('/databases')['databases'] if x['server_id']==target['id'] and x['name']==target_name)
 assert mysql(p,target,f"SELECT GROUP_CONCAT(body ORDER BY id SEPARATOR '|') FROM `{target_name}`.probe;")=='persisted-across-reboot|源库保留'
 p.close(); p=None
 env={**os.environ,'LIMA_HOME':str(DEV/'lima')}; subprocess.run([str(LIMA),'stop',INSTANCE],check=True,env=env,capture_output=True,text=True,timeout=120); subprocess.run([str(LIMA),'start','--tty=false',INSTANCE],check=True,env=env,capture_output=True,text=True,timeout=180)
 boot_after=ssh('cat','/proc/sys/kernel/random/boot_id').stdout.strip(); assert boot_after!=boot_before
 sock=socket.socket(); alive=sock.connect_ex(('127.0.0.1',19129))==0; sock.close()
 if not alive: tunnel=subprocess.Popen(['ssh','-F',str(SSH_CONFIG),'-o','ControlMaster=no','-o','ControlPath=none','-o','ExitOnForwardFailure=yes','-N','-L','127.0.0.1:19129:127.0.0.1:19100','lima-'+INSTANCE],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
 for _ in range(150):
  try:p=PanelClient();break
  except Exception:time.sleep(.4)
 if p is None: raise RuntimeError('panel did not return after reboot')
 for _ in range(180):
  live=next((x for x in p.api('/mariadb/instances')['instances'] if x['id']==instance['id']),None)
  if live and live['status']=='running':break
  time.sleep(.5)
 assert live and live['status']=='running'
 actual_target=next(x for x in p.api('/databases')['databases'] if x['id']==target_db['id']); assert actual_target['status']=='ready'
 assert maria(p,live,f"SELECT GROUP_CONCAT(body ORDER BY id SEPARATOR '|') FROM `{source['name']}`.probe;")=='persisted-across-reboot|源库保留'
 assert mysql(p,target,f"SELECT GROUP_CONCAT(body ORDER BY id SEPARATOR '|') FROM `{target_name}`.probe;")=='persisted-across-reboot|源库保留'
 assert ssh('sudo','systemctl','is-active','panel','panel-executor',f"panel-mariadb@{instance['id']}",f"panel-mysql@{target['id']}").stdout.strip().splitlines()==['active']*4
 report['checks']=['whole-machine boot ID changed','MariaDB source instance restarted and retained both source rows','managed MySQL target remained ready and retained identical rows','panel, executor, MariaDB and MySQL services were active after reboot']
 (ROOT/'.local/m25-mariadb-to-mysql-reboot-acceptance.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n'); print(json.dumps({'ok':True,'checks':4,'boot_changed':True}))
finally:
 if p:
  try:
   if target_db:
    d=next((x for x in p.api('/databases')['databases'] if x['id']==target_db['id']),None)
    if d and d['status']=='ready': p.wait(p.api(f"/databases/items/{d['id']}/quarantine",{'revision':d['revision'],'confirm_name':d['name']})['job_id'],timeout=120)
   if source:p.api('/mariadb/databases/'+source['id'],{'confirm_name':source['name']},method='DELETE')
   if instance:p.api('/mariadb/instances/'+instance['id'],{'confirm_name':instance['name']},method='DELETE')
   p.close()
  except Exception as e: print('cleanup:',e)
 if tunnel:
  tunnel.terminate()
  try:tunnel.wait(timeout=5)
  except subprocess.TimeoutExpired:tunnel.kill()
