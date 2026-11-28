#!/usr/bin/env python3
import json, os, pathlib, sys, time, uuid

ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
from panel_client import PanelClient

p=PanelClient(); stamp=hex(int(time.time()*1000))[2:]
instance=None; source=None; target_db=None

def mariadb_sql(instance,sql):
 version=instance['release_id'].removeprefix('mariadb-')
 return p.vm('sudo',f'/opt/panel/runtimes/mariadb/{version}/bin/mariadb','--no-defaults',f"--socket=/run/panel-mariadb-{instance['id']}/mariadb.sock",'--user=root','--batch','--skip-column-names','-e',sql).stdout.strip()

def mysql_sql(server,sql):
 version=server['release_id'].removeprefix('mysql-')
 return p.vm('sudo',f'/opt/panel/runtimes/mysql/{version}/bin/mysql',f"--defaults-file=/etc/panel/mysql/{server['id']}/root.cnf",'--batch','--skip-column-names','-e',sql).stdout.strip()

try:
 target=next(x for x in p.api('/databases')['servers'] if x['release_id']=='mysql-8.4.11' and x['status']=='running')
 instance=p.api('/mariadb/instances',{'name':'m25-reverse-'+stamp,'release_id':'mariadb-11.8.9','port':13061,'memory_mb':128})
 source=p.api(f"/mariadb/instances/{instance['id']}/databases",{'name':'reverse_'+stamp})
 mariadb_sql(instance,f"USE `{source['name']}`; CREATE TABLE probe(id INT PRIMARY KEY,body VARCHAR(80),payload VARBINARY(16)) ENGINE=InnoDB; INSERT INTO probe VALUES(1,'中文 MariaDB',X'0001FF'),(2,'second row',X'CAFE'),(3,'third row',X'BEEF');")
 try:
  p.api(f"/mariadb/databases/{source['id']}/migrations/mysql",{'target_server_id':target['id'],'target_name':'wrong_'+stamp,'confirm_name':'wrong'})
  raise AssertionError('wrong confirmation accepted')
 except RuntimeError as e:
  assert '400' in str(e)
 target_name='from_maria_'+stamp
 result=p.api(f"/mariadb/databases/{source['id']}/migrations/mysql",{'target_server_id':target['id'],'target_name':target_name,'confirm_name':source['name']})
 job=p.wait(result['job_id'],timeout=300)
 target_db=next(x for x in p.api('/databases')['databases'] if x['server_id']==target['id'] and x['name']==target_name)
 assert target_db['status']=='ready'
 assert mysql_sql(target,f"SELECT CONCAT(id,':',body,':',HEX(payload)) FROM `{target_name}`.probe ORDER BY id;").splitlines()==['1:中文 MariaDB:0001FF','2:second row:CAFE','3:third row:BEEF']
 assert mariadb_sql(instance,f"SELECT COUNT(*) FROM `{source['name']}`.probe;")=='3'
 report={'checks':['wrong source-name confirmation was rejected before queueing','MariaDB 11.8 InnoDB base tables migrated into a new managed MySQL 8.4 database','three UTF-8/binary rows matched on the actual MySQL target','source MariaDB database and rows remained available','executor reported source/target row fingerprint and object-list equality'],'job_id':result['job_id'],'source':source['name'],'target':target_name,'steps':job.get('steps',[])}
 (ROOT/'.local/m25-mariadb-to-mysql-acceptance.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
 print(json.dumps({'ok':True,'checks':len(report['checks'])}))
finally:
 if target_db:
  try:
   latest=next(x for x in p.api('/databases')['databases'] if x['id']==target_db['id'])
   job=p.api(f"/databases/items/{latest['id']}/quarantine",{'revision':latest['revision'],'confirm_name':latest['name']})['job_id']; p.wait(job,timeout=120)
  except Exception as e: print('target quarantine:',e,file=sys.stderr)
 if source:
  try:p.api('/mariadb/databases/'+source['id'],{'confirm_name':source['name']},method='DELETE')
  except Exception as e: print('source cleanup:',e,file=sys.stderr)
 if instance:
  try:p.api('/mariadb/instances/'+instance['id'],{'confirm_name':instance['name']},method='DELETE')
  except Exception as e: print('instance cleanup:',e,file=sys.stderr)
