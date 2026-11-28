from panel_client import PanelClient,ROOT
import json,time,os
p=PanelClient();report={}
executor=os.environ.get('PANEL_EXECUTOR','/opt/panel/bin/panel-executor')
report_path=ROOT/os.environ.get('PANEL_MYSQL_MIGRATION_REPORT','.local/mysql-migration-acceptance.json')
def sql(s,q):return p.vm('sudo',executor,'--database-cli',s['id'],'--','--batch','--skip-column-names','--default-character-set=utf8mb4',input=q).stdout.strip()
def run(path,body={}):return p.wait(p.api(path,body)['job_id'],timeout=300)
try:
 servers=p.api('/databases')['servers'];source=next(s for s in servers if s['release_id']=='mysql-8.0.46');target=next(s for s in servers if s['release_id']=='mysql-8.4.11')
 name='migration_'+str(int(time.time()))
 run('/databases/instances/'+source['id']+'/databases',{'name':name})
 db=next(d for d in p.api('/databases')['databases'] if d['name']==name and d['server_id']==source['id'])
 query=f"USE `{name}`; CREATE TABLE panel_probe(id INT PRIMARY KEY,label VARCHAR(120),raw_data VARBINARY(32)) ENGINE=InnoDB; INSERT INTO panel_probe VALUES(1,'中文迁移😀',X'000102FF'),(2,'line\\nwith tab\\t',NULL); CREATE DEFINER=`{db['username']}`@`127.0.0.1` VIEW panel_probe_view AS SELECT id,label FROM panel_probe; CREATE DEFINER=`{db['username']}`@`localhost` PROCEDURE panel_probe_count() SELECT COUNT(*) FROM panel_probe; CREATE DEFINER=`{db['username']}`@`localhost` TRIGGER panel_probe_before BEFORE INSERT ON panel_probe FOR EACH ROW SET NEW.label=CONCAT(NEW.label,' checked');"
 sql(source,query)
 before=sql(source,f'SELECT id,HEX(label),HEX(raw_data) FROM `{name}`.panel_probe ORDER BY id;')
 job=run('/databases/items/'+db['id']+'/migrate',{'target_id':target['id'],'confirm_name':name})
 dest=next(d for d in p.api('/databases')['databases'] if d['name']==name and d['server_id']==target['id'])
 assert dest['status']=='ready'
 assert sql(target,f'SELECT id,HEX(label),HEX(raw_data) FROM `{name}`.panel_probe ORDER BY id;')==before
 assert sql(source,f'SELECT id,HEX(label),HEX(raw_data) FROM `{name}`.panel_probe ORDER BY id;')==before
 assert sql(target,f'SELECT COUNT(*) FROM `{name}`.panel_probe_view;')=='2'
 assert sql(target,f'CALL `{name}`.panel_probe_count();')=='2'
 sql(target,f"INSERT INTO `{name}`.panel_probe VALUES(3,'trigger',X'00');")
 assert sql(target,f'SELECT label FROM `{name}`.panel_probe WHERE id=3;')=='trigger checked'
 assert sql(source,f'SELECT COUNT(*) FROM `{name}`.panel_probe;')=='2'
 # Source is writable again; destination data remains independently bound.
 sql(source,f"INSERT INTO `{name}`.panel_probe VALUES(4,'source remains',NULL);")
 assert sql(source,f'SELECT label FROM `{name}`.panel_probe WHERE id=4;')=='source remains checked'
 assert sql(target,f'SELECT COUNT(*) FROM `{name}`.panel_probe WHERE id=4;')=='0'
 aliases=sql(target,f"SELECT Host,account_locked FROM mysql.user WHERE User='{db['username']}' ORDER BY Host;")
 assert all(line.endswith('\tY') for line in aliases.splitlines()) and len(aliases.splitlines())==2
 report={'source':source,'target':target,'source_database':db,'target_database':dest,'job':job,'checks':['UTF-8 and binary rows identical','view and stored procedure executable','trigger preserved','source and target independent writes','source read lock released','definer aliases locked'],'definer_aliases':aliases}
 report_path.write_text(json.dumps(report,ensure_ascii=False,indent=2))
 print('PASS MySQL 8.0 → 8.4 migration: data, objects, privileges, retained source and write-lock release',flush=True)
finally:p.close()
