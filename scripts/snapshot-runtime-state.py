#!/usr/bin/env python3
"""Run as root in the development VM; emits resource IDs and checksums, no secrets."""
import sqlite3,json,pathlib,subprocess,hashlib,os,stat
s=sqlite3.connect('file:/var/lib/panel/panel.db?mode=ro',uri=True)
queries={'sites':'SELECT id,php_version_id,runtime_instance_id,status,settings_json,settings_revision FROM sites ORDER BY id','site_domains':'SELECT domain,site_id,source_job FROM site_domains ORDER BY domain','site_jobs':'SELECT id,state FROM jobs ORDER BY id','runtime_jobs':'SELECT id,state FROM runtime_jobs ORDER BY id','installations':'SELECT id,version_id,binary_path,architecture,status FROM runtime_installations ORDER BY id','accounts':'SELECT id,username FROM users ORDER BY id','mysql_servers':'SELECT id,name,release_id,port,status FROM mysql_servers ORDER BY id','mysql_databases':'SELECT id,server_id,name,username,status FROM mysql_databases ORDER BY id','mysql_backups':'SELECT id,database_id,server_id,version,bytes,sha256 FROM mysql_backups ORDER BY id','mysql_jobs':'SELECT id,target_id,kind,state FROM mysql_jobs ORDER BY id'}
result={k:s.execute(q).fetchall() for k,q in queries.items()}
result['schema_version']=s.execute('SELECT max(version) FROM schema_migrations').fetchone()[0]
if s.execute("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='panel_access'").fetchone()[0]:
 result['panel_access']=s.execute('SELECT domain,certificate_id,allowed_cidrs,https_enabled,revision FROM panel_access WHERE id=1').fetchone()
 config=pathlib.Path('/etc/panel/panel-access.conf');info=config.stat()
 result['panel_access_config']={'sha256':hashlib.sha256(config.read_bytes()).hexdigest(),'mode':stat.S_IMODE(info.st_mode),'uid':info.st_uid,'gid':info.st_gid}
if s.execute("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='security_firewall'").fetchone()[0]:
 result['security_firewall']=s.execute('SELECT enabled,default_action,rules_json,revision FROM security_firewall WHERE id=1').fetchone()
 result['security_firewall_pending']=s.execute('SELECT count(*) FROM security_firewall_pending').fetchone()[0]
 config=pathlib.Path('/etc/panel/firewall.nft');info=config.stat()
 result['security_firewall_config']={'sha256':hashlib.sha256(config.read_bytes()).hexdigest(),'mode':stat.S_IMODE(info.st_mode),'uid':info.st_uid,'gid':info.st_gid}
if s.execute("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='system_backups'").fetchone()[0]:
 result['system_backups']=s.execute('SELECT id,format,bytes,sha256,files,schema_version,architecture,created_at FROM system_backups ORDER BY id').fetchall()
 result['system_backup_files']={}
 base=pathlib.Path('/var/backups/panel/system')
 for item in sorted(base.glob('*.pbackup')):
  info=item.stat();h=hashlib.sha256()
  with item.open('rb') as stream:
   for block in iter(lambda:stream.read(1024*1024),b''):h.update(block)
  result['system_backup_files'][item.name]={'size':info.st_size,'sha256':h.hexdigest(),'mode':stat.S_IMODE(info.st_mode),'uid':info.st_uid,'gid':info.st_gid}
result['mysql_accounts']=[];result['mysql_account_grants']={}
if s.execute("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='mysql_database_lifecycle'").fetchone()[0]:
 result['mysql_database_lifecycle']=s.execute('SELECT database_id,revision,last_job_id FROM mysql_database_lifecycle ORDER BY database_id').fetchall()
if s.execute("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='mysql_accounts'").fetchone()[0]:
 result['mysql_accounts']=s.execute('SELECT id,server_id,name,username,role,database_ids,enabled,status,revision FROM mysql_accounts ORDER BY id').fetchall()
if s.execute("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='php_extensions'").fetchone()[0]:
 result['php_extensions']=s.execute('SELECT release_id,extension_id,version,architecture,abi,module_sha,installed_at FROM php_extensions ORDER BY release_id,extension_id').fetchall()
 result['php_extension_files']={}
 for release,extension,*_ in result['php_extensions']:
  name,version=extension.rsplit('-',1);base=pathlib.Path('/opt/panel/php-extensions')/release/name/version
  result['php_extension_files'][release+'/'+extension]={str(item.name):hashlib.sha256(item.read_bytes()).hexdigest() for item in [base/(name+'.so'),base/'.panel-extension.json']}

if s.execute("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='account_security'").fetchone()[0]:
 security=s.execute('SELECT user_id,hex(totp_secret),last_step,hex(pending_secret),pending_expires FROM account_security ORDER BY user_id').fetchall()
 recovery=s.execute('SELECT user_id,code_hash,used_at FROM account_recovery ORDER BY user_id,code_hash').fetchall()
 result['account_security']={'security_rows':len(security),'security_sha':hashlib.sha256(json.dumps(security).encode()).hexdigest(),'recovery_rows':len(recovery),'recovery_sha':hashlib.sha256(json.dumps(recovery).encode()).hexdigest()}
 key=pathlib.Path('/var/lib/panel/credential-key')
 if key.exists():result['account_security']['key']={'sha':hashlib.sha256(key.read_bytes()).hexdigest(),'mode':stat.S_IMODE(key.stat().st_mode),'uid':key.stat().st_uid}
if s.execute("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='certificates'").fetchone()[0]:
 rows=s.execute('SELECT id,name,certificate_pem,hex(key_cipher),metadata FROM certificates ORDER BY id').fetchall()
 result['certificates']={'rows':len(rows),'sha':hashlib.sha256(json.dumps(rows).encode()).hexdigest(),'files':{}}
 base=pathlib.Path('/etc/panel/certificates')
 if base.exists():
  for item in sorted(base.rglob('*')):
   info=item.lstat();record={'mode':stat.S_IMODE(info.st_mode),'uid':info.st_uid,'gid':info.st_gid}
   if stat.S_ISREG(info.st_mode):record['sha']=hashlib.sha256(item.read_bytes()).hexdigest()
   elif stat.S_ISLNK(info.st_mode):record['link']=os.readlink(item)
   result['certificates']['files'][str(item.relative_to(base))]=record
if s.execute("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='acme_orders'").fetchone()[0]:
 result['acme']={}
 for table in ['acme_accounts','acme_orders','acme_challenges','acme_renewals']:
  rows=s.execute('SELECT * FROM '+table+' ORDER BY rowid').fetchall()
  normalized=[[v.hex() if isinstance(v,bytes) else v for v in row] for row in rows]
  result['acme'][table]={'rows':len(rows),'sha':hashlib.sha256(json.dumps(normalized).encode()).hexdigest()}
if s.execute("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='mysql_imports'").fetchone()[0]:
 result['mysql_imports']=s.execute('SELECT id,server_id,name,bytes,sha256,state,job_id FROM mysql_imports ORDER BY id').fetchall()
 result['mysql_import_files']={}
 base=pathlib.Path('/var/lib/panel-executor/mysql-imports')
 if base.exists():
  for item in sorted(base.iterdir()):
   info=item.lstat();record={'mode':stat.S_IMODE(info.st_mode),'uid':info.st_uid,'gid':info.st_gid,'size':info.st_size}
   if stat.S_ISREG(info.st_mode):
    h=hashlib.sha256()
    with item.open('rb') as stream:
     for chunk in iter(lambda:stream.read(1024*1024),b''):h.update(chunk)
    record['sha256']=h.hexdigest()
   elif stat.S_ISLNK(info.st_mode):record['link']=os.readlink(item)
   result['mysql_import_files'][item.name]=record
if s.execute("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='mysql_import_targets'").fetchone()[0]:
 result['mysql_import_targets']=s.execute('SELECT import_id,database_id,revision FROM mysql_import_targets ORDER BY import_id').fetchall()
 result['mysql_overwrite_files']={}
 base=pathlib.Path('/var/lib/panel-executor/mysql-overwrites')
 if base.exists():
  for item in sorted(base.iterdir()):
   info=item.lstat();record={'mode':stat.S_IMODE(info.st_mode),'uid':info.st_uid,'gid':info.st_gid}
   if stat.S_ISREG(info.st_mode):record['sha256']=hashlib.sha256(item.read_bytes()).hexdigest()
   elif stat.S_ISLNK(info.st_mode):record['link']=os.readlink(item)
   result['mysql_overwrite_files'][item.name]=record
result['nginx_active']=json.loads(pathlib.Path('/etc/panel/nginx/active.json').read_text())
nginx_config=pathlib.Path('/etc/nginx/nginx.conf');nginx_info=nginx_config.stat()
result['nginx_config']={'sha256':hashlib.sha256(nginx_config.read_bytes()).hexdigest(),'mode':stat.S_IMODE(nginx_info.st_mode),'uid':nginx_info.st_uid}
listeners=subprocess.run(['ss','-H','-ltn'],capture_output=True,text=True,check=True).stdout.splitlines()
result['ingress_listeners']=sorted(line.split()[3] for line in listeners if line.split()[3].rsplit(':',1)[-1] in ['80','443','19100','19101','19102','19443'])
result['mysql_metadata_files']={}
for item in sorted(pathlib.Path('/etc/panel/mysql').rglob('*')):
 info=item.lstat()
 if not stat.S_ISREG(info.st_mode):continue
 result['mysql_metadata_files'][str(item.relative_to('/etc/panel/mysql'))]={'sha256':hashlib.sha256(item.read_bytes()).hexdigest(),'mode':stat.S_IMODE(info.st_mode),'uid':info.st_uid,'gid':info.st_gid}
result['mysql_services']={};result['mysql_checksums']={}
for sid,name,release,port,status in result['mysql_servers']:
 unit='panel-mysql@'+sid+'.service'
 active=subprocess.run(['systemctl','is-active',unit],capture_output=True,text=True).stdout.strip();enabled=subprocess.run(['systemctl','is-enabled',unit],capture_output=True,text=True).stdout.strip();result['mysql_services'][sid]={'active':active,'enabled':enabled}
 if active!='active':continue
 prefix='/opt/panel/runtimes/mysql/'+release.removeprefix('mysql-')
 def query(sql):
  r=subprocess.run([prefix+'/bin/mysql','--defaults-file=/etc/panel/mysql/'+sid+'/root.cnf','--batch','--skip-column-names'],input=sql,text=True,capture_output=True,env={'PATH':'/usr/bin:/bin','LD_LIBRARY_PATH':prefix+'/lib/private:'+prefix+'/lib'},check=True)
  return r.stdout.strip()
 result['mysql_checksums'][sid]={'identity':query('SELECT @@version,@@port,@@datadir,@@socket;'),'tables':{}}
 for aid,serverid,_,username,*_ in result['mysql_accounts']:
  if serverid!=sid:continue
  assert len(aid)==32 and all(ch in '0123456789abcdef' for ch in aid) and username=='app_'+aid[:20]
  statements=["SELECT Host,plugin,authentication_string,account_locked FROM mysql.user WHERE User='"+username+"' ORDER BY Host;"]
  for host in ['127.0.0.1','localhost']:
   statements.append("SHOW GRANTS FOR '"+username+"'@'"+host+"';")
  # Persist only a digest of authentication and grant state, never password hashes.
  result['mysql_account_grants'][aid]=hashlib.sha256(json.dumps([query(sql) for sql in statements]).encode()).hexdigest()
 for dbid,serverid,dbname,username,dbstatus in result['mysql_databases']:
  if serverid!=sid or dbstatus not in ['ready','quarantined']:continue
  tables=query("SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA='"+dbname+"' AND TABLE_TYPE='BASE TABLE' ORDER BY TABLE_NAME;")
  for table in tables.splitlines():
   full='`'+dbname.replace('`','``')+'`.`'+table.replace('`','``')+'`'
   result['mysql_checksums'][sid]['tables'][dbname+'.'+table]={'rows':query('SELECT COUNT(*) FROM '+full+';'),'checksum':query('CHECKSUM TABLE '+full+' EXTENDED;')}
result['php_services']={};result['php_configs']={}
for site in result['sites']:
 sid,release,instance=site[:3]
 if not release:continue
 unit='panel-php@'+instance+'.service'
 active=subprocess.run(['systemctl','is-active',unit],capture_output=True,text=True).stdout.strip();enabled=subprocess.run(['systemctl','is-enabled',unit],capture_output=True,text=True).stdout.strip()
 result['php_services'][sid]={'active':active,'enabled':enabled,'instance':instance}
 cfg=pathlib.Path('/etc/panel/php-sites')/instance/'fpm.conf';binding=pathlib.Path('/etc/panel/php-sites/bindings')/(sid+'.json')
 result['php_configs'][sid]={'config_sha':hashlib.sha256(cfg.read_bytes()).hexdigest(),'binding_sha':hashlib.sha256(binding.read_bytes()).hexdigest()}
 pool=cfg.parent/'pool.json'
 if pool.exists():result['php_configs'][sid]['pool_manifest_sha']=hashlib.sha256(pool.read_bytes()).hexdigest()
result['site_files']={};result['site_configs']={}
for site in result['sites']:
 sid=site[0];base=pathlib.Path('/srv/panel/sites')/sid
 config=pathlib.Path('/etc/panel/sites-enabled')/(sid+'.conf');result['site_configs'][sid]=hashlib.sha256(config.read_bytes()).hexdigest()
 for folder in ['public','.panel-files']:
  if not (base/folder).exists():continue
  for current,dirs,files in os.walk(base/folder,followlinks=False):
   for name in sorted(dirs+files):
    item=pathlib.Path(current)/name;info=item.lstat();key=sid+'/'+str(item.relative_to(base));record={'mode':stat.S_IMODE(info.st_mode),'uid':info.st_uid,'gid':info.st_gid}
    if stat.S_ISLNK(info.st_mode):record['link']=os.readlink(item)
    elif stat.S_ISREG(info.st_mode):
     h=hashlib.sha256()
     with item.open('rb') as source:
      for block in iter(lambda:source.read(1024*1024),b''):h.update(block)
     record['size']=info.st_size;record['sha256']=h.hexdigest()
    elif stat.S_ISDIR(info.st_mode):record['directory']=True
    else:record['special']=True
    result['site_files'][key]=record
print(json.dumps(result,sort_keys=True))
