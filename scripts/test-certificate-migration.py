"""Back up current schema and verify additive certificate migration on an isolated copy."""
from panel_client import PanelClient, ROOT
import json,time
p=PanelClient()
try:
 assert not [j for j in p.api('/jobs') if j['state'] in ('queued','running','needs_attention')]
 backup='/var/backups/panel/core/before-certificates-'+time.strftime('%Y%m%d-%H%M%S')+'.db'
 clone='/tmp/panel-certificates-schema8-check.db'
 script='''import sqlite3,os,shutil,json
source=sqlite3.connect('/var/lib/panel/panel.db')
assert source.execute('SELECT max(version) FROM schema_migrations').fetchone()[0]==7
backup=BACKUP
os.makedirs(os.path.dirname(backup),mode=0o700,exist_ok=True)
fd=os.open(backup,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600);os.close(fd)
target=sqlite3.connect(backup);source.backup(target);target.close();source.close()
clone=CLONE
assert not os.path.exists(clone)
shutil.copyfile(backup,clone);os.chmod(clone,0o600)
print(json.dumps({'backup':backup,'clone':clone}))
'''.replace('BACKUP',repr(backup)).replace('CLONE',repr(clone))
 paths=json.loads(p.vm('sudo','python3','-',input=script).stdout)
 (ROOT/'.local/certificates-migration-paths.json').write_text(json.dumps(paths))
 result=p.vm('sudo','/workspace/.build/check-certificates-migration',clone)
 report=json.loads(result.stdout);assert report['schema']==8 and report['preserved']
 (ROOT/'.local/certificates-migration.json').write_text(json.dumps(report,indent=2))
 print('PASS schema 8 clone migration; all existing table data and columns preserved; backup saved',flush=True)
finally:p.close()
