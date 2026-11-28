#!/usr/bin/env python3
from panel_client import PanelClient,ROOT
import json,hashlib,os
p=PanelClient();sites=[s for s in p.api('/sites') if s['php_version_id']]
def redirects_to_https(site):
 settings=p.api('/sites/'+site['id']+'/settings')['settings']
 return bool(settings.get('tls',{}).get('redirect'))
a=next(s for s in sites if s['php_version_id']=='php-8.4.25' and not redirects_to_https(s));b=next(s for s in sites if s['id']!=a['id'])
before=p.api('/sites/'+a['id']+'/config')['content'];old=a['php_version_id'];target='php-8.2.33'
fixture='/etc/panel/sites-enabled/zz-panel-acceptance-invalid.conf'
p.vm('sudo','python3','-c',"import os;f=os.open('"+fixture+"',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644);os.write(f,b'panel_acceptance_invalid_directive;\\n');os.close(f)")
try:
 job=p.api('/sites/'+a['id']+'/php',{'release_id':target})['job_id'];failed=p.wait(job,expected='failed',timeout=60)
 assert '原配置已恢复' in failed['error']
 after=next(s for s in p.api('/sites') if s['id']==a['id']);assert after['php_version_id']==old
 assert p.api('/sites/'+a['id']+'/config')['content']==before
 assert 'data-php-runtime="'+old[4:]+'"' in p.page(a)[1]
 print('PASS invalid Nginx config preserves original binding, file bytes and actual PHP response',flush=True)
finally:
 p.vm('sudo','python3','-c',"from pathlib import Path;p=Path('"+fixture+"');assert p.read_text()=='panel_acceptance_invalid_directive;\\n';p.unlink()")
p.api('/jobs/'+job+'/retry',{});p.wait(job,timeout=60)
assert 'data-php-runtime="'+target[4:]+'"' in p.page(a)[1]
p.wait(p.api('/sites/'+a['id']+'/php',{'release_id':old})['job_id'],timeout=60)
user='ps'+a['id'][:24]
other=p.vm('sudo','-u',user,'cat','/srv/panel/sites/'+b['id']+'/public/index.php',check=False)
assert other.returncode!=0 and 'Permission denied' in other.stderr
secret=p.vm('sudo','-u',user,'cat','/var/lib/panel/panel.db',check=False)
assert secret.returncode!=0 and 'Permission denied' in secret.stderr
print('PASS site identities cannot read another PHP site or panel database',flush=True)
report={'rollback':'passed','retry':'passed','cross_site_isolation':'passed','panel_secret_isolation':'passed','configuration_sha256':hashlib.sha256(before.encode()).hexdigest()}
(ROOT/os.environ.get('PANEL_PHP_FAILURE_REPORT','.local/php-failure-acceptance.json')).write_text(json.dumps(report,indent=2));p.close()
