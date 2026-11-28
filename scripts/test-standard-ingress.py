"""Actual standard ports, all domains, four PHP versions, two Nginx versions and isolation."""
from acme_acceptance import ACMEAcceptance,ROOT
import json
c=ACMEAcceptance();p=c.p;state=json.loads((ROOT/'.local/primary-domain-working.json').read_text());report={'checks':[]}
def inspect(php=None):
 result=p.vm('sudo','python3','/workspace/scripts/check-standard-ingress.py',check=False);assert result.returncode==0,result.stderr; r=json.loads(result.stdout)
 if php:
  matches=[v for v in r['https'] if v['site_id']==state['php']];assert len(matches)==4
  for item in matches:assert php in item['body'],item
 return r
try:
 before=json.loads(p.vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py').stdout);(ROOT/'.local/standard-ingress-before.json').write_text(json.dumps(before,sort_keys=True))
 for sid in state.values():c.configure(sid,{'public_ingress':True})
 inspect('8.4.25');report['checks'].append('IPv4 and IPv6 standard HTTP/HTTPS, exact SNI and preserved 301 query strings; old private sites inaccessible on standard ports')
 for release in ['php-8.2.33','php-8.3.33','php-8.5.10','php-8.4.25']:
  p.wait(p.api('/sites/'+state['php']+'/php',{'release_id':release})['job_id'],timeout=120);inspect(release[4:])
 for release in ['nginx-1.31.5','nginx-1.30.4']:
  p.wait(p.api('/runtimes/nginx/switch',{'release_id':release})['job_id'],timeout=120);inspect('8.4.25')
 report['checks'].append('four PHP versions and both Nginx series preserve standard HTTPS and all other websites')
 for sid in state.values():c.configure(sid,{'public_ingress':False})
 inspect();c.verify(c.site(state['php']))
 for sid in state.values():c.configure(sid,{'public_ingress':True})
 inspect('8.4.25')
 p.wait(p.api('/sites/'+state['php']+'/disable',{})['job_id'],timeout=120);inspect()
 p.wait(p.api('/sites/'+state['php']+'/enable',{})['job_id'],timeout=120);inspect('8.4.25');report['checks'].append('closing standard ingress and stopping website remove content and TLS for both address families, re-enable restores them')
 site=c.site(state['php']);settings={**site['settings'],'mode':'proxy','proxy_url':'http://127.0.0.1:18089/'};preview=p.api('/sites/'+site['id']+'/settings/preview',{'settings':settings,'expected_revision':site['settings_revision']});job=p.api('/sites/'+site['id']+'/settings',{'settings':settings,'expected_revision':site['settings_revision'],'expected_config_sha':preview['config_sha']})['job_id'];p.wait(job,expected='failed',timeout=120);assert c.site(site['id'])['settings_revision']==site['settings_revision'];inspect('8.4.25');c.configure(site['id'],{});report['checks'].append('unreachable candidate proxy rolls back and preserves old standard HTTPS and revision')
 after=json.loads(p.vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py').stdout);(ROOT/'.local/standard-ingress-after.json').write_text(json.dumps(after,sort_keys=True))
 for key in ['site_configs','php_configs']:assert {k:v for k,v in before[key].items() if k not in state.values()}=={k:v for k,v in after[key].items() if k not in state.values()},key
 for key in ['mysql_checksums','mysql_services','php_extension_files']:assert before[key]==after[key],key
 report['actual']=inspect('8.4.25');report['sites']={k:c.site(v) for k,v in state.items()};(ROOT/'.local/standard-ingress-acceptance.json').write_text(json.dumps(report,ensure_ascii=False,indent=2));print('PASS actual IPv4/IPv6 standard ingress, version matrix, rollback, enable/disable and older resources',flush=True)
finally:c.close()
