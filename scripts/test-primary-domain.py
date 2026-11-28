"""Create independent primary domains and verify real PHP/Nginx/TLS with preserved older sites."""
from acme_acceptance import ACMEAcceptance,ROOT
import json,time
c=ACMEAcceptance();p=c.p;checkpoint=ROOT/'.local/primary-domain-working.json';state=json.loads(checkpoint.read_text()) if checkpoint.exists() else {}
try:
 before=json.loads(p.vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py').stdout)
 (ROOT/'.local/primary-domain-before.json').write_text(json.dumps(before,sort_keys=True))
 for kind,php in [('static',''),('php','php-8.4.25')]:
  if kind not in state:
   slug='domain-'+kind+'-'+str(int(time.time()));domain='www.'+slug+'.example.test'
   job=p.api('/sites',{'name':'独立主域名 '+kind,'slug':slug,'domain':domain,'php_version_id':php})['job_id'];site=next(s for s in p.api('/sites') if s['slug']==slug);state[kind]=site['id'];checkpoint.write_text(json.dumps(state));p.wait(job,timeout=120)
  site=c.site(state[kind]);assert site['domain']!=site['slug']+'.localhost';status,body=p.page(site);assert status==200
  c.configure(site['id'],{'domains':['alias.'+site['domain']]})
  count=len(p.api('/sites'))
  for bad in [site['domain'],'alias.'+site['domain'],site['domain']+'; include /etc/passwd','https://'+site['domain']]:
   try:p.api('/sites',{'name':'拒绝重复或注入','slug':'rejected-'+str(time.time_ns())[-12:],'domain':bad});raise AssertionError('invalid primary domain accepted')
   except RuntimeError:pass
  assert len(p.api('/sites'))==count
 site=c.site(state['php'])
 for release in ['php-8.2.33','php-8.3.33','php-8.5.10','php-8.4.25']:
  p.wait(p.api('/sites/'+site['id']+'/php',{'release_id':release})['job_id'],timeout=120);site=c.site(site['id']);assert release[4:] in p.page(site)[1]
 for release in ['nginx-1.31.5','nginx-1.30.4']:
  p.wait(p.api('/runtimes/nginx/switch',{'release_id':release})['job_id'],timeout=120)
  for kind in ['static','php']:assert p.page(c.site(state[kind]))[0]==200
 c.remember_ca();site=c.site(state['php']);job=c.request(site);p.wait(job,timeout=180);site=c.site(site['id']);certificate=c.verify(site);assert '8.4.25' in c.page(site)['body']
 p.wait(p.api('/sites/'+site['id']+'/disable',{})['job_id'],timeout=120);assert p.page(c.site(site['id']))[0]==404
 p.wait(p.api('/sites/'+site['id']+'/enable',{})['job_id'],timeout=120);c.verify(c.site(site['id']))
 after=json.loads(p.vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py').stdout);(ROOT/'.local/primary-domain-after.json').write_text(json.dumps(after,sort_keys=True))
 for key in ['site_configs','php_configs']:
  assert {k:v for k,v in before[key].items() if k not in state.values()}=={k:v for k,v in after[key].items() if k not in state.values()},key
 for key in ['mysql_checksums','mysql_services','php_extension_files']:assert before[key]==after[key],key
 report={'static':c.site(state['static']),'php':c.site(state['php']),'certificate':certificate,'acme_order':job,'checks':['independent primary domains','domain and pending alias conflict rejection without orphan sites','four real PHP versions','two real Nginx versions','real local ACME HTTP-01 and two-domain HTTPS','disable and enable','older site and database preservation'],'public_ca':False}
 (ROOT/'.local/primary-domain-acceptance.json').write_text(json.dumps(report,ensure_ascii=False,indent=2));print('PASS independent primary domains, domain reservation, four PHP and two Nginx versions, actual ACME TLS and old resources',flush=True)
finally:c.close()
