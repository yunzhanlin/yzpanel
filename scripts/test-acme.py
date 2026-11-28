"""Issue a real local ACME certificate through Nginx HTTP-01 and verify deployed HTTPS."""
from acme_acceptance import ACMEAcceptance,ROOT
import json,time
c=ACMEAcceptance();p=c.p;checkpoint=ROOT/'.local/acme-working.json';state=json.loads(checkpoint.read_text()) if checkpoint.exists() else {}
try:
 c.remember_ca()
 if not state.get('site'):
  slug='acme-'+str(int(time.time()));p.wait(p.api('/sites',{'name':'ACME 申请与续期验收','slug':slug,'php_version_id':'php-8.4.25'})['job_id'],timeout=120);state['site']=next(s['id'] for s in p.api('/sites') if s['slug']==slug);checkpoint.write_text(json.dumps(state))
 site=c.site(state['site']);site=c.configure(site['id'],{'domains':[site['slug']+'-alias.localhost']})
 if not state.get('first_order'):state['first_order']=c.request(site);checkpoint.write_text(json.dumps(state))
 p.wait(state['first_order'],timeout=300)
 order=p.api('/acme/orders/'+state['first_order']);site=c.site(state['site']);assert site['settings']['acme'] and site['settings']['tls']['certificate_id']==order['certificate_id'];assert order['order_url'] and order['prepare_job'] and order['deploy_job']
 cert=c.verify(site);assert '8.4.25' in c.page(site)['body']
 actual=p.vm('sudo','python3','/workspace/scripts/check-https.py');checks=json.loads(actual.stdout)
 environment=p.vm('systemctl','show','panel-pebble','--property=Environment','--value').stdout;assert 'PEBBLE_VA_ALWAYS_VALID' not in environment and 'PEBBLE_AUTHZREUSE=0' in environment
 storage=json.loads(p.vm('sudo','python3','-',input='''import sqlite3,json,hashlib
s=sqlite3.connect('/var/lib/panel/panel.db');accounts=s.execute('SELECT key_cipher FROM acme_accounts').fetchall();orders=s.execute('SELECT key_cipher FROM acme_orders').fetchall();assert accounts and orders
for row in accounts+orders:assert isinstance(row[0],bytes) and b'PRIVATE KEY' not in row[0] and len(row[0])>100
assert s.execute('SELECT count(*) FROM acme_challenges').fetchone()[0]==0
print(json.dumps({'encrypted_accounts':len(accounts),'encrypted_order_keys':len(orders),'remaining_challenges':0}))
''').stdout)
 report={'site':site,'order':order,'certificate':cert,'https_checks':checks,'storage':storage,'actual_ca_validation':True,'public_ca':False}
 (ROOT/'.local/acme-acceptance.json').write_text(json.dumps(report,ensure_ascii=False,indent=2));print('PASS real local ACME HTTP-01, CA issuance, encrypted credentials and deployed PHP HTTPS',flush=True)
finally:c.close()
