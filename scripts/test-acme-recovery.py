"""Actual CA validation failure, service interruption, persisted-order recovery and timer renewal."""
from acme_acceptance import ACMEAcceptance,ROOT
import json,time,urllib.request
c=ACMEAcceptance();p=c.p;state=json.loads((ROOT/'.local/acme-working.json').read_text());sid=state['site'];report={'checks':[]}
def site():return c.site(sid)
def order(id):return p.api('/acme/orders/'+id)
def rule():return next(r for r in p.api('/acme/renewals') if r['site_id']==sid)
def sql(script):return p.vm('sudo','python3','-',input=script).stdout
def reload():p.vm('sudo','/opt/panel/bin/panel-executor','--nginx-operation','test');p.vm('sudo','systemctl','reload','nginx')
def write_config(content):sql('from pathlib import Path\np=Path('+repr('/etc/panel/sites-enabled/'+sid+'.conf')+')\np.write_text('+repr(content)+')\n');reload()
def completed(job):p.wait(job,timeout=300);s=site();cert=c.verify(s);return cert
try:
 c.remember_ca();before=json.loads(p.vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py').stdout)
 (ROOT/'.local/acme-recovery-before.json').write_text(json.dumps(before,sort_keys=True))
 first=c.verify(site());job=c.request(site());renewed=completed(job);assert renewed['fingerprint']!=first['fingerprint'];report['manual_order']=job;report['checks'].append('fresh manual renewal signs and deploys a different certificate, including recovery of a finalize response without Location')
 # The panel's preflight gets the correct token; only the actual CA's requests get a wrong answer.
 original=p.vm('sudo','cat','/etc/panel/sites-enabled/'+sid+'.conf').stdout
 needle='location ^~ /.well-known/acme-challenge/ {\n';assert original.count(needle)==2
 injected=original.replace(needle,needle+'    if ($http_user_agent ~ "LetsEncrypt-Pebble-VA") { return 200 "deliberately-wrong-authorization"; }\n')
 try:
  write_config(injected);failed=c.request(site());p.wait(failed,expected='failed',timeout=120);failed_order=order(failed);assert 'authorization error' in failed_order['error'];assert c.verify(site())['fingerprint']==renewed['fingerprint']
 finally:write_config(original)
 assert p.vm('sudo','cat','/etc/panel/sites-enabled/'+sid+'.conf').stdout==original
 p.api('/jobs/'+failed+'/retry',{});retried=completed(failed);assert order(failed)['order_url']!=failed_order['order_url'];report['validation_retry']=failed;report['checks'].append('real CA rejects incorrect HTTP-01 authorization, old HTTPS stays valid, original config restored, same local job retries a new remote order')
 # An unavailable CA is a failed durable job, without interrupting the currently served certificate.
 interrupted=c.request(site())
 try:
  p.vm('sudo','systemctl','stop','panel-pebble');p.wait(interrupted,expected='failed',timeout=90);assert c.verify(site())['fingerprint']==retried['fingerprint']
 finally:p.vm('sudo','systemctl','start','panel-pebble')
 c.remember_ca();p.api('/jobs/'+interrupted+'/retry',{});recovered=completed(interrupted);report['ca_restart_order']=interrupted;report['checks'].append('CA outage leaves the business certificate active; restarted ephemeral CA reuses persisted local account key and successful retry deploys a fresh certificate')
 # Pause only the test CA after a remote URI is durable, restart the actual panel, then resume CA.
 resumed=c.request(site());deadline=time.monotonic()+30;remote=''
 while time.monotonic()<deadline:
  o=order(resumed)
  if o['order_url'] and not o['certificate_id']:remote=o['order_url'];break
  if o['state'] in ('failed','succeeded'):raise AssertionError('order finished before interruption point')
  time.sleep(.05)
 assert remote,'no durable remote order'
 p.vm('sudo','systemctl','kill','--signal=STOP','panel-pebble')
 try:
  p.vm('sudo','systemctl','restart','panel')
  ready=False
  for _ in range(30):
   try:
    with urllib.request.urlopen('http://127.0.0.1:19100/api/ready',timeout=2) as r:ready=r.status==200
    if ready:break
   except Exception:pass
   time.sleep(.2)
  assert ready
 finally:p.vm('sudo','systemctl','kill','--signal=CONT','panel-pebble')
 current=completed(resumed);assert order(resumed)['order_url']==remote;assert order(resumed)['attempt']==1;report['panel_restart_order']=resumed;report['checks'].append('real panel restart resumes the same remote order and encrypted CSR key without a second order')
 # Move only this fixture's scheduled check into the past; keep real clock and certificate validity unchanged.
 existing={j['id'] for j in p.api('/jobs')};sql("import sqlite3\ns=sqlite3.connect('/var/lib/panel/panel.db');s.execute('UPDATE acme_renewals SET next_attempt_at=0 WHERE site_id=?',("+repr(sid)+",));s.commit()")
 deadline=time.monotonic()+65;scheduled=None
 while time.monotonic()<deadline:
  scheduled=next((j['id'] for j in p.api('/jobs') if j['id'] not in existing and j['kind']=='acme_certificate' and j['site_id']==sid),None)
  if scheduled:break
  time.sleep(1)
 assert scheduled,'actual scheduler failed to enqueue a due renewal'
 final=completed(scheduled);assert final['fingerprint']!=current['fingerprint'];assert rule()['enabled'] and not rule()['last_error'];report['scheduled_order']=scheduled;report['checks'].append('the actual background scheduler renews a real seven-day certificate when its persisted check is due')
 # An explicit binding change or disabled validation route pauses the previous renewal rule.
 c.configure(sid,{'tls':{'certificate_id':first['id'],'redirect':True}})
 deadline=time.monotonic()+65
 while rule()['enabled'] and time.monotonic()<deadline:time.sleep(1)
 assert not rule()['enabled'];assert c.verify(site())['fingerprint']==first['fingerprint']
 c.configure(sid,{'tls':{'certificate_id':final['id'],'redirect':True}});p.api('/acme/renewals/'+sid,{'enabled':True})
 c.configure(sid,{'acme':False});deadline=time.monotonic()+65
 while rule()['enabled'] and time.monotonic()<deadline:time.sleep(1)
 assert not rule()['enabled'];assert c.verify(site())['fingerprint']==final['fingerprint']
 c.configure(sid,{'acme':True});p.api('/acme/renewals/'+sid,{'enabled':True});report['checks'].append('changing the certificate or disabling HTTP-01 pauses old automatic renewal; restoring the route and explicit re-enable restore the rule')
 after=json.loads(p.vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py').stdout)
 (ROOT/'.local/acme-recovery-after.json').write_text(json.dumps(after,sort_keys=True))
 (ROOT/'.local/acme-recovery-steps.json').write_text(json.dumps(report,ensure_ascii=False,indent=2))
 assert {k:v for k,v in before['site_configs'].items() if k!=sid}=={k:v for k,v in after['site_configs'].items() if k!=sid}
 # The binding journal contains the complete site, including the deliberately changed TLS settings.
 assert {k:v for k,v in before['php_configs'].items() if k!=sid}=={k:v for k,v in after['php_configs'].items() if k!=sid}
 assert {k:v for k,v in before['php_configs'][sid].items() if k!='binding_sha'}=={k:v for k,v in after['php_configs'][sid].items() if k!='binding_sha'}
 for key in ['mysql_checksums','mysql_services','php_extension_files']:assert before[key]==after[key],key
 assert after['acme']['acme_challenges']['rows']==0
 report['site']=site();report['certificate']=c.verify(site());report['renewal']=rule();(ROOT/'.local/acme-recovery-acceptance.json').write_text(json.dumps(report,ensure_ascii=False,indent=2));print('PASS real CA failure, CA and API interruption, same-order recovery, scheduler renewal, and user-choice preservation',flush=True)
finally:c.close()
