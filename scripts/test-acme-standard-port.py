"""Use actual CA HTTP-01 on standard port 80, then restore the local CA's development port."""
from acme_acceptance import ACMEAcceptance,ROOT
import json
c=ACMEAcceptance();p=c.p;sid=json.loads((ROOT/'.local/primary-domain-working.json').read_text())['php'];config='/etc/panel/acme-test/pebble.json'
def write(content):p.vm('sudo','python3','-',input='from pathlib import Path\nPath('+repr(config)+').write_text('+repr(content)+')\n')
try:
 assert not [j for j in p.api('/jobs') if j['state'] in ('queued','running','needs_attention')]
 original=p.vm('sudo','cat',config).stdout;settings=json.loads(original);assert settings['pebble']['httpPort']==19101
 site=c.site(sid);assert site['settings']['public_ingress'];old=c.verify(site)
 try:
  settings['pebble']['httpPort']=80;write(json.dumps(settings));p.vm('sudo','systemctl','restart','panel-pebble');c.remember_ca()
  job=c.request(site);p.wait(job,timeout=180);certificate=c.verify(c.site(sid));assert certificate['fingerprint']!=old['fingerprint']
  assert 'PEBBLE_VA_ALWAYS_VALID' not in p.vm('systemctl','show','panel-pebble','--property=Environment','--value').stdout
 finally:
  write(original);p.vm('sudo','systemctl','restart','panel-pebble');c.remember_ca()
 assert p.vm('sudo','cat',config).stdout==original
 report={'site':sid,'order':job,'certificate':certificate,'actual_ca_http01_port':80,'restored_test_ca_http_port':19101,'public_ca':False}
 (ROOT/'.local/acme-standard-port-acceptance.json').write_text(json.dumps(report,ensure_ascii=False,indent=2));print('PASS real local CA validates HTTP-01 via standard port 80; original development CA configuration restored',flush=True)
finally:c.close()
