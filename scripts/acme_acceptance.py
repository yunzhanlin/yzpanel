"""Private local client helpers for actual ACME acceptance. No public CA registration."""
from panel_client import PanelClient,ROOT
import json,ssl,socket,http.client,hashlib
class ACMEAcceptance:
 def __init__(self):self.p=PanelClient();self.trust=ROOT/'.local/acme-trust.pem'
 def remember_ca(self):
  cert=self.p.vm('curl','--retry','10','--retry-connrefused','--retry-delay','1','--fail','--silent','--show-error','--cacert','/etc/panel/acme/pebble-ca.pem','https://localhost:15000/roots/0').stdout
  previous=self.trust.read_text() if self.trust.exists() else ''
  if cert not in previous:self.trust.write_text(previous+cert+'\n')
 def request(self,site,auto=True,redirect=True):
  provider=self.p.api('/acme/providers/pebble');assert provider['directory']=='https://localhost:14000/dir'
  return self.p.api('/acme/orders',{'site_id':site['id'],'provider':'pebble','email':'acceptance@example.test','terms_url':provider['terms'],'accept_terms':True,'auto_renew':auto,'redirect':redirect})['job_id']
 def site(self,id):return self.p.api('/sites/'+id+'/settings')
 def configure(self,id,patch):
  s=self.site(id);settings={**s['settings'],**patch};preview=self.p.api('/sites/'+id+'/settings/preview',{'settings':settings,'expected_revision':s['settings_revision']});job=self.p.api('/sites/'+id+'/settings',{'settings':settings,'expected_revision':s['settings_revision'],'expected_config_sha':preview['config_sha']})['job_id'];self.p.wait(job,timeout=120);return self.site(id)
 def page(self,site,domain=None,path='/'):
  domain=domain or site['domain'];context=ssl.create_default_context(cafile=str(self.trust))
  with socket.create_connection(('127.0.0.1',19102),timeout=5) as raw:
   with context.wrap_socket(raw,server_hostname=domain) as secure:
    fingerprint=hashlib.sha256(secure.getpeercert(binary_form=True)).hexdigest();secure.sendall(('GET '+path+' HTTP/1.1\r\nHost: '+domain+'\r\nConnection: close\r\n\r\n').encode());r=http.client.HTTPResponse(secure);r.begin();return {'status':r.status,'fingerprint':fingerprint,'body':r.read().decode()}
 def verify(self,site):
  cert=next(c for c in self.p.api('/certificates') if c['id']==site['settings']['tls']['certificate_id'])
  for domain in [site['domain']]+site['settings']['domains']:
   actual=self.page(site,domain);assert actual['status']==200 and actual['fingerprint']==cert['fingerprint']
  assert not cert['trusted'];return cert
 def close(self):self.p.close()
