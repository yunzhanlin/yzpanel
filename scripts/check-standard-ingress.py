#!/usr/bin/env python3
"""Read-only VM checks for IPv4/IPv6 80/443, SNI, redirects and disabled site isolation."""
import sqlite3,json,ssl,socket,http.client,hashlib
s=sqlite3.connect('file:/var/lib/panel/panel.db?mode=ro',uri=True);checks=[]
def request_http(address,host,path):
 c=http.client.HTTPConnection(address,80,timeout=4)
 try:
  c.request('GET',path,headers={'Host':host});r=c.getresponse();return r.status,r.read().decode(),r.getheader('Location')
 finally:c.close()
for sid,domain,status,settings in s.execute('SELECT id,domain,status,settings_json FROM sites ORDER BY id'):
 settings=json.loads(settings);active=settings.get('public_ingress',False) and status in ('running','needs_attention');tls=settings.get('tls')
 for address in ['127.0.0.1','::1']:
  for host in [domain]+settings.get('domains',[]):
   code,body,_=request_http(address,host,'/__panel_health_'+sid)
   assert code==(200 if active else 404),(host,address,code)
   if active:assert body.startswith('panel:'+sid+':')
   if not active or not tls:
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);context.check_hostname=False;context.verify_mode=ssl.CERT_NONE
    try:
     with socket.create_connection((address,443),timeout=4) as raw:
      with context.wrap_socket(raw,server_hostname=host):pass
    except (ssl.SSLError,ConnectionError):continue
    raise AssertionError('Unconfigured standard TLS accepted: '+host)
   chain,metadata=s.execute('SELECT certificate_pem,metadata FROM certificates WHERE id=?',(tls['certificate_id'],)).fetchone();metadata=json.loads(metadata)
   context=ssl.create_default_context(cadata=chain);context.verify_flags|=ssl.VERIFY_X509_PARTIAL_CHAIN
   with socket.create_connection((address,443),timeout=4) as raw:
    with context.wrap_socket(raw,server_hostname=host) as secure:
     fingerprint=hashlib.sha256(secure.getpeercert(binary_form=True)).hexdigest();assert fingerprint==metadata['fingerprint']
     secure.sendall(('GET / HTTP/1.1\r\nHost: '+host+'\r\nConnection: close\r\n\r\n').encode());r=http.client.HTTPResponse(secure);r.begin();actual=r.read().decode();assert 200<=r.status<500
     if tls.get('redirect'):
      path='/__panel_tls_redirect_check?panel=1&path=%2F';code,_,location=request_http(address,host,path);assert code==301 and location=='https://'+host+path
     checks.append({'site_id':sid,'domain':host,'address':address,'fingerprint':fingerprint,'https':r.status,'body':actual})
print(json.dumps({'sites_checked':s.execute('SELECT count(*) FROM sites').fetchone()[0],'https':checks}))
