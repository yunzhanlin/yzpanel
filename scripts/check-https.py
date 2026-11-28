#!/usr/bin/env python3
"""Read-only VM TLS checks: standard hostname/time/chain verification and exact leaf pinning."""
import sqlite3,json,ssl,socket,http.client,hashlib
con=sqlite3.connect('file:/var/lib/panel/panel.db?mode=ro',uri=True);checks=[]
for sid,domain,status,settings in con.execute('SELECT id,domain,status,settings_json FROM sites ORDER BY id'):
 settings=json.loads(settings);tls=settings.get('tls')
 for host in [domain]+settings.get('domains',[]):
  if not tls or status=='stopped':
   # Negative-only check: success of any TLS handshake is an error, including an untrusted leftover.
   context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);context.check_hostname=False;context.verify_mode=ssl.CERT_NONE
   try:
    with socket.create_connection(('127.0.0.1',19102),timeout=3) as raw:
     with context.wrap_socket(raw,server_hostname=host):pass
   except (ssl.SSLError,ConnectionError):continue
   raise AssertionError('Unexpected TLS listener: '+host)
  chain,metadata=con.execute('SELECT certificate_pem,metadata FROM certificates WHERE id=?',(tls['certificate_id'],)).fetchone();metadata=json.loads(metadata)
  context=ssl.create_default_context(cadata=chain);context.verify_flags|=ssl.VERIFY_X509_PARTIAL_CHAIN
  with socket.create_connection(('127.0.0.1',19102),timeout=5) as raw:
   with context.wrap_socket(raw,server_hostname=host) as secure:
    fingerprint=hashlib.sha256(secure.getpeercert(binary_form=True)).hexdigest();assert fingerprint==metadata['fingerprint']
    secure.sendall(('GET /__panel_health_'+sid+' HTTP/1.1\r\nHost: '+host+'\r\nConnection: close\r\n\r\n').encode());response=http.client.HTTPResponse(secure);response.begin();body=response.read().decode();assert response.status==200 and body.startswith('panel:'+sid+':')
    checks.append({'site_id':sid,'domain':host,'https':200,'fingerprint':fingerprint,'protocol':secure.version()})
print(json.dumps(checks))
