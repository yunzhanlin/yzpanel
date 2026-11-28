"""Actual Linux TLS, certificate upload, transaction rollback and multi-version acceptance."""
from panel_client import PanelClient,ROOT
import json,time,subprocess,ssl,socket,http.client,hashlib,os
p=PanelClient();report={'checks':[]};checkpoint=ROOT/os.environ.get('PANEL_CERTIFICATES_CHECKPOINT','.local/certificates-working.json');fixtures=ROOT/os.environ.get('PANEL_TLS_FIXTURES','.local/tls-fixtures')
fixture_builder=os.environ.get('PANEL_TLS_FIXTURE_BUILDER',str(ROOT/'.build/tls-fixtures'))
report_path=ROOT/os.environ.get('PANEL_CERTIFICATES_REPORT','.local/certificates-acceptance.json')
def save():checkpoint.write_text(json.dumps(state,indent=2))
def site(id):return p.api('/sites/'+id+'/settings')
def configure(id,patch,expected='succeeded'):
 current=site(id);target={**current['settings'],**patch};preview=p.api('/sites/'+id+'/settings/preview',{'settings':target,'expected_revision':current['settings_revision']})
 job=p.api('/sites/'+id+'/settings',{'settings':target,'expected_revision':current['settings_revision'],'expected_config_sha':preview['config_sha']})['job_id'];p.wait(job,expected,90);return site(id),job

def tls_get(s,path='/',domain=None):
 domain=domain or s['domain'];context=ssl.create_default_context(cafile=str(fixtures/'ca.pem'))
 with socket.create_connection(('127.0.0.1',19102),timeout=5) as raw:
  with context.wrap_socket(raw,server_hostname=domain) as conn:
   fingerprint=hashlib.sha256(conn.getpeercert(binary_form=True)).hexdigest()
   conn.sendall(('GET '+path+' HTTP/1.1\r\nHost: '+domain+'\r\nConnection: close\r\n\r\n').encode())
   response=http.client.HTTPResponse(conn);response.begin();return response.status,response.read().decode(),fingerprint

def http_get(s,path='/'):
 c=http.client.HTTPConnection('127.0.0.1',19101,timeout=5)
 try:c.request('GET',path,headers={'Host':s['domain']});r=c.getresponse();r.read();return r.status,r.getheader('Location')
 finally:c.close()
def reject_https(s):
 try:tls_get(s);raise AssertionError('disabled HTTPS accepted')
 except (ssl.SSLError,ConnectionError):pass

def upload(name,file):return p.api('/certificates',{'name':name,'certificate_pem':(fixtures/(file+'.pem')).read_text(),'private_key_pem':(fixtures/(file+'.key')).read_text()})
try:
 state=json.loads(checkpoint.read_text()) if checkpoint.exists() else {}
 for kind,php in [('static',''),('php','php-8.4.25')]:
  if kind not in state:
   slug='tls-'+kind+'-'+str(int(time.time()));p.wait(p.api('/sites',{'name':'HTTPS '+('静态' if kind=='static' else 'PHP')+'验收','slug':slug,'php_version_id':php})['job_id']);state[kind]=next(s['id'] for s in p.api('/sites') if s['slug']==slug);save()
 static=site(state['static']);php=site(state['php']);alias=static['slug']+'-alias.localhost'
 if not fixtures.exists():subprocess.run([fixture_builder,str(fixtures),','.join([static['domain'],php['domain'],alias])],check=True)
 for name in ['first','replacement','wrong-domain']:
  if name not in state:state[name]=upload('HTTPS 验收 '+name,name);save()
 for bad in ['expired','future']:
  try:upload('invalid',bad);raise AssertionError('invalid certificate accepted')
  except RuntimeError:pass
 try:p.api('/certificates',{'name':'wrong pair','certificate_pem':(fixtures/'first.pem').read_text(),'private_key_pem':(fixtures/'replacement.key').read_text()});raise AssertionError('mismatched private key accepted')
 except RuntimeError:pass
 inventory=p.api('/certificates');assert 'BEGIN ' not in json.dumps(inventory)
 report['checks'].append('upload validates pair, expiry and future lifetime; metadata excludes certificate and private key PEM')
 others={s['id']:s['runtime_instance_id'] for s in p.api('/sites') if s['id'] not in [state['static'],state['php']]}
 static,_=configure(static['id'],{'domains':[alias],'tls':{'certificate_id':state['first']['id'],'redirect':False},'mode':'files','proxy_url':''})
 assert http_get(static)[0]==200
 for domain in [static['domain'],alias]:
  status,body,fingerprint=tls_get(static,domain=domain);assert status==200 and fingerprint==state['first']['fingerprint']
 static,_=configure(static['id'],{'tls':{'certificate_id':state['first']['id'],'redirect':True}})
 status,location=http_get(static,'/a/b?x=1&value=%2F');assert status==301 and location=='https://'+static['domain']+':19102/a/b?x=1&value=%2F'
 assert tls_get(static)[0]==200
 php,_=configure(php['id'],{'tls':{'certificate_id':state['first']['id'],'redirect':True},'mode':'files','proxy_url':''})
 try:p.api('/sites/'+php['id']+'/files/action',{'action':'create','path':'tls.php','content':"<?php header('Content-Type: application/json'); echo json_encode(['php'=>PHP_VERSION,'https'=>$_SERVER['HTTPS'] ?? '']);"})
 except RuntimeError as e:
  if '存在' not in str(e) and 'file exists' not in str(e):raise
 actual=json.loads(tls_get(php,'/tls.php')[1]);assert actual['php']=='8.4.25' and actual['https']=='on',actual
 report['checks'].append('actual CA-verified TLS/SNI for primary and alias; HTTP/HTTPS coexistence, forced redirect preserves path/query; PHP receives HTTPS=on')
 # Validation failure must happen before configuration mutation.
 current=site(static['id'])
 for patch in [{'tls':{'certificate_id':state['wrong-domain']['id'],'redirect':True}},{'domains':[alias,'uncovered.localhost']}]:
  try:p.api('/sites/'+static['id']+'/settings/preview',{'settings':{**current['settings'],**patch},'expected_revision':current['settings_revision']});raise AssertionError('uncovered domain accepted')
  except RuntimeError:pass
 assert tls_get(static)[2]==state['first']['fingerprint']
 # Candidate cert installs successfully, but broken upstream must restore the previous served certificate.
 static,_=configure(static['id'],{'tls':{'certificate_id':state['replacement']['id'],'redirect':True},'mode':'proxy','proxy_url':'http://127.0.0.1:18089/'},'failed')
 assert tls_get(static)[0]==200 and tls_get(static)[2]==state['first']['fingerprint']
 static,_=configure(static['id'],{'mode':'files','proxy_url':'','tls':{'certificate_id':state['replacement']['id'],'redirect':True}})
 assert tls_get(static)[2]==state['replacement']['fingerprint']
 # Existing root material with weakened key permissions must not be reused by the executor.
 keypath='/etc/panel/certificates/'+state['first']['id']+'/key.pem'
 p.vm('sudo','chmod','0644',keypath)
 try:
  static,job=configure(static['id'],{'tls':{'certificate_id':state['first']['id'],'redirect':True}},'failed')
  assert tls_get(static)[2]==state['replacement']['fingerprint']
 finally:p.vm('sudo','chmod','0600',keypath)
 p.api('/jobs/'+job+'/retry',{});p.wait(job,timeout=90);static=site(static['id']);assert tls_get(static)[2]==state['first']['fingerprint']
 report['checks'].append('uncovered domains rejected; bad upstream rolls back actual served certificate; unsafe root key rejected, repaired and same job retried')
 for version in ['8.2.33','8.3.33','8.5.10','8.4.25']:
  p.wait(p.api('/sites/'+php['id']+'/php',{'release_id':'php-'+version})['job_id'],timeout=90);php=site(php['id']);assert json.loads(tls_get(php,'/tls.php')[1])=={'php':version,'https':'on'}
 for version in ['nginx-1.31.5','nginx-1.30.4']:
  p.wait(p.api('/runtimes/nginx/switch',{'release_id':version})['job_id'],timeout=120);assert tls_get(static)[2]==state['first']['fingerprint'];assert json.loads(tls_get(php,'/tls.php')[1])['php']=='8.4.25'
 report['checks'].append('all four PHP releases and both Nginx series preserve certificate bindings and actual HTTPS application responses')
 p.wait(p.api('/sites/'+static['id']+'/disable',{})['job_id'],timeout=90);assert http_get(static)[0]==404;reject_https(static)
 p.wait(p.api('/sites/'+static['id']+'/enable',{})['job_id'],timeout=90);static=site(static['id']);assert tls_get(static)[0]==200
 static,_=configure(static['id'],{'tls':None});assert http_get(static)[0]==200;reject_https(static)
 static,_=configure(static['id'],{'tls':{'certificate_id':state['first']['id'],'redirect':True}});assert tls_get(static)[0]==200
 assert others=={s['id']:s['runtime_instance_id'] for s in p.api('/sites') if s['id'] not in [state['static'],state['php']]}
 # Verify encryption and private file modes without printing keys, ciphertext or credentials.
 private=(fixtures/'first.key').read_text()
 script='''import sqlite3,json,pathlib,stat
key=KEY
con=sqlite3.connect('/var/lib/panel/panel.db')
cipher=con.execute('SELECT key_cipher FROM certificates WHERE id=?',(ID,)).fetchone()[0]
assert isinstance(cipher,bytes) and key.encode() not in cipher and len(cipher)>len(key)
for table,column in [('jobs','payload'),('runtime_jobs','payload'),('audit_logs','target'),('audit_logs','result')]:
 assert not any('BEGIN PRIVATE KEY' in str(row[0]) for row in con.execute('SELECT '+column+' FROM '+table))
p=pathlib.Path('/etc/panel/certificates')/ID
assert stat.S_IMODE(p.stat().st_mode)==0o700
assert stat.S_IMODE((p/'key.pem').stat().st_mode)==0o600
print(json.dumps({'encrypted':True,'private_key_mode':'0600','private_directory_mode':'0700','job_and_audit_no_private_material':True}))
'''.replace('KEY',repr(private),1).replace('ID',repr(state['first']['id']))
 report['storage']=json.loads(p.vm('sudo','python3','-',input=script).stdout)
 report['checks'].append('disable removes both listeners; TLS removal rejects handshakes; re-enable works; other site bindings unchanged; private-key storage verified')
 report['static']=site(static['id']);report['php']=site(php['id']);report['certificates']=p.api('/certificates')
 report_path.write_text(json.dumps(report,ensure_ascii=False,indent=2))
 print('PASS certificate upload, actual TLS, failures, multi-version switches and site lifecycle',flush=True)
finally:p.close()
