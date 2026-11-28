"""Actual development account security. Restores the original login method in finally."""
from panel_client import PanelClient,ROOT,DEV
import json,time,base64,hmac,hashlib,struct,http.cookiejar,urllib.request,urllib.error,concurrent.futures
p=PanelClient();access=json.loads((DEV/'private/access.json').read_text());password=access['password'];username=access['username'];report={'checks':[]};restore_needed=False

def http_client():return urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
def call(client,path,body=None,csrf=''):
 req=urllib.request.Request('http://127.0.0.1:19100/api'+path,data=None if body is None else json.dumps(body).encode(),headers={'Content-Type':'application/json','Origin':'http://127.0.0.1:19100','X-CSRF-Token':csrf})
 try:
  with client.open(req,timeout=30) as r:return r.status,json.load(r)
 except urllib.error.HTTPError as e:return e.code,json.load(e)
def login(client,pwd,code=''):
 result=call(client,'/login',{'username':username,'password':pwd,'code':code})
 if result[0]==429:
  print('Login rate limit enforced; waiting for its normal window',flush=True)
  for _ in range(3):
   time.sleep(21);result=call(client,'/login',{'username':username,'password':pwd,'code':code})
   if result[0]!=429:break
 return result

def mutate(action,body):
 out=p.api('/account/'+action,body)
 if out.get('csrf'):p.csrf=out['csrf']
 return out

def otp(secret,step=None):
 step=int(time.time())//30 if step is None else step
 digest=hmac.new(base64.b32decode(secret),struct.pack('>Q',step),hashlib.sha1).digest();pos=digest[-1]&15
 return str((int.from_bytes(digest[pos:pos+4],'big')&0x7fffffff)%1000000).zfill(6)
def wait_next_step():
 remaining=30-time.time()%30
 print('Waiting for the next independent authenticator time step',flush=True);time.sleep(remaining+1)

try:
 state=p.api('/account');assert not state['totp_enabled'],'Existing MFA must not be changed by acceptance tests'
 denied=p.vm('/opt/panel/bin/panel','--recover-account',username,input=password+'\n',check=False);assert denied.returncode!=0 and 'root' in denied.stderr,'Unprivileged recovery was not refused'
 report['checks'].append('Non-root local recovery is refused')
 second=http_client();assert login(second,password)[0]==200
 restore_needed=True
 setup=mutate('setup',{'password':password});secret=setup['secret'];assert len(secret)==32 and setup['uri'].startswith('otpauth://totp/')
 assert not p.api('/account')['totp_enabled'];assert 'secret' not in p.api('/account')
 setup_code=otp(secret);enabled=mutate('confirm',{'password':password,'code':setup_code});codes=enabled['recovery_codes'];assert len(codes)==10
 assert call(second,'/account')[0]==401,'Old session survived enabling MFA'
 assert login(http_client(),password)[0]==401,'Password-only login bypassed MFA'
 assert login(http_client(),password,setup_code)[0]==401,'Setup OTP replay was accepted'
 assert login(http_client(),'incorrect-password',codes[0])[0]==401
 clients=[http_client(),http_client()]
 with concurrent.futures.ThreadPoolExecutor(2) as pool:
  responses=list(pool.map(lambda client:login(client,password,codes[0]),clients))
 assert sorted(r[0] for r in responses)==[200,401],'Recovery code concurrent replay was accepted'
 report['checks'].append('Actual MFA activation revokes old sessions; password-only and setup-code replay rejected; incorrect password does not consume code; concurrent recovery use succeeds once')
 p.vm('sudo','systemctl','restart','panel')
 for _ in range(30):
  try:
   if p.api('/account')['totp_enabled']:break
  except Exception:pass
  time.sleep(1)
 else:raise AssertionError('MFA state did not survive service restart')
 wait_next_step();totp_client=http_client();assert login(totp_client,password,otp(secret))[0]==200
 report['checks'].append('Encrypted authenticator key, replay counter and remaining recovery codes persist across real panel service restart; a fresh TOTP logs in')
 temp_password='Acceptance-'+hashlib.sha256(secret.encode()).hexdigest()[:28]
 mutate('password',{'password':password,'code':codes[1],'new_password':temp_password})
 assert call(totp_client,'/account')[0]==401,'Password change retained old sessions'
 assert login(http_client(),password,codes[2])[0]==401,'Old password remained valid'
 new_client=http_client();status,session=login(new_client,temp_password,codes[2]);assert status==200,'Correct new credentials failed'
 new_codes=mutate('recovery',{'password':temp_password,'code':codes[3]})['recovery_codes'];assert p.api('/account')['recovery_remaining']==10
 assert login(http_client(),temp_password,codes[4])[0]==401,'Old recovery set remained valid'
 mutate('disable',{'password':temp_password,'code':new_codes[0]});assert not p.api('/account')['totp_enabled']
 report['checks'].append('Password change revokes other sessions; regeneration invalidates old recovery codes; MFA disable clears authenticator and recovery state')
 # Exercise root rescue while MFA is active again; root recovery deliberately requires neither web session nor key.
 setup=mutate('setup',{'password':temp_password});enabled=mutate('confirm',{'password':temp_password,'code':otp(setup['secret'])});assert p.api('/account')['totp_enabled']
 metadata=p.vm('sudo','python3','-c',"import os,json,sqlite3;db=sqlite3.connect('/var/lib/panel/panel.db');print(json.dumps({'key_mode':oct(os.stat('/var/lib/panel/credential-key').st_mode&0o777),'key_bytes':os.stat('/var/lib/panel/credential-key').st_size,'cipher_lengths':db.execute('SELECT length(totp_secret) FROM account_security').fetchall(),'recovery_lengths':db.execute('SELECT DISTINCT length(code_hash) FROM account_recovery').fetchall()}))").stdout
 metadata=json.loads(metadata);assert metadata['key_mode']=='0o600' and metadata['key_bytes']==32;assert metadata['cipher_lengths']==[[48]] and metadata['recovery_lengths']==[[64]]
 report['checks'].append('On disk: separate 0600 master key, AES-GCM ciphertext and SHA-256 recovery digests; status API exposes no setup secret')
 result=p.vm('sudo','/opt/panel/bin/panel','--recover-account',username,input=password+'\n');assert result.returncode==0
 restore_needed=False
 restored=http_client();assert login(restored,password)[0]==200;status,current=call(restored,'/account');assert status==200 and not current['totp_enabled'] and current['recovery_remaining']==0
 assert call(p.http,'/account')[0]==401,'Rescue retained previous sessions'
 ownership=p.vm('sudo','python3','-c',"import pathlib,pwd,json;uid=pwd.getpwnam('panel').pw_uid;files=[p for p in pathlib.Path('/var/lib/panel').iterdir() if p.name.startswith('panel.db')];assert all(p.stat().st_uid==uid for p in files);print(json.dumps({'database_owner':'panel','checked_files':len(files)}))").stdout
 report['checks'].append('Real root rescue resets the explicitly named account, clears MFA and sessions, preserves database/WAL ownership, and restores original development credentials')
 report['storage']=metadata;report['ownership']=json.loads(ownership);report['original_login_restored']=True
 (ROOT/'.local/account-security-acceptance.json').write_text(json.dumps(report,ensure_ascii=False,indent=2));print('PASS actual account security, restart persistence, local rescue and original login restored',flush=True)
finally:
 if restore_needed:
  result=p.vm('sudo','/opt/panel/bin/panel','--recover-account',username,input=password+'\n',check=False)
  if result.returncode:raise RuntimeError('Automatic test cleanup could not restore the original account; local rescue requires attention')
 try:p.close()
 except Exception:pass
