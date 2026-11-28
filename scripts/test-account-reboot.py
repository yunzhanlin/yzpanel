"""Reboot the dedicated VM with temporary MFA enabled, then restore the original login."""
from panel_client import PanelClient,ROOT,DEV
import json,subprocess,os,time,hmac,hashlib,struct,base64,urllib.request
p=PanelClient();access=json.loads((DEV/'private/access.json').read_text());restore_needed=False

def otp(secret):
 step=int(time.time())//30;digest=hmac.new(base64.b32decode(secret),struct.pack('>Q',step),hashlib.sha1).digest();pos=digest[-1]&15;return str((int.from_bytes(digest[pos:pos+4],'big')&0x7fffffff)%1000000).zfill(6)
def snapshot():return json.loads(p.vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py').stdout)
def change(action,body):
 out=p.api('/account/'+action,body)
 if out.get('csrf'):p.csrf=out['csrf']
 return out

def vm_action(action):
 env={**os.environ,'LIMA_HOME':str(DEV/'lima')}
 command=[str(DEV/'tools/lima/bin/limactl'),action]
 if action=='start':command+=['--tty=false']
 subprocess.run(command+['panel-dev'],env=env,capture_output=True,text=True,check=True,timeout=90)
try:
 assert not p.api('/account')['totp_enabled'],'Existing MFA must not be changed'
 assert not [j for j in p.api('/jobs') if j['state'] in ('queued','running','needs_attention')]
 restore_needed=True;setup=change('setup',{'password':access['password']});secret=setup['secret'];code=otp(secret);change('confirm',{'password':access['password'],'code':code})
 before=snapshot();(ROOT/'.local/m7-before-reboot-state.json').write_text(json.dumps(before,sort_keys=True));print('Temporary MFA enabled; rebooting dedicated VM with state snapshot saved',flush=True)
 vm_action('stop');vm_action('start')
 ready=False
 for _ in range(60):
  try:
   with urllib.request.urlopen('http://127.0.0.1:19100/api/ready',timeout=2) as r:ready=r.status==200
   if ready:break
  except Exception:pass
  time.sleep(1)
 assert ready,'Panel did not return after reboot'
 after=snapshot();(ROOT/'.local/m7-after-reboot-state.json').write_text(json.dumps(after,sort_keys=True));assert after==before,'Resource state changed during reboot'
 state=p.api('/account');assert state['totp_enabled'] and state['recovery_remaining']==10
 if otp(secret)==code:
  print('Waiting for a fresh post-reboot authenticator code',flush=True);time.sleep(30-time.time()%30+1)
 auth=p.api('/login',{'username':access['username'],'password':access['password'],'code':otp(secret)});p.csrf=auth['csrf'];assert p.api('/account')['totp_enabled']
 summary={'checks':['Entire VM reboot preserves encrypted MFA, replay counters, recovery digests and key permissions','Existing session remains valid; fresh TOTP authenticates after reboot','All site files, configs, PHP pools/extensions, MySQL data and statuses match'], 'sites':len(after['sites']),'php_bindings':len(after['php_services']),'extensions':len(after['php_extensions']),'mysql_instances':len(after['mysql_servers'])}
 (ROOT/'.local/account-reboot-acceptance.json').write_text(json.dumps(summary,indent=2));print('PASS VM reboot with MFA active and actual post-reboot TOTP login',flush=True)
finally:
 if restore_needed:p.vm('sudo','/opt/panel/bin/panel','--recover-account',access['username'],input=access['password']+'\n')
 try:p.close()
 except Exception:pass
