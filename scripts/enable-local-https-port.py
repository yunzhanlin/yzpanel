"""Add only the explicit local HTTPS forward and verify the dedicated VM survives restart."""
from panel_client import PanelClient,ROOT,DEV
import json,os,subprocess,time,socket
p=PanelClient()
try:
 assert not [j for j in p.api('/jobs') if j['state'] in ('queued','running','needs_attention')]
 config=DEV/'lima/panel-dev/lima.yaml';original=config.read_text()
 if 'guestPort: 19102' in original:raise SystemExit('HTTPS forward already configured')
 with socket.socket() as probe:probe.bind(('127.0.0.1',19102))
 anchor='  - guestIP: 0.0.0.0\n';assert original.count(anchor)==1
 updated=original.replace(anchor,'  - guestPort: 19102\n    hostPort: 19102\n    hostIP: 127.0.0.1\n'+anchor)
 before=json.loads(p.vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py').stdout)
 (ROOT/'.local/m8-port-before-reboot-state.json').write_text(json.dumps(before,sort_keys=True))
 p.close()
 env={**os.environ,'LIMA_HOME':str(DEV/'lima')};ctl=str(DEV/'tools/lima/bin/limactl')
 subprocess.run([ctl,'stop','panel-dev'],check=True,env=env,timeout=90)
 backup=DEV/('private/lima-before-https-'+str(int(time.time()))+'.yaml');backup.write_text(original);backup.chmod(0o600)
 config.write_text(updated)
 subprocess.run([ctl,'start','--tty=false','panel-dev'],check=True,env=env,timeout=90)
 subprocess.run(['python3',str(ROOT/'scripts/wait-ready.py')],check=True,timeout=65)
 p=PanelClient()
 after=json.loads(p.vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py').stdout)
 (ROOT/'.local/m8-port-after-reboot-state.json').write_text(json.dumps(after,sort_keys=True))
 assert before==after,'VM resource state changed across port configuration reboot'
 with socket.create_connection(('127.0.0.1',19102),timeout=3):pass
 print('PASS HTTPS 19102 loopback forward; all resource snapshots match after VM restart',flush=True)
finally:
 try:p.close()
 except Exception:pass
