#!/usr/bin/env python3
"""Reboot the x86 VM and verify managed WordPress domain binding survives."""
from panel_client import PanelClient, ROOT, DEV
import json, os, shlex, socket, subprocess, time

state = json.loads((ROOT / '.local/m32-wordpress-binding-state.json').read_text())
instance = os.environ.get('PANEL_VM', 'panel-install-x86')
ssh_config = DEV / f'lima/{instance}/ssh.config'
def ssh(*args):
    return subprocess.run(['ssh', '-F', str(ssh_config), 'lima-' + instance, shlex.join(args)], text=True, capture_output=True, check=True)

before = ssh('cat', '/proc/sys/kernel/random/boot_id').stdout.strip()
env = {**os.environ, 'LIMA_HOME': str(DEV / 'lima')}
lima = str(DEV / 'tools/lima/bin/limactl')
subprocess.run([lima, 'stop', instance], check=True, env=env, capture_output=True, text=True, timeout=120)
subprocess.run([lima, 'start', '--tty=false', instance], check=True, env=env, capture_output=True, text=True, timeout=180)
after = ssh('cat', '/proc/sys/kernel/random/boot_id').stdout.strip()
assert before != after

sock = socket.socket()
forwarding = sock.connect_ex(('127.0.0.1', 19129)) == 0
sock.close()
if not forwarding:
    subprocess.run(['ssh', '-F', str(ssh_config), '-o', 'ControlMaster=no', '-o', 'ControlPath=none', '-o', 'ExitOnForwardFailure=yes', '-fN', '-L', '127.0.0.1:19129:127.0.0.1:19100', 'lima-' + instance], check=True)

p = None
for _ in range(150):
    try:
        p = PanelClient()
        break
    except Exception:
        time.sleep(.4)
if p is None: raise RuntimeError('panel unavailable after reboot')
try:
    project = next(item for item in p.api('/docker/projects')['projects'] if item['id'] == state['project_id'])
    assert project['running'] == 2 and project['site_name'] == 'WordPress 域名验收'
    site = next(item for item in p.api('/sites') if item['id'] == state['site_id'])
    assert site['status'] == 'running' and site['settings']['proxy_preserve_host']
    for _ in range(60):
        response = p.vm('curl', '-sS', '-I', '--max-time', '20', '-H', 'Host: ' + state['domain'], 'http://127.0.0.1:19101/', check=False)
        if response.returncode == 0 and 'wp-admin/install.php' in response.stdout and state['domain'] in response.stdout:
            break
        time.sleep(2)
    else:
        raise RuntimeError('managed WordPress site did not become HTTP-ready after reboot')
    report = {'checks': ['whole-machine boot ID changed', 'WordPress and MariaDB restarted and project-site reference persisted', 'managed Nginx site and Host-preserving installer redirect survived reboot']}
    output = ROOT / '.local/m32-wordpress-binding-reboot.json'
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
    output.chmod(0o600)
    print(json.dumps({'ok': True, 'checks': len(report['checks'])}, ensure_ascii=False))
finally:
    p.close()
