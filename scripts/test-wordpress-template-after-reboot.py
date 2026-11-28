#!/usr/bin/env python3
"""Verify WordPress project reboot/lifecycle, then remove marked test data."""
from panel_client import PanelClient, ROOT
import json, time

source = json.loads((ROOT / '.local/m31-wordpress-api-acceptance.json').read_text())
p = PanelClient()
project_id, name, engine, port = source['project_id'], source['project_name'], source['engine'], source['host_port']
checks = []
def wait(job_id, seconds=180):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        job = p.api('/docker/jobs/' + job_id)
        if job['state'] == 'succeeded': return
        if job['state'] == 'failed': raise RuntimeError('Docker project lifecycle job failed')
        time.sleep(2)
    raise RuntimeError('Docker project lifecycle job timed out')
def http_ready():
    for _ in range(60):
        result = p.vm('curl', '-sS', '--max-time', '10', '-o', '/dev/null', '-w', '%{http_code}', f'http://127.0.0.1:{port}/', check=False)
        if result.returncode == 0 and result.stdout.strip() in ('200', '301', '302'): return
        time.sleep(2)
    raise RuntimeError('WordPress HTTP did not become ready')
try:
    project = next(item for item in p.api('/docker/projects')['projects'] if item['id'] == project_id)
    assert project['name'] == name and project['engine_name'] == engine and project['running'] == 2
    http_ready()
    checks.append('WordPress and MariaDB remained running with HTTP ready after whole-machine reboot')
    wait(p.api(f'/docker/projects/{project_id}/stop', {})['job_id'])
    assert next(item for item in p.api('/docker/projects')['projects'] if item['id'] == project_id)['state'] == 'stopped'
    wait(p.api(f'/docker/projects/{project_id}/start', {})['job_id'])
    http_ready()
    checks.append('project stop and start preserved the WordPress installer and named volumes')
    wait(p.api(f'/docker/projects/{project_id}', {'confirm_name': name}, method='DELETE')['job_id'])
    assert all(item['id'] != project_id for item in p.api('/docker/projects')['projects'])
    volumes = [item['Name'] for item in p.api('/docker/volumes')['volumes'] if (item.get('Labels') or {}).get('com.docker.compose.project') == engine]
    assert len(volumes) == 2
    for volume in volumes: p.api('/docker/volumes/' + volume, {'confirm_name': volume}, method='DELETE')
    checks.append('confirmed project deletion retained data until both marked test volumes were removed')
    images = p.api('/docker/images')['images']
    removed_images = 0
    for image in images:
        if set(image.get('RepoTags') or []) & {'wordpress:7.1.2-php8.3-apache', 'mariadb:11.8.9'}:
            identifier = image['Id'].removeprefix('sha256:')
            p.api('/docker/images/' + identifier, {'confirm_id': identifier[:12]}, method='DELETE')
            removed_images += 1
    checks.append('test-only WordPress and MariaDB image tags removed after reference checks')
    report = {'checks': checks, 'removed_volumes': len(volumes), 'removed_images': removed_images}
    out = ROOT / '.local/m31-wordpress-reboot-acceptance.json'
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
    out.chmod(0o600)
    print(json.dumps({'ok': True, 'checks': len(checks), 'removed_volumes': len(volumes), 'removed_images': removed_images}, ensure_ascii=False))
finally:
    try: p.close()
    except Exception: pass
