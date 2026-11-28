#!/usr/bin/env python3
"""Remove only the marked M32 Compose project, its volumes and unused test images."""
from panel_client import PanelClient, ROOT
import json

state = json.loads((ROOT / '.local/m32-wordpress-binding-state.json').read_text())
assert state['project_name'].startswith('wp-bind-') and state['domain'] == state['project_name'] + '.example.test'
p = PanelClient()
checks = []
try:
    assert all(site['id'] != state['site_id'] for site in p.api('/sites'))
    project = next(item for item in p.api('/docker/projects')['projects'] if item['id'] == state['project_id'])
    assert project['name'] == state['project_name'] and project['site_name'] == ''
    job = p.api('/docker/projects/' + project['id'], {'confirm_name': project['name']}, method='DELETE')
    import time
    for _ in range(90):
        current = p.api('/docker/jobs/' + job['job_id'])
        if current['state'] == 'succeeded': break
        if current['state'] == 'failed': raise RuntimeError('Compose project deletion failed')
        time.sleep(2)
    else: raise RuntimeError('Compose project deletion timed out')
    assert all(item['id'] != project['id'] for item in p.api('/docker/projects')['projects'])
    checks.append('marked WordPress project removed after website archive')
    volumes = [item['Name'] for item in p.api('/docker/volumes')['volumes'] if (item.get('Labels') or {}).get('com.docker.compose.project') == project['engine_name']]
    assert len(volumes) == 2
    for volume in volumes: p.api('/docker/volumes/' + volume, {'confirm_name': volume}, method='DELETE')
    checks.append('two marked test volumes removed')
    images = p.api('/docker/images')['images']
    containers = p.api('/docker/containers')['containers']
    tags = {'wordpress:7.1.2-php8.3-apache', 'mariadb:11.8.9'}
    assert not any(item.get('Image') in tags for item in containers)
    removed = 0
    for image in images:
        if tags & set(image.get('RepoTags') or []):
            identifier = image['Id'].removeprefix('sha256:')
            p.api('/docker/images/' + identifier, {'confirm_id': identifier[:12]}, method='DELETE')
            removed += 1
    checks.append('unused WordPress and MariaDB test images removed')
    report = {'checks': checks, 'removed_volumes': len(volumes), 'removed_images': removed}
    output = ROOT / '.local/m32-wordpress-project-cleanup.json'
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
    output.chmod(0o600)
    print(json.dumps({'ok': True, 'checks': len(checks), 'removed_volumes': len(volumes), 'removed_images': removed}, ensure_ascii=False))
finally:
    p.close()
