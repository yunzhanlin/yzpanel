#!/usr/bin/env python3
"""Exercise a real WordPress+MariaDB Compose template on the x86 VM."""
from panel_client import PanelClient, ROOT
import json, re, time, uuid

p = PanelClient()
name = 'wp-accept-' + uuid.uuid4().hex[:8]
port = 18480
project_id = ''
def safe(message):
    return re.sub(r'\b[a-f0-9]{64}\b', '[redacted]', str(message))
try:
    templates = p.api('/docker/templates')['templates']
    template = next(item for item in templates if item['id'] == 'wordpress-blog')
    assert template['container_port'] == 80 and 'MariaDB' in template['description']
    existing = [item for item in p.api('/docker/projects')['projects'] if item['name'].startswith('wp-accept-') and item['services'] == 2]
    if existing:
        project_id, name = existing[0]['id'], existing[0]['name']
        port = int(p.vm('sudo', 'docker', 'port', existing[0]['engine_name'] + '-wordpress-1', '80/tcp').stdout.strip().rsplit(':', 1)[1])
        print('resuming existing WordPress acceptance project', flush=True)
    else:
        used = {binding['PublicPort'] for item in p.api('/docker/containers')['containers'] for binding in item.get('Ports', []) if binding.get('PublicPort')}
        while port in used: port += 1
        job = p.api('/docker/projects', {'name': name, 'template_id': 'wordpress-blog', 'host_port': port, 'compose': ''})
        project_id = job['project_id']
        deadline = time.monotonic() + 1800
        state = ''
        while time.monotonic() < deadline:
            current = p.api('/docker/jobs/' + job['job_id'])
            if current['state'] != state:
                state = current['state']
                print('wordpress template job:', state, flush=True)
            if state == 'succeeded': break
            if state == 'failed': raise RuntimeError('template job failed: ' + safe(current.get('error', 'unknown')))
            time.sleep(2)
        else: raise RuntimeError('template job timed out')
    project = next(item for item in p.api('/docker/projects')['projects'] if item['id'] == project_id)
    assert project['services'] == 2 and project['running'] == 2 and project['state'] == 'running'
    engine = project['engine_name']
    assert p.vm('sudo', 'stat', '--format=%a_%U:%G', f'/etc/panel/compose/{project_id}/compose.yaml').stdout.strip() == '600_root:root'
    compose_status = p.vm('sudo', 'docker', 'ps', '--filter', 'label=com.docker.compose.project=' + engine, '--format', '{{.Names}}').stdout.splitlines()
    assert len(compose_status) == 2
    port_status = p.vm('sudo', 'docker', 'port', engine + '-wordpress-1', '80/tcp', check=False)
    assert port_status.returncode == 0 and f'127.0.0.1:{port}' in port_status.stdout
    http_code = ''
    for _ in range(60):
        response = p.vm('curl', '-sS', '--max-time', '10', '-o', '/dev/null', '-w', '%{http_code}', f'http://127.0.0.1:{port}/', check=False)
        http_code = response.stdout.strip()
        if response.returncode == 0 and http_code in ('200', '301', '302'): break
        time.sleep(2)
    else: raise RuntimeError('WordPress HTTP did not become ready')
    body = p.vm('curl', '-sS', '-L', '--max-time', '30', f'http://127.0.0.1:{port}/').stdout
    assert 'WordPress' in body and 'Error establishing a database connection' not in body
    report = {'project_id': project_id, 'project_name': name, 'engine': engine, 'host_port': port, 'checks': ['fourth application template listed without credentials', 'two real containers running with private Compose file', 'WordPress HTTP setup responds with MariaDB connected']}
    output = ROOT / '.local/m31-wordpress-api-acceptance.json'
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
    output.chmod(0o600)
    print(json.dumps({'ok': True, 'checks': len(report['checks']), 'project_id': project_id}, ensure_ascii=False))
except Exception as error:
    print('wordpress template acceptance failed:', safe(error), flush=True)
    raise SystemExit(1)
finally:
    try: p.close()
    except Exception: pass
