#!/usr/bin/env python3
"""Exercise a real WordPress application and managed Nginx site on x86."""
from panel_client import PanelClient, ROOT
import json, re, time, uuid

p = PanelClient()
name = 'wp-bind-' + uuid.uuid4().hex[:8]
slug = name
domain = name + '.example.test'
project_id = ''
checks = []
def safe(message):
    return re.sub(r'\b[a-f0-9]{64}\b', '[redacted]', str(message))
def wait_docker(job_id):
    deadline = time.monotonic() + 1800
    while time.monotonic() < deadline:
        job = p.api('/docker/jobs/' + job_id)
        if job['state'] == 'succeeded': return
        if job['state'] == 'failed': raise RuntimeError('Docker job failed: ' + safe(job.get('error', '')))
        time.sleep(2)
    raise RuntimeError('Docker job timed out')
try:
    used = {binding['PublicPort'] for item in p.api('/docker/containers')['containers'] for binding in item.get('Ports', []) if binding.get('PublicPort')}
    port = 18480
    while port in used: port += 1
    project_job = p.api('/docker/projects', {'name': name, 'template_id': 'wordpress-blog', 'host_port': port, 'compose': ''})
    project_id = project_job['project_id']
    state = {'project_id': project_id, 'project_name': name, 'host_port': port, 'slug': slug, 'domain': domain, 'checks': checks}
    output = ROOT / '.local/m32-wordpress-binding-state.json'
    output.write_text(json.dumps(state, ensure_ascii=False, indent=2) + '\n')
    output.chmod(0o600)
    wait_docker(project_job['job_id'])
    project = next(item for item in p.api('/docker/projects')['projects'] if item['id'] == project_id)
    assert project['template_id'] == 'wordpress-blog' and project['host_port'] == port
    assert project['services'] == 2 and project['running'] == 2
    checks.append('running exact WordPress template exposes verified private host port')
    body = {'name': 'WordPress 域名验收', 'slug': slug, 'domain': domain}
    key = str(uuid.uuid4())
    result = p.api(f'/docker/projects/{project_id}/sites', body, idempotency_key=key)
    replay = p.api(f'/docker/projects/{project_id}/sites', body, idempotency_key=key)
    assert replay['job_id'] == result['job_id']
    p.wait(result['job_id'], timeout=300)
    site = next(item for item in p.api('/sites') if item['domain'] == domain)
    assert site['settings']['mode'] == 'proxy' and site['settings']['proxy_preserve_host']
    assert site['settings']['proxy_url'] == f'http://127.0.0.1:{port}'
    state['site_id'] = site['id']
    output.write_text(json.dumps(state, ensure_ascii=False, indent=2) + '\n')
    checks.append('one idempotent request created managed proxy with original Host')
    try: p.api(f'/docker/projects/{project_id}', {'confirm_name': name}, method='DELETE')
    except RuntimeError as error:
        assert 'HTTP 409' in str(error) and '解除' in str(error)
    else: raise AssertionError('bound project deletion was accepted')
    checks.append('bound application cannot be deleted through panel')
    config = p.api('/sites/' + site['id'] + '/config')['content']
    assert 'proxy_set_header Host $host;' in config
    assert f'proxy_pass "http://127.0.0.1:{port}";' in config
    checks.append('deployed Nginx configuration retains requested domain')
    response = p.vm('curl', '-sS', '-I', '--max-time', '20', '-H', 'Host: ' + domain, 'http://127.0.0.1:19101/', check=False)
    if response.returncode or 'wp-admin/install.php' not in response.stdout:
        response = p.vm('curl', '-sS', '-I', '--max-time', '20', '-H', 'Host: ' + domain, 'http://127.0.0.1:19101/', check=False)
    assert response.returncode == 0 and 'wp-admin/install.php' in response.stdout
    assert domain in response.stdout and f'127.0.0.1:{port}' not in response.stdout
    checks.append('real WordPress installer redirects on the original domain through Nginx')
    state['checks'] = checks
    output.write_text(json.dumps(state, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({'ok': True, 'checks': len(checks), 'project_id': project_id, 'site_id': site['id']}, ensure_ascii=False))
except Exception as error:
    print('WordPress binding acceptance failed:', safe(error), flush=True)
    raise SystemExit(1)
finally:
    try: p.close()
    except Exception: pass
