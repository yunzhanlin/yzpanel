#!/usr/bin/env python3
"""Archive the marked WordPress test site and verify domain/project release."""
from panel_client import PanelClient, ROOT
import json, uuid

state = json.loads((ROOT / '.local/m32-wordpress-binding-state.json').read_text())
assert state['project_name'].startswith('wp-bind-') and state['domain'] == state['project_name'] + '.example.test'
p = PanelClient()
checks = []
try:
    try: p.api('/sites/' + state['site_id'], {'confirm_domain': 'wrong.example.test'}, method='DELETE')
    except RuntimeError as error: assert 'HTTP 409' in str(error)
    else: raise AssertionError('wrong domain confirmation accepted')
    checks.append('archive rejects incorrect typed domain')
    prior = next((item for item in p.api('/jobs') if item['site_id'] == state['site_id'] and item['kind'] == 'archive_site'), None)
    if prior and prior['state'] in ('failed', 'needs_attention'):
        p.api('/jobs/' + prior['id'] + '/retry', {})
        job_id = prior['id']
    elif prior and prior['state'] == 'succeeded':
        job_id = prior['id']
    else:
        key = str(uuid.uuid4())
        result = p.api('/sites/' + state['site_id'], {'confirm_domain': state['domain']}, method='DELETE', idempotency_key=key)
        replay = p.api('/sites/' + state['site_id'], {'confirm_domain': state['domain']}, method='DELETE', idempotency_key=key)
        assert result['job_id'] == replay['job_id']
        job_id = result['job_id']
    p.wait(job_id, timeout=180)
    assert all(item['id'] != state['site_id'] for item in p.api('/sites'))
    checks.append('idempotent archive removes site from live website list')
    project = next(item for item in p.api('/docker/projects')['projects'] if item['id'] == state['project_id'])
    assert project['site_name'] == ''
    try: p.api('/sites/' + state['site_id'] + '/settings')
    except RuntimeError as error: assert 'HTTP 404' in str(error)
    else: raise AssertionError('archived site still directly accessible')
    checks.append('project binding and direct site access are released')
    archive = '/srv/panel/sites/.archives/' + state['site_id']
    marker = p.vm('sudo', 'cat', archive + '/.panel-site.json').stdout
    owner = json.loads(marker)
    assert owner == {'id': state['site_id'], 'domain': state['domain']}
    assert p.vm('sudo', 'test', '-f', '/etc/panel/sites-archive/' + state['site_id'] + '.conf', check=False).returncode == 0
    assert p.vm('sudo', 'test', '-e', '/etc/panel/sites-enabled/' + state['site_id'] + '.conf', check=False).returncode != 0
    checks.append('owned site directory and configuration are archived, no active config remains')
    response = p.vm('curl', '-sS', '-I', '--max-time', '10', '-H', 'Host: ' + state['domain'], 'http://127.0.0.1:19101/', check=False)
    assert state['domain'] not in response.stdout or 'wp-admin/install.php' not in response.stdout
    checks.append('archived domain no longer reaches WordPress installer')
    report = {'checks': checks, 'project_id': state['project_id'], 'site_id': state['site_id']}
    output = ROOT / '.local/m33-site-archive-acceptance.json'
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
    output.chmod(0o600)
    print(json.dumps({'ok': True, 'checks': len(checks)}, ensure_ascii=False))
finally:
    p.close()
