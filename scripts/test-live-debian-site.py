#!/usr/bin/env python3
"""Exercise a temporary site against real PHP-FPM and Nginx on the target host."""
import json
import os
import pathlib
import subprocess
import time
import uuid
from panel_client import PanelClient

report_path = pathlib.Path(os.environ.get('PANEL_SITE_REPORT', '/root/panel-stage/debian12-site.json'))
slug = 'd12probe-' + uuid.uuid4().hex[:8]
domain = slug + '.example.test'
report = {'slug': slug, 'domain': domain, 'checks': [], 'started_at': time.time()}
p = PanelClient()
site = None
try:
    site = next((item for item in p.api('/sites') if item['name'] == 'Debian 12 临时验收' and item['status'] == 'needs_attention'), None)
    if site:
        slug, domain = site['slug'], site['domain']
        report.update(slug=slug, domain=domain)
        job = next(item for item in p.api('/jobs') if item['site_id'] == site['id'] and item['kind'] == 'create_site' and item['state'] in ('failed', 'needs_attention'))
        p.api('/jobs/' + job['id'] + '/retry', {})
        p.wait(job['id'], timeout=240)
        site = next(item for item in p.api('/sites') if item['id'] == site['id'])
        report['retried_failed_creation'] = True
    else:
        job = p.api('/sites', {'name': 'Debian 12 临时验收', 'slug': slug, 'domain': domain, 'php_version_id': 'php-8.4.25'})['job_id']
        p.wait(job, timeout=240)
        site = next(item for item in p.api('/sites') if item['domain'] == domain)
    def verify_php(version):
        code, body = p.page(site)
        assert code == 200 and f'data-php-runtime="{version}"' in body, (code, body[:300])
        actual = subprocess.check_output(['/opt/panel/current/bin/panel-executor', '--site-cli', site['id'], '--', '-r', 'echo PHP_VERSION;'], text=True, timeout=30).strip()
        assert actual == version, actual
        report['checks'].append(f'PHP {version} HTTP and isolated CLI')
        print('PASS PHP', version, 'HTTP + CLI', flush=True)
    verify_php('8.4.25')
    p.wait(p.api('/sites/' + site['id'] + '/php', {'release_id': 'php-8.2.33'})['job_id'], timeout=240)
    site = next(item for item in p.api('/sites') if item['id'] == site['id'])
    verify_php('8.2.33')
    for release in ['nginx-1.30.4', 'nginx-1.31.5', 'nginx-system']:
        p.wait(p.api('/runtimes/nginx/switch', {'release_id': release})['job_id'], timeout=240)
        runtimes = p.api('/runtimes')
        assert runtimes['active_nginx'] == release
        selected = next(item for item in runtimes['installed'] if item['id'] == release)
        pid = subprocess.check_output(['systemctl', 'show', '-p', 'MainPID', '--value', 'nginx'], text=True).strip()
        actual_binary = os.path.realpath('/proc/' + pid + '/exe')
        assert actual_binary == os.path.realpath(selected['binary']), (actual_binary, selected['binary'])
        assert p.page(site)[0] == 200
        report['checks'].append(f'{release} active binary and HTTP')
        print('PASS', release, 'active binary + HTTP', flush=True)
    report['site_id'] = site['id']
finally:
    if site is not None:
        try:
            p.wait(p.api('/sites/' + site['id'], {'confirm_domain': domain}, method='DELETE')['job_id'], timeout=240)
            assert all(item['id'] != site['id'] for item in p.api('/sites'))
            assert p.page(site)[0] == 404
            report['archived'] = True
            print('PASS temporary site archived', flush=True)
        except Exception as error:
            report['archive_error'] = str(error)
    report['completed_at'] = time.time()
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2))
    p.close()
print('LIVE DEBIAN 12 SITE ACCEPTANCE PASSED', flush=True)
