#!/usr/bin/env python3
"""Final Debian 12 acceptance after restarting the panel services."""
import hashlib
import json
import pathlib
import re
import sqlite3
import subprocess
import urllib.request

from panel_client import PanelClient


def command(*args, input=None):
    return subprocess.run(args, input=input, text=True, capture_output=True, check=True, timeout=30).stdout.strip()


os_release = pathlib.Path('/etc/os-release').read_text()
assert re.search(r'^VERSION_ID="?12"?$', os_release, re.M), os_release
services = ['panel.service', 'panel-executor.service', 'nginx.service', 'ssh.service']
assert all(command('systemctl', 'is-active', name) == 'active' for name in services)
with sqlite3.connect('file:/var/lib/panel/panel.db?mode=ro', uri=True) as db:
    assert db.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'

p = PanelClient()
try:
    assert p.api('/ready') == {'executor': 'ready', 'status': 'ok'}
    site_report = json.loads(pathlib.Path('/root/panel-stage/debian12-site.json').read_text())
    assert site_report['archived'] is True
    assert all(site['id'] != site_report['site_id'] for site in p.api('/sites'))
    assert p.page({'domain': site_report['domain']})[0] == 404

    matrix = json.loads(pathlib.Path('/root/panel-stage/runtime-matrix.json').read_text())
    assert len(matrix['results']) == 6 and all(result['status'] == 'succeeded' for result in matrix['results'])
    mysql_report = json.loads(pathlib.Path('/root/panel-stage/debian12-mysql.json').read_text())
    assert len(mysql_report['instances']) == 2
    actual = p.api('/databases')
    persisted = []
    for item in mysql_report['instances']:
        server = item['server']
        current = next(s for s in actual['servers'] if s['id'] == server['id'])
        assert current['release_id'] == server['release_id'] and current['port'] == server['port']
        assert command('systemctl', 'is-active', 'panel-mysql@' + server['id'] + '.service') == 'active'
        sql = 'SELECT VERSION(); SELECT id,label FROM panel_acceptance.panel_probe ORDER BY id;'
        result = command('/opt/panel/current/bin/panel-executor', '--database-cli', server['id'], '--',
                         '--batch', '--skip-column-names', '--default-character-set=utf8mb4', input=sql)
        assert result.splitlines()[0] == server['release_id'].removeprefix('mysql-')
        assert '中文备份 ' + server['release_id'] in result and 'isolated instance' in result
        persisted.append(server['release_id'])

    with urllib.request.urlopen('http://127.0.0.1:19100/', timeout=10) as response:
        index = response.read().decode()
        assert response.status == 200 and '云栈面板' in index
    assets = re.findall(r'(?:src|href)="(/assets/[^"]+)"', index)
    assert len(assets) >= 2
    for asset in assets:
        disk = pathlib.Path('/opt/panel/current/web') / asset.lstrip('/')
        assert disk.is_file()
        with urllib.request.urlopen('http://127.0.0.1:19100' + asset, timeout=30) as response:
            assert response.status == 200
            assert hashlib.sha256(response.read()).digest() == hashlib.sha256(disk.read_bytes()).digest()

    report = {
        'os': 'Debian 12', 'services': services, 'panel_ready': True,
        'sqlite_integrity': 'ok', 'runtime_versions': [r['release'] for r in matrix['results']],
        'mysql_instances_persisted_after_restart': persisted, 'site_archived': True,
        'frontend_assets_served_and_matched': assets,
        'docker_state': matrix['docker_state'],
    }
    pathlib.Path('/root/panel-stage/debian12-final.json').write_text(json.dumps(report, ensure_ascii=False, indent=2))
    print('PASS Debian 12 post-restart panel, MySQL persistence, site cleanup and frontend assets', flush=True)
finally:
    p.close()
