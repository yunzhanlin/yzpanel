#!/usr/bin/env python3
"""Remove only the archived M32 fixture after checking its marker and DB owner."""
from panel_client import PanelClient, ROOT
import json, re

state = json.loads((ROOT / '.local/m32-wordpress-binding-state.json').read_text())
site_id = state['site_id']
assert re.fullmatch(r'[a-f0-9]{32}', site_id)
assert re.fullmatch(r'wp-bind-[a-f0-9]{8}', state['project_name'])
assert state['domain'] == state['project_name'] + '.example.test'
p = PanelClient()
try:
    assert all(site['id'] != site_id for site in p.api('/sites'))
    assert all(project['id'] != state['project_id'] for project in p.api('/docker/projects')['projects'])
    folder = '/srv/panel/sites/.archives/' + site_id
    config = '/etc/panel/sites-archive/' + site_id + '.conf'
    marker = json.loads(p.vm('sudo', 'cat', folder + '/.panel-site.json').stdout)
    assert marker == {'id': site_id, 'domain': state['domain']}
    files = set(p.vm('sudo', 'find', folder, '-mindepth', '1', '-maxdepth', '2', '-printf', '%P\n').stdout.splitlines())
    assert files == {'.panel-site.json', 'public', 'public/index.html'}, files
    assert p.vm('sudo', 'test', '-f', config, check=False).returncode == 0
    sql = (
        'SELECT original_slug||"|"||original_domain FROM site_archives WHERE site_id=\'' + site_id + '\';'
    )
    owner = p.vm('sudo', 'sqlite3', '/var/lib/panel/panel.db', sql).stdout.strip()
    assert owner == state['slug'] + '|' + state['domain'], owner
    sql = (
        'PRAGMA foreign_keys=ON; BEGIN IMMEDIATE; '
        "DELETE FROM site_archives WHERE site_id='" + site_id + "' AND original_domain='" + state['domain'] + "'; "
        "DELETE FROM jobs WHERE site_id='" + site_id + "'; "
        "DELETE FROM sites WHERE id='" + site_id + "' AND status='archived' AND domain='archived-" + site_id + ".invalid'; "
        'COMMIT;'
    )
    p.vm('sudo', 'sqlite3', '/var/lib/panel/panel.db', sql)
    remaining = p.vm('sudo', 'sqlite3', '/var/lib/panel/panel.db', "SELECT count(*) FROM sites WHERE id='" + site_id + "';").stdout.strip()
    assert remaining == '0'
    p.vm('sudo', 'rm', '-rf', '--', folder)
    p.vm('sudo', 'rm', '-f', '--', config)
    p.vm('sudo', 'rmdir', '/var/lib/panel-executor/site-archives/' + site_id, check=False)
    p.vm('sudo', 'rmdir', '/var/lib/panel-executor/site-archives', check=False)
    p.vm('sudo', 'rmdir', '/srv/panel/site-archives', check=False)
    assert p.vm('sudo', 'test', '-e', folder, check=False).returncode != 0
    assert p.vm('sudo', 'test', '-e', config, check=False).returncode != 0
    report = {'checks': ['marked archive owner and exact file set verified', 'test-only site tombstone and job rows removed with foreign keys enabled', 'test archive configuration and files removed']}
    output = ROOT / '.local/m33-site-archive-cleanup.json'
    output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
    output.chmod(0o600)
    print(json.dumps({'ok': True, 'checks': len(report['checks'])}, ensure_ascii=False))
finally:
    p.close()
