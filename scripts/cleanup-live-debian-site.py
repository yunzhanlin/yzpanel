#!/usr/bin/env python3
"""Unbind and archive the uniquely marked Debian 12 acceptance site."""
import json
import pathlib
import re
from panel_client import PanelClient

state = json.loads(pathlib.Path('/root/panel-stage/debian12-site.json').read_text())
site_id = state['site_id']
assert re.fullmatch(r'[a-f0-9]{32}', site_id)
assert re.fullmatch(r'd12probe-[a-f0-9]{8}', state['slug'])
assert state['domain'] == state['slug'] + '.example.test'
p = PanelClient()
try:
    site = next(item for item in p.api('/sites') if item['id'] == site_id)
    assert site['name'] == 'Debian 12 临时验收' and site['domain'] == state['domain']
    if site['php_version_id']:
        p.wait(p.api('/sites/' + site_id + '/php', {'release_id': ''})['job_id'], timeout=240)
    p.wait(p.api('/sites/' + site_id, {'confirm_domain': state['domain']}, method='DELETE')['job_id'], timeout=240)
    assert all(item['id'] != site_id for item in p.api('/sites'))
    assert p.page(site)[0] == 404
    marker = pathlib.Path('/srv/panel/sites/.archives') / site_id / '.panel-site.json'
    assert json.loads(marker.read_text()) == {'id': site_id, 'domain': state['domain']}
    state['archived'] = True
    state.pop('archive_error', None)
    pathlib.Path('/root/panel-stage/debian12-site.json').write_text(json.dumps(state, ensure_ascii=False, indent=2))
    print('PASS test site unbound and archived; public route now 404', flush=True)
finally:
    p.close()
