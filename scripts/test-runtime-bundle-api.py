#!/usr/bin/env python3
"""Check bundle idempotency against installed x86 runtimes without starting installs."""
from panel_client import PanelClient, ROOT
import json, uuid

p = PanelClient()
catalog = p.api('/runtimes')
installed = [item['id'] for item in catalog['installed'] if item.get('status') == 'installed' and item['id'] != 'nginx-system']
known = {release['id']: item['family'] for item in catalog['catalog'] for release in item.get('releases', [])}
chosen = []
families = set()
for release_id in installed:
    family = known.get(release_id)
    if family and family not in families:
        chosen.append(release_id)
        families.add(family)
    if len(chosen) == 2:
        break
assert len(chosen) == 2, 'two installed runtime families required'
before = len(p.api('/jobs'))
key = 'bundle-api-' + str(uuid.uuid4())
first = p.api('/runtimes/install-bundle', {'release_ids': chosen}, idempotency_key=key)
assert first['job_ids'] == [] and first['installed'] == chosen, first
again = p.api('/runtimes/install-bundle', {'release_ids': chosen}, idempotency_key=key)
assert again == first and len(p.api('/jobs')) == before
try:
    p.api('/runtimes/install-bundle', {'release_ids': list(reversed(chosen))}, idempotency_key=key)
except RuntimeError as exc:
    assert 'HTTP 409' in str(exc)
else:
    raise AssertionError('same key accepted a changed bundle')
try:
    p.api('/runtimes/install-bundle', {'release_ids': [chosen[0], 'invalid-release']})
except RuntimeError as exc:
    assert 'HTTP 409' in str(exc)
else:
    raise AssertionError('unknown release was accepted')
assert len(p.api('/jobs')) == before
p.close()
report = {'checks': ['two installed versions skipped without new jobs', 'same idempotency key replayed the original result', 'changed payload and unknown version rejected without partial jobs'], 'installed_families': sorted(families), 'idempotency_key': key, 'release_ids': chosen, 'result': first}
(ROOT / '.local/m29-runtime-bundle-api-acceptance.json').write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
print(json.dumps({'ok': True, 'checks': len(report['checks'])}, ensure_ascii=False))
