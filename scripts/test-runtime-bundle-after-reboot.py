#!/usr/bin/env python3
from panel_client import PanelClient, ROOT
import json

source = json.loads((ROOT / '.local/m29-runtime-bundle-api-acceptance.json').read_text())
p = PanelClient()
before = len(p.api('/jobs'))
replayed = p.api('/runtimes/install-bundle', {'release_ids': source['release_ids']}, idempotency_key=source['idempotency_key'])
assert replayed == source['result'] and len(p.api('/jobs')) == before
p.close()
report = {'checks': ['bundle idempotency result survived whole-machine reboot', 'replay created no new install jobs']}
(ROOT / '.local/m29-runtime-bundle-reboot-acceptance.json').write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
print(json.dumps({'ok': True, 'checks': len(report['checks'])}, ensure_ascii=False))
