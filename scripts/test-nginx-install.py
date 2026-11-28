#!/usr/bin/env python3
from panel_client import PanelClient,ROOT
import json
p=PanelClient();out=[]
for release in ['nginx-1.30.4','nginx-1.31.5']:
 p.wait(p.api('/runtimes/install',{'release_id':release})['job_id'])
 actual=next(r for r in p.api('/runtimes')['installed'] if r['id']==release)
 assert actual['status']=='installed' and actual['binary'].endswith('/sbin/nginx')
 version=p.vm('sudo',actual['binary'],'-V').stderr
 assert 'nginx/'+actual['version'] in version
 assert '--with-http_ssl_module' in version and '--with-http_v2_module' in version
 out.append(actual);print('PASS installed exact Nginx and modules:',release,flush=True)
(ROOT/'.local/nginx-install-acceptance.json').write_text(json.dumps(out,ensure_ascii=False,indent=2));p.close()
