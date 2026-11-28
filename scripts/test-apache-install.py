#!/usr/bin/env python3
"""Install pinned Apache and prove a real loopback HTTP process."""
from panel_client import PanelClient, ROOT, DEV
import json, os, pathlib, shlex, subprocess, time

INSTANCE=os.environ.get('PANEL_VM','panel-install-x86')
SSH_CONFIG=DEV/f'lima/{INSTANCE}/ssh.config'
report={'checks':[]}
def ssh(*args,check=True):
 return subprocess.run(['ssh','-F',str(SSH_CONFIG),'lima-'+INSTANCE,shlex.join(args)],text=True,capture_output=True,check=check)

p=PanelClient()
try:
 inventory=p.api('/runtimes'); catalog={x['family']:x for x in inventory['catalog']}
 releases=catalog['apache']['releases']
 assert [x['id'] for x in releases]==['apache-2.4.68']
 assert releases[0]['source_url']=='https://downloads.apache.org/httpd/httpd-2.4.68.tar.gz'
 assert len(releases[0]['sha256'])==64
 report['checks'].append('API exposes the pinned official Apache 2.4.68 source and SHA-256')
 if not any(x['id']=='apache-2.4.68' for x in inventory['installed']):
  job=p.api('/runtimes/install',{'release_id':'apache-2.4.68'})['job_id']
  result=p.wait(job,timeout=3600)
 else:
  job='already-installed'; result={'steps':[]}
 actual=next(x for x in p.api('/runtimes')['installed'] if x['id']=='apache-2.4.68')
 assert actual['status']=='installed',actual
 required={'ssl','http2','rewrite','proxy','proxy_http','proxy_fcgi','headers','expires','deflate','status'}
 assert required.issubset(set(actual['extensions'])),actual
 report['checks'].append('source build completed and inventory re-verified the exact version and required shared modules')
 prefix='/opt/panel/runtimes/apache/2.4.68'; config='/tmp/panel-m23-httpd.conf'
 ssh('sudo','cp',prefix+'/conf/httpd.conf',config)
 ssh('sudo','sed','-i','s/^Listen 80$/Listen 127.0.0.1:18080/; s/^#ServerName .*/ServerName 127.0.0.1:18080/',config)
 ssh('sudo','systemctl','stop','panel-m23-apache.service',check=False)
 started=ssh('sudo','systemd-run','--unit=panel-m23-apache','--property=RuntimeMaxSec=120',prefix+'/bin/httpd','-DFOREGROUND','-f',config)
 body=''; headers=''
 for _ in range(40):
  response=ssh('curl','-fsS','-D','-','http://127.0.0.1:18080/',check=False)
  if response.returncode==0:
   headers,_,body=response.stdout.partition('\r\n\r\n') if '\r\n\r\n' in response.stdout else response.stdout.partition('\n\n')
   break
  time.sleep(.25)
 assert 'It works!' in body,(headers,body,ssh('sudo','journalctl','-u','panel-m23-apache','-n','50','--no-pager',check=False).stdout)
 assert 'Server: Apache/2.4.68' in headers,headers
 report['checks'].append('the installed binary served a real loopback HTTP response with the exact Apache version header')
 refs=p.api('/runtimes/apache-2.4.68/references')
 assert refs['referenced'] is True and any(x['kind']=='process' and x['name']=='httpd' for x in refs['actual']),refs
 report['checks'].append('runtime lifecycle detects real Apache process references while the server is running')
 ssh('sudo','systemctl','stop','panel-m23-apache.service',check=False); ssh('sudo','systemctl','reset-failed','panel-m23-apache.service',check=False); ssh('sudo','rm','-f',config,check=False)
 refs=p.api('/runtimes/apache-2.4.68/references')
 assert refs['referenced'] is False,refs
 report['checks'].append('runtime lifecycle clears process references after the temporary server stops')
 report['installed']={'release':'apache-2.4.68','job_id':job,'steps':result['steps'],'actual':actual}
 (ROOT/'.local/m23-apache-install-acceptance.json').write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
 print(json.dumps({'ok':True,'checks':len(report['checks']),'installed':actual['version']},ensure_ascii=False))
finally:
 ssh('sudo','systemctl','stop','panel-m23-apache.service',check=False)
 ssh('sudo','systemctl','reset-failed','panel-m23-apache.service',check=False)
 ssh('sudo','rm','-f','/tmp/panel-m23-httpd.conf',check=False)
 try:p.close()
 except Exception:pass
