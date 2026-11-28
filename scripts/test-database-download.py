"""Authenticated streaming SQL export, SHA integrity, permission checks and offline instance access."""
from panel_client import PanelClient,ROOT
import json,hashlib,urllib.request,urllib.error,os
p=PanelClient();folder=ROOT/'.local/sql-exports';folder.mkdir(exist_ok=True,mode=0o700);os.chmod(folder,0o700)
def download(backup,expected=200):
 request=urllib.request.Request(p.base+'/api/databases/backups/'+backup['id']+'/download')
 try:response=p.http.open(request,timeout=60)
 except urllib.error.HTTPError as e:response=e
 with response:
  assert response.status==expected,(response.status,expected)
  if expected!=200:
   raw=response.read();assert response.headers.get_content_type()=='application/json';assert b'INSERT INTO' not in raw;return
  assert response.headers.get_content_type()=='application/sql'
  assert int(response.headers['Content-Length'])==backup['bytes'];assert response.headers['X-Content-SHA256']==backup['sha256']
  assert response.headers['Content-Disposition'].startswith('attachment;') and '.sql' in response.headers['Content-Disposition']
  target=folder/(backup['id']+'.sql');fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600);h=hashlib.sha256();size=0
  with os.fdopen(fd,'wb') as out:
   while block:=response.read(65536):out.write(block);h.update(block);size+=len(block)
  assert size==backup['bytes'] and h.hexdigest()==backup['sha256'];return {'id':backup['id'],'bytes':size,'sha256':h.hexdigest(),'version':backup['version']}
try:
 data=p.api('/databases');servers={s['id']:s for s in data['servers']};dbs={d['id']:d for d in data['databases']};samples=[]
 checkpoint=ROOT/'.local/database-download-working.json'
 if checkpoint.exists():samples=json.loads(checkpoint.read_text())
 else:
  for version in ['8.0.46','8.4.11']:
   old=max((b for b in data['backups'] if b['version']==version and servers[b['server_id']]['status']=='running'),key=lambda b:b['bytes'])
   ids={b['id'] for b in p.api('/databases')['backups']};job=p.api('/databases/items/'+old['database_id']+'/backup',{})['job_id'];p.wait(job,timeout=180)
   fresh=next(b for b in p.api('/databases')['backups'] if b['id'] not in ids and b['database_id']==old['database_id']);samples.append(fresh)
  checkpoint.write_text(json.dumps(samples))
 results=[download(b) for b in samples];assert max(v['bytes'] for v in results)>32*1024*1024
 offline=samples[1]
 before=json.loads(p.vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py').stdout)
 try:
  p.wait(p.api('/databases/instances/'+offline['server_id']+'/stop',{})['job_id'],timeout=90);download(offline)
 finally:p.wait(p.api('/databases/instances/'+offline['server_id']+'/start',{})['job_id'],timeout=90)
 after=json.loads(p.vm('sudo','python3','/workspace/scripts/snapshot-runtime-state.py').stdout)
 for key in ['mysql_checksums','mysql_services','site_configs','php_configs']:assert before[key]==after[key],key
 anonymous=urllib.request.build_opener(urllib.request.ProxyHandler({}))
 try:anonymous.open(p.base+'/api/databases/backups/'+samples[0]['id']+'/download');raise AssertionError('anonymous SQL access')
 except urllib.error.HTTPError as e:assert e.code==401;e.close()
 download({'id':'f'*32},404)
 b=samples[0];file='/var/backups/panel/mysql/'+b['server_id']+'/'+b['id']+'.sql'
 try:
  p.vm('sudo','chmod','0644',file);download(b,409)
 finally:p.vm('sudo','chmod','0600',file)
 def flip():p.vm('sudo','python3','-',input='from pathlib import Path\np=Path('+repr(file)+')\nwith p.open("r+b") as f:\n b=f.read(1);f.seek(0);f.write(bytes([b[0]^1]));f.flush()\n')
 try:flip();download(b,409)
 finally:flip()
 download(b)
 report={'samples':samples,'downloads':results,'offline_instance':offline['server_id'],'checks':['8.0 and 8.4 exact dump bytes and SHA','33 MiB authenticated streaming transfer','stopped instance backup remains downloadable','anonymous 401 and unknown 404','overbroad permission and altered content return JSON 409 without SQL body','original bytes and private mode restored']}
 (ROOT/'.local/database-download-acceptance.json').write_text(json.dumps(report,ensure_ascii=False,indent=2));print('PASS streaming SQL exports, both MySQL versions, 33 MiB SHA, offline backup and rejection/restore checks',flush=True)
finally:p.close()
