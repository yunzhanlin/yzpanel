#!/usr/bin/env python3
"""Real PHP matrix acceptance against the isolated Debian VM; no fixtures/mocks."""
import json, urllib.request, urllib.error, http.cookiejar, pathlib, time, uuid, subprocess, os
ROOT=pathlib.Path(os.environ.get('PANEL_PROJECT_ROOT',pathlib.Path(__file__).resolve().parents[1]))
HOME=pathlib.Path(os.environ.get('PANEL_DEV_HOME','/Volumes/MacSSD/MacData/PanelDev'))
access=json.loads(pathlib.Path(os.environ.get('PANEL_ACCESS_FILE',HOME/'private/access.json')).read_text())
BASE=os.environ.get('PANEL_BASE','http://127.0.0.1:19100')
EXPECTED_ARCH=os.environ.get('PANEL_EXPECT_ARCH','arm64')
REPORT_NAME=os.environ.get('PANEL_PHP_REPORT','.local/php-matrix.json')
jar=http.cookiejar.CookieJar()
http=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(jar))
csrf=''
def api(path,body=None,reauth=True):
 global csrf
 headers={'Content-Type':'application/json','Origin':BASE,'X-CSRF-Token':csrf,'Idempotency-Key':str(uuid.uuid4())}
 req=urllib.request.Request(BASE+'/api'+path,data=None if body is None else json.dumps(body).encode(),headers=headers)
 try:
  with http.open(req,timeout=30) as r:return json.load(r)
 except urllib.error.HTTPError as e:
  if e.code==401 and path!='/login' and reauth:
   csrf=api('/login',{'username':access['username'],'password':access['password']},False)['csrf']
   return api(path,body,False)
  raise RuntimeError(f'{path}: HTTP {e.code}: {e.read().decode()}') from None
def wait(job):
 last='';deadline=time.monotonic()+max(3600,int(os.environ.get('PANEL_PHP_JOB_TIMEOUT','14400')))
 while time.monotonic()<deadline:
  j=next(x for x in api('/jobs') if x['id']==job)
  status=j['state']+' '+(j['steps'][-1]['message'] if j['steps'] else '')
  if status!=last:print(job[:8],status,flush=True);last=status
  if j['state']=='succeeded':return j
  if j['state'] in ('failed','needs_attention'):raise RuntimeError(j['error'])
  time.sleep(2)
 raise RuntimeError('job timed out')
def page(site,path='/'):
 req=urllib.request.Request('http://127.0.0.1:19101'+path,headers={'Host':site['domain']})
 try:
  with http.open(req,timeout=10) as r:return r.status,r.read().decode()
 except urllib.error.HTTPError as e:return e.code,e.read().decode()
def cli(site):
 executor=os.environ.get('PANEL_EXECUTOR','/opt/panel/bin/panel-executor')
 if os.environ.get('PANEL_VM_LOCAL')=='1':command=['sudo',executor,'--site-cli',site['id'],'--','-r','echo PHP_VERSION;']
 else:command=[str(HOME/'tools/lima/bin/limactl'),'shell','--workdir=/workspace',os.environ.get('PANEL_VM','panel-dev'),'sudo',executor,'--site-cli',site['id'],'--','-r','echo PHP_VERSION;']
 return subprocess.check_output(command,text=True).strip()
csrf=api('/login',{'username':access['username'],'password':access['password']})['csrf']
versions=['php-8.4.25','php-8.2.33','php-8.3.33','php-8.5.10']
report={'installed':[],'sites':[]}
for release in versions:
 installed=next((x for x in api('/runtimes')['installed'] if x['id']==release and x['status']=='installed'),None)
 if not installed:
  active=next((x for x in api('/jobs') if x.get('target_id')==release and x['kind']=='install_runtime' and x['state'] in ('queued','running')),None)
  wait(active['id'] if active else api('/runtimes/install',{'release_id':release})['job_id'])
 rt=next(x for x in api('/runtimes')['installed'] if x['id']==release)
 assert rt['status']=='installed' and rt['sha256'] and rt['architecture']==EXPECTED_ARCH
 report['installed'].append(rt)
 site=next((x for x in api('/sites') if x['name']=='PHP '+release[4:]+' 验收'),None)
 if site is None:
  slug='php-'+release.replace('.','-')+'-'+uuid.uuid4().hex[:5]
  wait(api('/sites',{'name':'PHP '+release[4:]+' 验收','slug':slug,'php_version_id':release})['job_id'])
  site=next(x for x in api('/sites') if x['slug']==slug)
 elif site['status']=='needs_attention':
  failed=next(j for j in api('/jobs') if j['site_id']==site['id'] and j['state'] in ('failed','needs_attention'))
  api('/jobs/'+failed['id']+'/retry',{});wait(failed['id']);site=next(x for x in api('/sites') if x['id']==site['id'])
 wait(api('/sites/'+site['id']+'/php',{'release_id':release})['job_id'])
 site=next(x for x in api('/sites') if x['id']==site['id'])
 code,body=page(site);assert code==200 and 'data-php-runtime="'+release[4:]+'"' in body,(code,body)
 assert cli(site)==release[4:]
 report['sites'].append(site)
 (ROOT/REPORT_NAME).write_text(json.dumps(report,ensure_ascii=False,indent=2))
 print('PASS HTTP + site CLI:',release,flush=True)
first=report['sites'][0]
target='php-8.3.33'
wait(api('/sites/'+first['id']+'/php',{'release_id':target})['job_id'])
assert page(first)[0]==200 and 'data-php-runtime="'+target[4:]+'"' in page(first)[1] and cli(first)==target[4:]
for s in report['sites'][1:]:assert 'data-php-runtime="'+s['php_version_id'][4:]+'"' in page(s)[1] and cli(s)==s['php_version_id'][4:]
print('PASS switch one site, other versions stay bound',flush=True)
wait(api('/sites/'+first['id']+'/php',{'release_id':''})['job_id'])
assert page(first)[0]==200 and page(first,'/index.php')[0]==404
print('PASS static mode never serves PHP source',flush=True)
wait(api('/sites/'+first['id']+'/php',{'release_id':versions[0]})['job_id'])
report['switching']='passed';report['static_source_guard']='passed';report['verified_at']=time.strftime('%Y-%m-%dT%H:%M:%S%z')
(ROOT/REPORT_NAME).write_text(json.dumps(report,ensure_ascii=False,indent=2))
api('/logout',{})
print('PHP MATRIX ACCEPTANCE PASSED',flush=True)
