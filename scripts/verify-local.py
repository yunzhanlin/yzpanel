#!/usr/bin/env python3
"""Read-only/retry smoke checks for the dedicated development panel."""
import http.cookiejar, json, os, pathlib, sys, time, urllib.request, urllib.error
base=pathlib.Path(os.environ.get('PANEL_DEV_HOME','/Volumes/MacSSD/MacData/PanelDev'))
access=json.loads((base/'private/access.json').read_text());url=access['url'];jar=http.cookiejar.CookieJar();client=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(jar))
def call(path,method='GET',data=None,csrf=''):
 headers={'Content-Type':'application/json','Origin':url,'X-CSRF-Token':csrf}
 req=urllib.request.Request(url+'/api'+path,data=None if data is None else json.dumps(data).encode(),headers=headers,method=method)
 with client.open(req,timeout=20) as r:return json.load(r)
if '--retry-failed' in sys.argv:raise SystemExit('Bulk retry is disabled: select the specific failed task after checking its target and current state.')
me=call('/login','POST',{'username':access['username'],'password':access['password']})
sites=call('/sites');jobs=call('/jobs');overview=call('/overview')
report={'checked_at':time.strftime('%Y-%m-%dT%H:%M:%S%z'),'health':call('/health'),'overview':overview,'sites':sites,'job_states':[{k:j[k] for k in ['id','site_id','state','error']} for j in jobs]}
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,req,fp,code,msg,headers,newurl):return None
web=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
report['http_checks']=[]
for s in sites:
 if s['status'] not in ('running','stopped'):raise RuntimeError('Site requires attention: '+s['id'])
 for domain in [s['domain']]+s.get('settings',{}).get('domains',[]):
  req=urllib.request.Request('http://127.0.0.1:19101/',headers={'Host':domain})
  try:r=web.open(req,timeout=10)
  except urllib.error.HTTPError as e:r=e
  with r:
   expected=404 if s['status']=='stopped' else 301 if (s.get('settings',{}).get('tls') or {}).get('redirect') else s.get('settings',{}).get('redirect_code',302) if s.get('settings',{}).get('mode')=='redirect' else 200
   assert r.status==expected,(s['id'],domain,r.status,expected)
   report['http_checks'].append({'site_id':s['id'],'domain':domain,'status':r.status})
 if s['status']=='running' and s.get('settings_revision',0)>0:
  req=urllib.request.Request('http://127.0.0.1:19101/__panel_health_'+s['id'],headers={'Host':s['domain']})
  with web.open(req,timeout=10) as r:assert r.status==200 and r.read().decode().startswith('panel:'+s['id']+':')
from panel_client import PanelClient
vm_client=PanelClient()
try:report['https_checks']=json.loads(vm_client.vm('sudo','python3','/workspace/scripts/check-https.py').stdout)
finally:vm_client.close()
if any(j['state'] in ['queued','running','needs_attention'] for j in jobs):raise RuntimeError('Unfinished or unresolved development jobs remain')
report['historical_failed_jobs']=sum(j['state']=='failed' for j in jobs)
if not overview['nginx_active']:raise RuntimeError('Nginx is not active')
call('/logout','POST',{},me['csrf'])
try:call('/sites');raise RuntimeError('Logout did not revoke session')
except urllib.error.HTTPError as e:assert e.code==401
out=pathlib.Path(__file__).resolve().parents[1]/'.local'/(os.environ.get('PANEL_SMOKE_PREFIX','')+('after-restart.json' if '--after-restart' in sys.argv else 'before-restart.json'))
out.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
if '--after-restart' in sys.argv:
 old=json.loads((out.parent/(os.environ.get('PANEL_SMOKE_PREFIX','')+'before-restart.json')).read_text())
 assert {s['id'] for s in sites}=={s['id'] for s in old['sites']},'Sites changed during restart'
 assert {j['id'] for j in jobs}=={j['id'] for j in old['job_states']},'Job history changed during restart'
print(f"PASS: {len(sites)} persisted sites, {len(jobs)} recent job records ({report['historical_failed_jobs']} historical failures), expected website HTTP responses, logout revoked. Evidence: {out.name}")
