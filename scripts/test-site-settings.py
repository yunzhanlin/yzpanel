from panel_client import PanelClient,ROOT
import json,time,urllib.request,urllib.error,pathlib,os
p=PanelClient();report={'checks':[]};checkpoint=ROOT/os.environ.get('PANEL_SITE_SETTINGS_CHECKPOINT','.local/site-settings-working.json')
report_path=ROOT/os.environ.get('PANEL_SITE_SETTINGS_REPORT','.local/site-settings-acceptance.json')
proxy_fixture=os.environ.get('PANEL_PROXY_FIXTURE','/workspace/scripts/fixture-proxy.py')
class NoRedirect(urllib.request.HTTPRedirectHandler):
 def redirect_request(self,req,fp,code,msg,headers,newurl):return None
web=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
def request(site,path='/',host=None):
 try:r=web.open(urllib.request.Request('http://127.0.0.1:19101'+path,headers={'Host':host or site['domain']}),timeout=10)
 except urllib.error.HTTPError as e:r=e
 with r:return r.status,r.read().decode(),dict(r.headers)
def action(site,kind,**args):return p.api('/sites/'+site['id']+'/files/action',{'action':kind,**args})
def setting(site,expected='succeeded',**changes):
 current=p.api('/sites/'+site['id']+'/settings');settings=current['settings'];settings.update(changes)
 preview=p.api('/sites/'+site['id']+'/settings/preview',{'settings':settings,'expected_revision':current['settings_revision']})
 body={'settings':settings,'expected_revision':current['settings_revision'],'expected_config_sha':preview['config_sha']}
 job=p.api('/sites/'+site['id']+'/settings',body)['job_id'];p.wait(job,expected);return preview,job
try:
 if checkpoint.exists():
  saved=json.loads(checkpoint.read_text());site=next(s for s in p.api('/sites') if s['id']==saved['id'])
  if site['status']=='needs_attention' and saved.get('create_job') and next(j for j in p.api('/jobs') if j['id']==saved['create_job'])['state'] in ('failed','needs_attention'):
   p.api('/jobs/'+saved['create_job']+'/retry',{});p.wait(saved['create_job'])
 else:
  slug='settings-'+str(int(time.time()));job=p.api('/sites',{'name':'网站设置验收','slug':slug,'php_version_id':'php-8.4.25'})['job_id'];site=next(s for s in p.api('/sites') if s['slug']==slug);checkpoint.write_text(json.dumps({'id':site['id'],'create_job':job}));p.wait(job)
 report['site']=site
 # Fixtures are only created within this test-owned site's public directory.
 existing=p.api('/sites/'+site['id']+'/files')['entries']
 if not any(x['name']=='app' for x in existing):
  action(site,'mkdir',path='app');action(site,'mkdir',path='app/public')
  action(site,'create',path='app/public/index.php',content="<?php header('Content-Type: application/json'); echo json_encode(['runtime'=>PHP_VERSION,'path'=>$_SERVER['REQUEST_URI'],'id'=>$_GET['id']??null,'s'=>$_GET['s']??null], JSON_UNESCAPED_UNICODE);")
  action(site,'create',path='app/public/index.html',content='<h1>panel-spa-acceptance</h1>')
 alias=site['slug']+'-alias.localhost'
 setting(site,domains=[alias],document_root='app/public',mode='files',rewrite='wordpress',index_files=['index.php','index.html'])
 status,body,_=request(site,'/some/permalink?keep=1',alias);assert status==200 and json.loads(body)['runtime']=='8.4.25'
 report['checks'].append('domain alias and relative document root with WordPress rewrite')
 # PHP switching must preserve the document root and rewrite configuration.
 p.wait(p.api('/sites/'+site['id']+'/php',{'release_id':'php-8.5.10'})['job_id']);assert json.loads(request(site,'/version-check')[1])['runtime']=='8.5.10'
 p.wait(p.api('/sites/'+site['id']+'/php',{'release_id':'php-8.4.25'})['job_id'])
 report['checks'].append('PHP version switch preserves website settings')
 setting(site,rewrite='thinkphp');assert json.loads(request(site,'/news/123')[1])['s']=='/news/123'
 setting(site,rewrite='custom',rules=[{'pattern':'^/post/([0-9]+)$','replacement':'/index.php?id=$1&$args','flag':'last'}]);assert json.loads(request(site,'/post/17?q=hello')[1])['id']=='17'
 setting(site,rewrite='spa',index_files=['index.html']);assert 'panel-spa-acceptance' in request(site,'/a/client/route')[1]
 report['checks'].append('ThinkPHP, bounded custom captures, and SPA routing execute through Nginx')
 setting(site,mode='redirect',redirect_url='https://destination.example.test',redirect_code=307,preserve_uri=True,rewrite='none',rules=[])
 status,_,headers=request(site,'/hello?x=1',alias);assert status==307 and headers['Location']=='https://destination.example.test/hello?x=1'
 report['checks'].append('307 redirect keeps request URI and aliases remain bound')
 # Version switching checks the stable ingress independently of redirect responses.
 p.wait(p.api('/runtimes/nginx/switch',{'release_id':'nginx-1.31.5'})['job_id']);assert request(site,'/hello')[0]==307
 p.wait(p.api('/runtimes/nginx/switch',{'release_id':'nginx-1.30.4'})['job_id'])
 report['checks'].append('Nginx version switching supports redirect websites')
 p.vm('sudo','systemd-run','--unit=panel-acceptance-proxy','--property=User=www-data','--property=RuntimeMaxSec=300','/usr/bin/python3',proxy_fixture)
 for _ in range(30):
  r=p.vm('curl','-sf','http://127.0.0.1:18088/',check=False)
  if r.returncode==0:break
  time.sleep(.2)
 else:raise AssertionError('upstream did not start')
 setting(site,mode='proxy',proxy_url='http://127.0.0.1:18088/')
 status,body,_=request(site,'/upstream/check?key=value');assert status==200 and json.loads(body)['path']=='/upstream/check?key=value'
 report['checks'].append('actual local HTTP upstream and request URI forwarding')
 before=p.api('/sites/'+site['id']+'/config')['content'];current=p.api('/sites/'+site['id']+'/settings')
 setting(site,expected='failed',proxy_url='http://127.0.0.1:18089/')
 assert p.api('/sites/'+site['id']+'/config')['content']==before and request(site)[0]==200
 assert p.api('/sites/'+site['id']+'/settings')['settings_revision']==current['settings_revision']
 setting(site,proxy_url='http://127.0.0.1:18088/')
 report['checks'].append('unreachable proxy fails HTTP validation, restores previous config, keeps revision, and can be corrected')
 # Changes after preview cannot overwrite the actual Nginx file.
 current=p.api('/sites/'+site['id']+'/settings');preview=p.api('/sites/'+site['id']+'/settings/preview',{'settings':current['settings'],'expected_revision':current['settings_revision']})
 cfg='/etc/panel/sites-enabled/'+site['id']+'.conf'
 p.vm('sudo','python3','-c',"from pathlib import Path; p=Path('"+cfg+"'); p.write_text(p.read_text()+'# external acceptance marker\\n')")
 job=p.api('/sites/'+site['id']+'/settings',{'settings':current['settings'],'expected_revision':current['settings_revision'],'expected_config_sha':preview['config_sha']})['job_id'];p.wait(job,'failed');assert '# external acceptance marker' in p.api('/sites/'+site['id']+'/config')['content']
 setting(site,mode='files',rewrite='custom',rules=[{'pattern':'^/post/([0-9]+)$','replacement':'/index.php?id=$1&$args','flag':'last'}],index_files=['index.php','index.html'])
 report['checks'].append('actual configuration conflict requires fresh preview')
 secret='must-not-appear-'+str(time.time_ns());request(site,'/post/21?token='+secret)
 logs=p.api('/sites/'+site['id']+'/logs?kind=access');assert secret not in logs['content'] and 'token=' not in logs['content'] and logs['content']
 report['checks'].append('per-site access log excludes query values')
 # Untrusted directives and duplicate domains fail before modifying the configuration.
 current=p.api('/sites/'+site['id']+'/settings')
 for patch in [{'domains':['bad.test;include /etc/passwd']},{'document_root':'../private'},{'domains':[next(s['domain'] for s in p.api('/sites') if s['id']!=site['id'])]}]:
  invalid={**current['settings'],**patch}
  try:p.api('/sites/'+site['id']+'/settings/preview',{'settings':invalid,'expected_revision':current['settings_revision']});raise AssertionError('invalid site settings accepted')
  except RuntimeError:pass
 report['checks'].append('directive injection, private document path, and live domain collisions rejected')
 report['final']=p.api('/sites/'+site['id']+'/settings');report_path.write_text(json.dumps(report,ensure_ascii=False,indent=2));checkpoint.write_text(json.dumps({'id':site['id']}));print('PASS website settings, actual rewrites/proxy/redirect, version switches, logs and rollback',flush=True)
finally:
 p.vm('sudo','systemctl','stop','panel-acceptance-proxy',check=False)
 p.close()
