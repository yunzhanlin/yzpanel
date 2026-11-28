#!/usr/bin/env python3
"""Five persistent Core apply job kinds and explicit retry, isolated Debian12."""
import copy, http.server, json, os, pathlib, sqlite3, subprocess, threading, time, uuid
from panel_client import PanelClient
if os.environ.get('PANEL_VM_LOCAL')!='1' or os.geteuid()!=0 or os.uname().nodename!='lima-panel-install-debian12':
    raise SystemExit('Isolated Debian12 root acceptance only')
access=pathlib.Path('/etc/panel/first-login.json');entry=json.loads(access.read_text())['entry']
os.environ.update(PANEL_ACCESS_FILE=str(access),PANEL_BASE='http://127.0.0.1:27727/'+entry,PANEL_ORIGIN='http://127.0.0.1:27727')
p=PanelClient();nonce=uuid.uuid4().hex[:10];report={'release':pathlib.Path('/opt/panel/current').resolve().name,'jobs':[],'automatic_rebind':False}
def query(sql,args=()):
    with sqlite3.connect('file:/var/lib/panel/panel.db?mode=ro',uri=True) as c:return c.execute(sql,args).fetchall()
before=query('SELECT id,php_version_id,status,settings_json,settings_revision FROM sites ORDER BY id')
healthy=threading.Event()
class Upstream(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body=('M119-proxy-'+nonce).encode();self.send_response(200 if healthy.is_set() else 503)
        self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
    def log_message(self,*args):pass
server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Upstream);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
site=None;original_settings=None
def receipt(job_id,expected='succeeded'):
    p.wait(job_id,expected=expected,timeout=75)
    payload=json.loads(query('SELECT payload FROM jobs WHERE id=?',(job_id,))[0][0]);request=payload['root_apply_request']
    path=pathlib.Path('/var/lib/panel-executor/site-apply-operations')/(request['attempt_id']+'.json')
    deadline=time.monotonic()+5
    while True:
        record=json.loads(path.read_text())
        if record['acknowledged']:break
        assert time.monotonic()<deadline,'Core terminal commit did not acknowledge Root receipt';time.sleep(.1)
    assert record['state']==expected and record['job_id']==job_id
    report['jobs'].append({'job_id':job_id,'attempt_id':record['id'],'kind':query('SELECT kind FROM jobs WHERE id=?',(job_id,))[0][0],'state':expected})
    return record
def settings(value,expected='succeeded'):
    current=p.api('/sites/'+site['id']+'/settings')
    preview=p.api('/sites/'+site['id']+'/settings/preview',{'settings':value,'expected_revision':current['settings_revision']})
    job=p.api('/sites/'+site['id']+'/settings',{'settings':value,'expected_revision':current['settings_revision'],'expected_config_sha':preview['config_sha']})['job_id']
    return receipt(job,expected)
try:
    job=p.api('/sites',{'name':'M119 状态变更验收 '+nonce,'slug':'m119-flow-'+nonce,'php_version_id':'php-8.4.25'})['job_id'];receipt(job)
    site_id=query('SELECT site_id FROM jobs WHERE id=?',(job,))[0][0];site=next(v for v in p.api('/sites') if v['id']==site_id)
    original_settings=copy.deepcopy(p.api('/sites/'+site_id+'/settings')['settings'])
    for version in ['php-8.2.33','php-8.4.25']:
        receipt(p.api('/sites/'+site_id+'/php',{'release_id':version})['job_id'])
        actual=next(v for v in p.api('/sites') if v['id']==site_id);assert actual['php_version_id']==version
        assert p.page(actual)[0]==200 and ('实际运行 PHP '+version[4:]) in p.page(actual)[1]
        cli=subprocess.check_output(['/opt/panel/current/bin/panel-executor','--site-cli',site_id,'--','-r','echo PHP_VERSION;'],text=True);assert cli==version[4:]
    alias_settings=copy.deepcopy(original_settings);alias_settings['domains']=['m119-alias-'+nonce+'.localhost'];settings(alias_settings)
    receipt(p.api('/sites/'+site_id+'/disable',{})['job_id']);assert p.page(site)[0]==404
    receipt(p.api('/sites/'+site_id+'/enable',{})['job_id']);assert p.page(site)[0]==200
    old_config=p.api('/sites/'+site_id+'/config')['content'];revision=p.api('/sites/'+site_id+'/settings')['settings_revision']
    proxy=copy.deepcopy(alias_settings);proxy.update(mode='proxy',proxy_url='http://127.0.0.1:'+str(server.server_port)+'/')
    failed=settings(proxy,'failed');assert failed['result']['restored']
    assert p.api('/sites/'+site_id+'/config')['content']==old_config and p.api('/sites/'+site_id+'/settings')['settings_revision']==revision
    assert p.page(site)[0]==200
    healthy.set();p.api('/jobs/'+failed['job_id']+'/retry',{});retried=receipt(failed['job_id'])
    assert retried['id']!=failed['id'],'explicit retry reused failed operation'
    status,body=p.page(site);assert status==200 and body=='M119-proxy-'+nonce
    settings(original_settings);assert p.page(site)[0]==200
    report['checks']=['create/PHP switch/configure/disable/enable consume durable Root receipts',
                      '8.4->8.2->8.4 real HTTP and exact CLI',
                      'real HTTP503 candidate restores original config/status and does not commit revision',
                      'explicit retry of same Core job uses a new Root attempt after upstream becomes healthy']
    report['ok']=True
finally:
    if site is not None:
        current=p.api('/sites/'+site['id']+'/settings')
        if current['settings']!=original_settings:settings(original_settings)
        live=next(v for v in p.api('/sites') if v['id']==site['id'])
        if live['status']=='stopped':receipt(p.api('/sites/'+site['id']+'/enable',{})['job_id'])
        receipt(p.api('/sites/'+site['id']+'/php',{'release_id':''})['job_id'])
        p.wait(p.api('/sites/'+site['id'],{'confirm_domain':site['domain']},method='DELETE')['job_id'],timeout=60)
        assert query('SELECT status FROM sites WHERE id=?',(site['id'],))[0][0]=='archived';report['test_site_archived']=True
    server.shutdown();server.server_close();thread.join(timeout=5)
    after=query('SELECT id,php_version_id,status,settings_json,settings_revision FROM sites ORDER BY id');ids={v[0] for v in before}
    assert [v for v in after if v[0] in ids]==before;report['existing_site_rows_unchanged']=True
    report['sqlite_integrity']=query('PRAGMA integrity_check')[0][0];assert report['sqlite_integrity']=='ok'
    destination=pathlib.Path(os.environ.get('PANEL_SITE_APPLY_TRANSITIONS_REPORT','/tmp/m119-site-apply-transitions-real.json'))
    destination.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n');os.chmod(destination,0o644)
print(json.dumps({'ok':report['ok'],'checks':report['checks'],'test_site_archived':report.get('test_site_archived')},ensure_ascii=False),flush=True)
