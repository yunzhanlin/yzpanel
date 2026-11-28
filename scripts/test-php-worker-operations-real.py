#!/usr/bin/env python3
"""Asynchronous PHP worker acceptance through the real HTTP gateway, isolated VM only."""
import json, os, pathlib, pwd, sqlite3, subprocess, time, traceback, urllib.request, uuid
from panel_client import PanelClient
if os.environ.get('PANEL_VM_LOCAL') != '1' or os.geteuid() != 0:
    raise SystemExit('Isolated root QA VM only')
access = pathlib.Path('/etc/panel/first-login.json')
entry = json.loads(access.read_text())['entry']
os.environ.update(PANEL_ACCESS_FILE=str(access), PANEL_BASE='http://127.0.0.1:27727/'+entry,
                  PANEL_ORIGIN='http://127.0.0.1:27727', PANEL_HTTP_TIMEOUT='10')
p = PanelClient(); nonce=uuid.uuid4().hex[:10]
report={'release':pathlib.Path('/opt/panel/current').resolve().name,'checks':[],'operations':[],'automatic_rebind':False}
rows=lambda:sqlite3.connect('file:/var/lib/panel/panel.db?mode=ro',uri=True).execute('SELECT id,php_version_id,status,settings_json,settings_revision FROM sites ORDER BY id').fetchall()
before=rows()
sites=[next(v for v in p.api('/sites') if v['php_version_id']==r and v['status']=='running') for r in ('php-8.4.25','php-8.2.33')]
files=[]; created=[]
def base(site):return '/sites/'+site['id']+'/php-workers'
def listed(site,w):return next(v for v in p.api(base(site))['workers'] if v['id']==w['id'])
def submit(path,body,method='POST'):
    req=urllib.request.Request(p.base+'/api'+path,data=json.dumps(body).encode(),method=method,
        headers={'Content-Type':'application/json','Origin':p.origin,'X-CSRF-Token':p.csrf})
    start=time.monotonic()
    with p.http.open(req,timeout=10) as r:
        assert r.status==202,r.status
        op=json.load(r)
    elapsed=time.monotonic()-start
    assert elapsed<2,elapsed
    assert op['state']=='queued' and len(op['id'])==32,op
    record=pathlib.Path('/var/lib/panel-executor/php-worker-operations')/(op['id']+'.json')
    assert record.is_file() and record.stat().st_mode&0o077==0
    disk=json.loads(record.read_text()); assert disk['id']==op['id'] and disk['input']['id']==op['worker_id']
    report['operations'].append({'id':op['id'],'action':op['action'],'ack_seconds':round(elapsed,3)})
    return op

def status(op):return p.api('/sites/'+op['site_id']+'/php-workers/operations/'+op['id']+'/status')
def wait(op,timeout=150):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        current=status(op)
        if current['state'] not in ('queued','running'):
            assert current['state']=='succeeded',current
            return current
        time.sleep(.4)
    raise AssertionError('operation timed out '+op['id'])

def create(site,grace):
    account=pwd.getpwnam('ps'+site['id'][:24]);root=pathlib.Path('/srv/panel/sites')/site['id']/'public'
    filename='m118-'+nonce+'-'+str(grace)+'.php';probe='m118-'+nonce+'-'+str(grace)+'.json';done='m118-'+nonce+'-'+str(grace)+'-done.json'
    source='''<?php
pcntl_async_signals(true); $grace=(int)$argv[1];
pcntl_signal(SIGTERM, function() use ($grace) { $until=microtime(true)+$grace; while(microtime(true)<$until) usleep(100000); file_put_contents(__DIR__.'/DONE', json_encode(['finished'=>microtime(true),'pid'=>getmypid()])); exit(0); });
file_put_contents(__DIR__.'/PROBE',json_encode(['php'=>PHP_VERSION,'uid'=>posix_geteuid(),'pid'=>getmypid(),'grace'=>$grace]));
echo 'M118 graceful worker '.PHP_VERSION."\\n";
while(true)usleep(100000);
'''.replace('PROBE',probe).replace('DONE',done)
    path=root/filename;path.write_text(source);os.chown(path,account.pw_uid,account.pw_gid);os.chmod(path,0o640);files.extend([path,root/probe,root/done])
    spec={'name':'M118 '+str(grace)+' '+nonce,'entry':filename,'arguments':[str(grace)],'restart_policy':'always','memory_mb':64,'tasks_max':16,'stop_seconds':120}
    op=submit(base(site),spec)
    # Track the known immutable identity even when the create outcome is interrupted.
    created.append((site,{'id':op['worker_id'],'name':spec['name']}))
    worker=wait(op)['worker'];data=json.loads((root/probe).read_text());assert data['php']==site['php_version_id'][4:] and data['uid']==account.pw_uid
    return worker,root/done

def reject(path,body=None):
    try:p.api(path,body)
    except RuntimeError:return
    raise AssertionError('cross-scope or duplicate operation accepted')
try:
    sibling,_=create(sites[1],0); sibling_before=listed(sites[1],sibling)
    worker,done=create(sites[0],105); start=time.monotonic();op=submit(base(sites[0])+'/'+worker['id']+'/stop',{})
    reject(base(sites[0])+'/'+worker['id']+'/stop',{})
    reject(base(sites[1])+'/operations/'+op['id']+'/status')
    deadline=time.monotonic()+10
    while status(op)['state']!='running' and time.monotonic()<deadline:time.sleep(.1)
    assert status(op)['state']=='running'
    blocked=p.api('/sites/'+sites[1]['id']+'/php',{'release_id':'php-8.4.25'})
    failed=p.wait(blocked['job_id'],expected='failed',timeout=15)
    assert '正在执行 PHP 进程操作' in failed['error'],failed
    assert rows()==before,'busy rejection changed existing site records'
    # Closing a browser/session cannot abort the durable server-side operation.
    p.close();p=PanelClient()
    samples=[]
    while True:
        begin=time.monotonic();current=status(op);latency=time.monotonic()-begin
        elapsed=time.monotonic()-start
        samples.append({'elapsed':round(elapsed,1),'state':current['state'],'query_seconds':round(latency,3)})
        assert latency<2,(elapsed,latency)
        assert listed(sites[1],sibling)['invocation_id']==sibling_before['invocation_id']
        if current['state'] not in ('queued','running'):break
        assert elapsed<145,elapsed
        time.sleep(2)
    assert current['state']=='succeeded' and 104<=elapsed<=135,current
    assert done.exists() and json.loads(done.read_text())['pid']==worker['pid'],'not a graceful exit'
    assert current['worker']['status']=='stopped' and current['worker'].get('pid',0)==0 and not current['worker']['enabled']
    assert any(v['elapsed']>100 and v['state']=='running' for v in samples),samples[-5:]
    assert not pathlib.Path('/proc/'+str(worker['pid'])).exists()
    report['long_stop']={'elapsed_seconds':round(elapsed,2),'samples':samples,'graceful_exit_marker':True,'session_reopened':True}
    report['checks'].append('105 second graceful stop completes past old command and proxy deadlines; durable HTTP 202, short status queries, new session resumes, sibling unchanged')
    print('long graceful stop passed',round(elapsed,2),flush=True)
    crash,crash_done=create(sites[0],25);interrupted=submit(base(sites[0])+'/'+crash['id']+'/stop',{})
    deadline=time.monotonic()+10
    while status(interrupted)['state']!='running' and time.monotonic()<deadline:time.sleep(.1)
    assert status(interrupted)['state']=='running'
    subprocess.run(['systemctl','restart','panel-executor'],check=True,timeout=40)
    current=status(interrupted);assert current['state']=='needs_attention' and current['error'],current
    assert any(v['id']==interrupted['id'] for v in p.api(base(sites[0]))['operations'])
    assert pathlib.Path('/etc/panel/php-workers',crash['id'],'instance.json').exists()
    deadline=time.monotonic()+40
    while listed(sites[0],crash)['status']!='stopped' and time.monotonic()<deadline:time.sleep(.5)
    retry=wait(submit(base(sites[0])+'/'+crash['id']+'/stop',{}));assert retry['worker']['status']=='stopped'
    reconciled=status(interrupted);assert reconciled['state']=='resolved' and reconciled['error']
    assert listed(sites[1],sibling)['invocation_id']==sibling_before['invocation_id']
    report['restart']={'interrupted':current,'resolved':reconciled,'graceful_exit_marker':crash_done.exists()}
    report['checks'].append('executor interrupted while stopping: needs_attention retained, actual state visible, confirmed retry resolves prior operation, sibling unchanged')
except BaseException:
    traceback.print_exc();raise
finally:
    cleanup=[]
    for site,w in reversed(created):
        try:wait(submit(base(site)+'/'+w['id'],{'confirm_name':w['name']},'DELETE'))
        except BaseException as e:cleanup.append(str(e))
    for file in files:file.unlink(missing_ok=True)
    try:p.close()
    except BaseException as e:cleanup.append(str(e))
    if cleanup:print('cleanup failures',cleanup,flush=True)
assert not cleanup,cleanup
assert rows()==before,'existing websites changed'
report.update(ok=True,cleanup_verified=True,existing_site_rows_unchanged=True)
pathlib.Path(os.environ.get('PANEL_PHP_WORKER_REPORT','/tmp/m118-php-worker-operations-real.json')).write_text(json.dumps(report,ensure_ascii=False,indent=2))
print(json.dumps({'ok':True,'checks':report['checks'],'cleanup_verified':True},ensure_ascii=False))
