#!/usr/bin/env python3
"""Real forked-PHP cgroup drain acceptance, disposable fixtures in isolated Debian 12."""
import json, os, pathlib, pwd, socket, sqlite3, time, uuid
from panel_client import PanelClient
if os.environ.get('PANEL_VM_LOCAL')!='1' or os.geteuid()!=0 or socket.gethostname()!='lima-panel-install-debian12':
    raise SystemExit('Isolated Debian12 root QA VM only')
access=pathlib.Path('/etc/panel/first-login.json');entry=json.loads(access.read_text())['entry']
os.environ.update(PANEL_ACCESS_FILE=str(access),PANEL_BASE='http://127.0.0.1:27727/'+entry,PANEL_ORIGIN='http://127.0.0.1:27727',PANEL_HTTP_TIMEOUT='10')
p=PanelClient();nonce=uuid.uuid4().hex[:10];files=[];workers=[]
report={'release':pathlib.Path('/opt/panel/current').resolve().name,'automatic_rebind':False,'operations':[],'checks':[]}
rows=lambda:sqlite3.connect('file:/var/lib/panel/panel.db?mode=ro',uri=True).execute('SELECT id,php_version_id,status,settings_json,settings_revision FROM sites ORDER BY id').fetchall()
before=rows()
def base(site):return '/sites/'+site['id']+'/php-workers'
def listed(site,w):return next(v for v in p.api(base(site))['workers'] if v['id']==w['id'])
def wait(op,timeout=55):
    until=time.monotonic()+timeout
    while time.monotonic()<until:
        v=p.api('/sites/'+op['site_id']+'/php-workers/operations/'+op['id']+'/status')
        if v['state'] not in ('queued','running'):
            assert v['state']=='succeeded',v;return v
        time.sleep(.2)
    raise AssertionError('operation timed out '+op['id'])
def create(site,label,grace):
    root=pathlib.Path('/srv/panel/sites')/site['id']/'public';name='m119-group-'+nonce+'-'+label
    filename=name+'.php';probe=root/(name+'.json');done=[root/(name+'-done-'+str(i)+'.json') for i in range(2)]
    source='''<?php
pcntl_async_signals(true);
pcntl_signal(SIGTERM, function() {exit(0);});
$children=[];
for($i=0;$i<2;$i++) {
 $pid=pcntl_fork(); if($pid<0)exit(9);
 if($pid===0) {
  pcntl_signal(SIGTERM,function() use ($i) { $until=microtime(true)+GRACE;while(microtime(true)<$until)usleep(100000);file_put_contents(__DIR__.'/NAME-done-'.$i.'.json',json_encode(['pid'=>getmypid(),'finished'=>microtime(true)]));exit(0);});
  while(true)usleep(100000);
 }
 $children[]=$pid;
}
file_put_contents(__DIR__.'/NAME.json',json_encode(['pid'=>getmypid(),'children'=>$children,'php'=>PHP_VERSION,'uid'=>posix_geteuid()]));
while(true)usleep(100000);
'''.replace('GRACE',str(grace)).replace('NAME',name)
    path=root/filename;path.write_text(source);account=pwd.getpwnam('ps'+site['id'][:24]);os.chown(path,account.pw_uid,account.pw_gid);os.chmod(path,0o640);files.extend([path,probe]+done)
    op=p.api(base(site),{'name':'M119 group '+label+' '+nonce,'entry':filename,'arguments':[],'restart_policy':'always','memory_mb':64,'tasks_max':16,'stop_seconds':30})
    workers.append((site,{'id':op['worker_id'],'name':'M119 group '+label+' '+nonce}))
    worker=wait(op)['worker'];data=json.loads(probe.read_text());assert data['pid']==worker['pid'] and data['php']==site['php_version_id'][4:] and data['uid']==account.pw_uid
    group=pathlib.Path('/sys/fs/cgroup/system.slice')/('panel-php-worker-'+worker['id']+'.service')
    assert 'populated 1' in (group/'cgroup.events').read_text()
    return worker,probe,done,group,data
try:
    sites=[next(v for v in p.api('/sites') if v['php_version_id']==r and v['status']=='running') for r in ('php-8.4.25','php-8.2.33')]
    sibling,*_=create(sites[1],'sibling',0);sibling_before=listed(sites[1],sibling)
    w,probe,done,group,data=create(sites[0],'children',8)
    op=p.api(base(sites[0])+'/'+w['id']+'/stop',{});begin=time.monotonic();observed=[]
    while True:
        v=p.api('/sites/'+op['site_id']+'/php-workers/operations/'+op['id']+'/status');current=listed(sites[0],w)
        events=(group/'cgroup.events').read_text() if group.exists() else 'group absent'
        sample={'elapsed':round(time.monotonic()-begin,2),'job_state':v['state'],'pid':current.get('pid',0),'status':current['status'],'events':events};observed.append(sample)
        assert listed(sites[1],sibling)['invocation_id']==sibling_before['invocation_id']
        if v['state'] not in ('queued','running'):assert v['state']=='succeeded',v;break
        assert time.monotonic()-begin<45;time.sleep(.2)
    assert any(v['pid']==0 and 'populated 1' in v['events'] and v['job_state']=='running' for v in observed),observed
    assert time.monotonic()-begin>=7.5,'returned success before children drained'
    for i,pid in enumerate(data['children']):
        assert not pathlib.Path('/proc',str(pid)).exists(),pid
        assert json.loads(done[i].read_text())['pid']==pid,'child was killed instead of graceful exit'
    assert not pathlib.Path('/proc',str(data['pid'])).exists()
    assert not group.exists() or 'populated 0' in (group/'cgroup.events').read_text()
    report['stop']={'elapsed_seconds':round(time.monotonic()-begin,2),'original_pids':[data['pid']]+data['children'],'samples':observed,'child_graceful_exit_markers':True}
    report['checks'].append('main PID zero with live children keeps operation running; success only after whole cgroup empty')
    wait(p.api(base(sites[0])+'/'+w['id']+'/start',{}));data=json.loads(probe.read_text())
    for path in done:path.unlink(missing_ok=True)
    begin=time.monotonic();op=p.api(base(sites[0])+'/'+w['id']+'/restart',{});after=wait(op)['worker'];new=json.loads(probe.read_text())
    assert after['pid']==new['pid'] and after['pid']!=data['pid'] and new['php']=='8.4.25'
    for i,pid in enumerate(data['children']):
        assert not pathlib.Path('/proc',str(pid)).exists()
        assert json.loads(done[i].read_text())['pid']==pid
    assert time.monotonic()-begin>=7.5
    assert listed(sites[1],sibling)['invocation_id']==sibling_before['invocation_id']
    report['restart']={'elapsed_seconds':round(time.monotonic()-begin,2),'old_pids':[data['pid']]+data['children'],'new_pids':[new['pid']]+new['children'],'sibling_invocation_unchanged':True}
    report['checks'].append('restart drains old parent and two children before starting new exact PHP process; sibling unchanged')
    print('real forked PHP stop and restart passed',flush=True)
finally:
    cleanup=[]
    for site,w in reversed(workers):
        try:wait(p.api(base(site)+'/'+w['id'],{'confirm_name':w['name']},'DELETE'));cleanup.append(w['id'])
        except Exception as e:print('cleanup failed',w['id'],str(e),flush=True);raise
    for file in files:file.unlink(missing_ok=True)
    report['cleanup_workers']=cleanup
assert rows()==before,'original site rows changed'
assert not list(pathlib.Path('/etc/panel/php-workers').iterdir()),'worker configs remain'
report.update(ok=True,existing_site_rows_unchanged=True,sqlite_integrity=sqlite3.connect('/var/lib/panel/panel.db').execute('PRAGMA integrity_check').fetchone()[0],fixture_removed=all(not f.exists() for f in files))
pathlib.Path('/tmp/m119-dev275-group-drain-real.json').write_text(json.dumps(report,indent=2));print(json.dumps(report),flush=True)
