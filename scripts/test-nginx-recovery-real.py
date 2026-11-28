#!/usr/bin/env python3
"""True interrupted Nginx selection, independent retries and site admission QA."""
import ctypes, fcntl, hashlib, http.client, json, os, pathlib, select, shutil, signal, socket, sqlite3, struct, subprocess, sys, time, traceback, uuid
from panel_client import PanelClient

if os.environ.get('PANEL_VM_LOCAL')!='1' or os.geteuid()!=0 or socket.gethostname()!='lima-panel-install-debian12':
    raise SystemExit('Isolated Debian12 root QA only')
mode=sys.argv[1]; state=pathlib.Path('/tmp/m125-nginx-state.json'); qa=pathlib.Path('/var/lib/panel-executor/m125-qa')
dropin=pathlib.Path('/etc/systemd/system/panel-executor.service.d/m125-nginx-qa.conf')
access=pathlib.Path('/etc/panel/first-login.json');entry=json.loads(access.read_text())['entry']
os.environ.update(PANEL_ACCESS_FILE=str(access),PANEL_BASE='http://127.0.0.1:27727/'+entry,PANEL_ORIGIN='http://127.0.0.1:27727',PANEL_HTTP_TIMEOUT='10')
p=PanelClient()
def sql(query,args=()):
    with sqlite3.connect('file:/var/lib/panel/panel.db?mode=ro',uri=True) as c:return c.execute(query,args).fetchall()
def rows():return sql('SELECT id,php_version_id,status,settings_json,settings_revision FROM sites ORDER BY id')
if mode=='prepare':
    assert not state.exists() and not qa.exists(),'Existing own QA state: inspect before rerunning'
    saved={'release':pathlib.Path('/opt/panel/current').resolve().name,'before':rows(),'nonce':uuid.uuid4().hex[:10],'jobs':[],'faults':[],'dropins':[]}
else:saved=json.loads(state.read_text())
def save():state.write_text(json.dumps(saved,ensure_ascii=False,indent=2));os.chmod(state,0o600)
def run(*args,**kwargs):return subprocess.run(list(args),check=True,text=True,capture_output=True,**kwargs)
def rootpid():return int(run('systemctl','show','panel-executor','--property=MainPID','--value').stdout)
def ready():
    end=time.monotonic()+30
    while True:
        try:
            assert p.api('/ready')['status']=='ok';return
        except Exception:assert time.monotonic()<end;time.sleep(.2)
def nginx():
    props=dict(line.split('=',1) for line in run('systemctl','show','nginx','--property=MainPID,InvocationID,ActiveState').stdout.splitlines())
    props['binary']=os.readlink('/proc/'+props['MainPID']+'/exe');return props
def guard(job):return json.loads((pathlib.Path('/var/lib/panel-executor/nginx-switches')/(job+'.json')).read_text())
def protected():
    files=[pathlib.Path('/etc/nginx/nginx.conf'),pathlib.Path('/etc/panel/nginx/active.json')]
    files.extend(pathlib.Path('/etc/panel/sites-enabled').glob('*.conf'))
    return {str(f):hashlib.sha256(f.read_bytes()).hexdigest() for f in files if f.exists()}
class RootHTTP(http.client.HTTPConnection):
    def connect(self):
        self.sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);self.sock.settimeout(3);self.sock.connect('/run/panel-executor/control.sock')
def rootpost(path,body):
    conn=RootHTTP('executor');start=time.monotonic()
    try:
        conn.request('POST',path,json.dumps(body),{'Content-Type':'application/json'});r=conn.getresponse();return r.status,json.loads(r.read()),time.monotonic()-start
    finally:conn.close()

wrapper=r'''#!/usr/bin/python3
import json,os,pathlib,sys,time
base=pathlib.Path('/var/lib/panel-executor/m125-qa');args=sys.argv[1:];role=ROLE
if (base/'flag.json').exists():
 v=json.loads((base/'flag.json').read_text());fail=False
 if role=='root' and args==['restart','nginx']:
  f=base/'root-count';n=int(f.read_text())+1 if f.exists() else 1;f.write_text(str(n));fail=n>1
 if role=='root' and args==['show','-p','MainPID','--value','nginx']:fail=True
 if role=='rollback' and args==['restart','nginx']:
  f=base/'rollback-first-failure';fail=not f.exists()
  if fail:f.write_text(str(time.time()))
 if fail:
  with (base/'events.jsonl').open('a') as log:log.write(json.dumps({'time':time.time(),'role':role,'args':args})+'\n')
  print('M125 scoped QA command failure: '+role,file=sys.stderr);sys.exit(77)
os.execv(str(base/'real-systemctl'),[str(base/'real-systemctl'),*args])
'''
def install_wrappers():
    qa.mkdir(mode=0o700);shutil.copy2('/usr/bin/systemctl',qa/'real-systemctl');os.chmod(qa/'real-systemctl',0o700)
    for role in ['root','rollback']:
        f=qa/(role+'-wrapper');f.write_text(wrapper.replace('ROLE',repr(role)));os.chmod(f,0o700)
    dropin.parent.mkdir(exist_ok=True);dropin.write_text('[Service]\nBindReadOnlyPaths='+str(qa/'root-wrapper')+':/usr/bin/systemctl\n')
    run('systemctl','daemon-reload');run('systemctl','restart','panel-executor');ready()
    run('nsenter','-t',str(rootpid()),'-m','--','cmp','/usr/bin/systemctl',str(qa/'root-wrapper'))
    assert hashlib.sha256(pathlib.Path('/usr/bin/systemctl').read_bytes()).digest()==hashlib.sha256((qa/'real-systemctl').read_bytes()).digest()
def arm():
    assert p.api('/runtimes')['active_nginx']=='nginx-system'
    for name in ['root-count','rollback-first-failure']:(qa/name).unlink(missing_ok=True)
    (qa/'flag.json').write_text('{}');os.chmod(qa/'flag.json',0o600)
    start=time.time();job=p.api('/runtimes/nginx/switch',{'release_id':'nginx-1.30.4'})['job_id'];saved['jobs'].append(job);save()
    p.wait(job,expected='failed',timeout=90)
    assert guard(job)['state']=='pending',guard(job)
    actual=nginx();assert actual['binary']=='/opt/panel/runtimes/nginx/1.30.4/sbin/nginx',actual
    timer='panel-nginx-rollback@'+job+'.timer';unit='panel-nginx-rollback@'+job+'.service'
    assert run('systemctl','is-active',timer).stdout.strip()=='active','Failed inline rollback canceled timer'
    own=pathlib.Path('/etc/systemd/system')/(unit+'.d')/'m125-nginx-qa.conf';own.parent.mkdir(exist_ok=True)
    own.write_text('[Service]\nBindReadOnlyPaths='+str(qa/'rollback-wrapper')+':/usr/bin/systemctl\n');saved['dropins'].append(str(own));run('systemctl','daemon-reload');save()
    before=protected();site=saved['site'];checks=[]
    for path,body in [('/v1/software/nginx-waf/configure',{}),('/v1/sites/'+site['id']+'/archive',{'site':site,'job_id':uuid.uuid4().hex})]:
        code,value,seconds=rootpost(path,body);assert code==409 and '尚待恢复' in value['error'] and seconds<2,(code,value,seconds)
        checks.append({'path':path,'status':code,'seconds':seconds,'message':value['error']})
    assert protected()==before
    report={'job':job,'start_time':start,'initial_guard':guard(job),'target_actual_process':actual,'timer_retained':True,'guard_checks':checks,'protected_sha256':before}
    saved['faults'].append(report);save();return report
def settled(report):
    job=report['job'];unit='panel-nginx-rollback@'+job+'.service';until=time.monotonic()+180;retry=None
    while guard(job)['state']=='pending':
        props=dict(line.split('=',1) for line in run('systemctl','show',unit,'--property=ActiveState,SubState,NRestarts,Result').stdout.splitlines())
        if props.get('SubState')=='auto-restart' and (qa/'rollback-first-failure').exists():
            assert nginx()['binary']=='/opt/panel/runtimes/nginx/1.30.4/sbin/nginx'
            retry=props
        assert time.monotonic()<until,'Independent rollback did not settle';time.sleep(.3)
    assert guard(job)['state']=='rolled_back' and retry is not None,guard(job)
    actual=nginx();assert actual['binary']=='/usr/sbin/nginx' and actual['ActiveState']=='active',actual
    events=[json.loads(line) for line in (qa/'events.jsonl').read_text().splitlines()]
    failures=[v for v in events if v['role']=='rollback' and v['time']>=report['start_time']];assert len(failures)==1,failures
    report.update(final_guard=guard(job),retry_observed=retry,actual_old_process=actual,rollback_failures=failures,restored=True)
    (qa/'flag.json').unlink(missing_ok=True);save()

try:
    if mode=='prepare':
        assert p.api('/runtimes')['active_nginx']=='nginx-system'
        job=p.api('/sites',{'name':'M125 nginx '+saved['nonce'],'slug':'m125-nginx-'+saved['nonce'],'php_version_id':''})['job_id'];saved['jobs'].append(job);save();p.wait(job,timeout=90)
        sid=sql('SELECT site_id FROM jobs WHERE id=?',(job,))[0][0];saved['site']=next(v for v in p.api('/sites') if v['id']==sid);save();install_wrappers();saved['prepared']=True;save()
    elif mode=='timer':
        report=arm();settled(report)
        assert report['rollback_failures'][0]['time']-report['start_time']>=35,'Recovery was not triggered by its independent deadline'
        report['deadline_trigger_verified']=True;save()
    elif mode=='boot-defer':
        report=arm();site=saved['site'];captured=None
        # Stop Root only after its own durable receipt is genuinely published.
        # Verify the paused process does not hold the cross-process write lock.
        for trial in range(8):
            current=p.api('/sites/'+site['id']+'/settings');settings=current['settings'];settings['index_files']=['index.html','index.php']
            preview=p.api('/sites/'+site['id']+'/settings/preview',{'settings':settings,'expected_revision':current['settings_revision']})
            lib=ctypes.CDLL(None,use_errno=True);fd=lib.inotify_init1(os.O_NONBLOCK|os.O_CLOEXEC);assert fd>=0
            assert lib.inotify_add_watch(fd,b'/var/lib/panel-executor/site-apply-operations',0x80)>=0
            pid=rootpid();stopped=False
            try:
                sjob=p.api('/sites/'+site['id']+'/settings',{'settings':settings,'expected_revision':current['settings_revision'],'expected_config_sha':preview['config_sha']})['job_id'];saved['jobs'].append(sjob);save()
                until=time.monotonic()+8
                while time.monotonic()<until:
                    if not select.select([fd],[],[],.1)[0]:continue
                    data=os.read(fd,65536);pos=0
                    while pos<len(data):
                        _,_,_,length=struct.unpack_from('iIII',data,pos);name=data[pos+16:pos+16+length].split(b'\0',1)[0].decode();pos+=16+length
                        if not name.endswith('.json'):continue
                        path=pathlib.Path('/var/lib/panel-executor/site-apply-operations')/name
                        v=json.loads(path.read_text())
                        if v['job_id']!=sjob or v['state'] not in ('queued','running'):continue
                        os.kill(pid,signal.SIGSTOP);stopped=True
                        end=time.monotonic()+1
                        while 'State:\tT' not in pathlib.Path('/proc/'+str(pid)+'/status').read_text():
                            assert time.monotonic()<end;time.sleep(.001)
                        v=json.loads(path.read_text())
                        with open('/var/lib/panel-executor/nginx-switch.lock','rb') as lock:
                            try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                            except BlockingIOError:break
                        if v['state'] not in ('queued','running'):break
                        before=protected();target=nginx()
                        recovery=run('/opt/panel/current/bin/panel-executor','--recover-nginx',timeout=8)
                        assert '独立恢复单元' in recovery.stderr,recovery.stderr
                        assert guard(report['job'])['state']=='pending' and protected()==before
                        assert nginx()['MainPID']==target['MainPID'] and nginx()['binary']==target['binary']
                        captured={'site_job':sjob,'site_attempt':v['id'],'site_state':v['state'],'root_stopped':True,'process_lock_free':True,'recover_exit':recovery.returncode,'recover_diagnostic':recovery.stderr,'guard_kept':True,'files_kept':True,'target_process_kept':True};break
                    if captured or stopped:break
            finally:
                if stopped:os.kill(pid,signal.SIGCONT)
                os.close(fd)
            p.wait(sjob,expected='failed',timeout=90)
            if captured:break
        assert captured,'Did not capture a genuine unpublished-site mutation window; no boot-defer completion claim'
        report['boot_defer']=captured;save();settled(report)
    elif mode=='switch-matrix':
        (qa/'flag.json').unlink(missing_ok=True);saved['switches']=[];save()
        for rid in ['nginx-1.30.4','nginx-1.31.5','nginx-system']:
            job=p.api('/runtimes/nginx/switch',{'release_id':rid})['job_id'];saved['jobs'].append(job);save();p.wait(job,timeout=90)
            expected='/usr/sbin/nginx' if rid=='nginx-system' else '/opt/panel/runtimes/nginx/'+rid.removeprefix('nginx-')+'/sbin/nginx'
            actual=nginx();assert actual['binary']==expected and p.api('/runtimes')['active_nginx']==rid
            sites=[v for v in p.api('/sites') if v['status']=='running'];checks=[]
            for site in sites:
                code,body=p.page(site);assert code==200
                if site['php_version_id']:assert ('实际运行 PHP '+site['php_version_id'][4:]) in body
                checks.append({'site_id':site['id'],'http':code,'php':site['php_version_id']})
            assert guard(job)['state']=='committed';saved['switches'].append({'release':rid,'job':job,'actual':actual,'sites':checks});save()
    elif mode=='cleanup':
        (qa/'flag.json').unlink(missing_ok=True)
        assert all(guard(v['job'])['state']=='rolled_back' for v in saved['faults'])
        assert p.api('/runtimes')['active_nginx']=='nginx-system'
        for report in saved['faults']:
            for suffix in ['timer','service']:run('systemctl','stop','panel-nginx-rollback@'+report['job']+'.'+suffix)
        dropin.unlink(missing_ok=True)
        for path in saved['dropins']:pathlib.Path(path).unlink(missing_ok=True)
        run('systemctl','daemon-reload');run('systemctl','restart','panel-executor');ready()
        site=saved['site'];p.wait(p.api('/sites/'+site['id'],{'confirm_domain':site['domain']},method='DELETE')['job_id'],timeout=90)
        original={r[0]:r for r in saved['before']};assert all(list(r)==original[r[0]] for r in rows() if r[0] in original)
        shutil.rmtree(qa);assert not qa.exists() and not dropin.exists()
        saved.update(cleaned=True,original_sites_unchanged=True,host_systemctl_unchanged=True,sqlite_integrity=sql('PRAGMA integrity_check')[0][0]);save()
    else:raise SystemExit('Expected prepare/timer/boot-defer/switch-matrix/cleanup')
except BaseException:
    save();traceback.print_exc();raise
print(json.dumps({'mode':mode,'release':saved['release'],'prepared':saved.get('prepared'),'faults':len(saved['faults']),'switches':len(saved.get('switches',[])),'cleaned':saved.get('cleaned')},ensure_ascii=False),flush=True)
