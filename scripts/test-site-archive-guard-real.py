#!/usr/bin/env python3
"""Archive admission during actual PHP cgroup draining; isolated Debian12 only."""
import hashlib, http.client, json, os, pathlib, pwd, socket, sqlite3, subprocess, sys, time, traceback, uuid
from panel_client import PanelClient

if os.environ.get('PANEL_VM_LOCAL') != '1' or os.geteuid() != 0 or socket.gethostname() != 'lima-panel-install-debian12':
    raise SystemExit('Isolated Debian12 root QA only')
mode = sys.argv[1]
access = pathlib.Path('/etc/panel/first-login.json')
entry = json.loads(access.read_text())['entry']
os.environ.update(PANEL_ACCESS_FILE=str(access), PANEL_BASE='http://127.0.0.1:27727/'+entry,
                  PANEL_ORIGIN='http://127.0.0.1:27727', PANEL_HTTP_TIMEOUT='10')
p = PanelClient()
state = pathlib.Path('/tmp/m124-archive-'+('old' if mode.endswith('old') else 'new')+'-state.json')

def sql(q, args=()):
    with sqlite3.connect('file:/var/lib/panel/panel.db?mode=ro', uri=True) as c:
        return c.execute(q, args).fetchall()

def rows():
    return sql('SELECT id,php_version_id,status,settings_json,settings_revision FROM sites ORDER BY id')

if mode.startswith('prepare'):
    assert not state.exists(), 'Own QA state already exists; clean or inspect it first'
    saved = {'nonce': uuid.uuid4().hex[:10], 'before': rows(), 'sites': [], 'files': [],
             'release': pathlib.Path('/opt/panel/current').resolve().name}
else:
    saved = json.loads(state.read_text())

def save():
    state.write_text(json.dumps(saved, ensure_ascii=False, indent=2))
    os.chmod(state, 0o600)

def create(label, version):
    job = p.api('/sites', {'name': 'M124 '+label+' '+saved['nonce'], 'slug': 'm124-'+label+'-'+saved['nonce'], 'php_version_id': version})['job_id']
    saved.setdefault('jobs', []).append(job); save()
    p.wait(job, timeout=90)
    sid = sql('SELECT site_id FROM jobs WHERE id=?', (job,))[0][0]
    site = next(s for s in p.api('/sites') if s['id'] == sid)
    saved['sites'].append(site); save()
    return site

def opwait(site, op):
    until = time.monotonic()+90
    while time.monotonic() < until:
        v = p.api('/sites/'+site['id']+'/php-workers/operations/'+op['id']+'/status')
        if v['state'] not in ('queued', 'running'):
            assert v['state'] == 'succeeded', v
            return v.get('worker')
        time.sleep(.2)
    raise AssertionError('Worker operation timed out')

def protected(site):
    files = [pathlib.Path('/etc/panel/sites-enabled')/(site['id']+'.conf'), pathlib.Path('/srv/panel/sites')/site['id']/'.panel-site.json']
    return {str(f): hashlib.sha256(f.read_bytes()).hexdigest() for f in files}

class RootHTTP(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(3)
        self.sock.connect('/run/panel-executor/control.sock')

try:
    if mode.startswith('prepare'):
        main = create('drain', 'php-8.4.25')
        create('archive', '')
        root = pathlib.Path('/srv/panel/sites')/main['id']/'public'
        path = root/('m124-'+saved['nonce']+'.php')
        probe = root/('m124-'+saved['nonce']+'.json')
        # The child really keeps the cgroup populated after the parent exits.
        # No fake process states, durable receipt edits, or systemctl wrapper.
        path.write_text('''<?php
pcntl_async_signals(true);pcntl_signal(SIGTERM,function(){exit(0);});
$child=pcntl_fork();if($child<0)exit(9);
if($child===0){pcntl_signal(SIGTERM,function(){$end=microtime(true)+18;while(microtime(true)<$end)usleep(100000);exit(0);});while(true)usleep(100000);}
file_put_contents(__DIR__.'/PROBE',json_encode(['pid'=>getmypid(),'child'=>$child]));
while(true)usleep(100000);
'''.replace('PROBE', probe.name))
        account = pwd.getpwnam('ps'+main['id'][:24]); os.chown(path, account.pw_uid, account.pw_gid); os.chmod(path, 0o640)
        saved['files'] = [str(path), str(probe)]; save()
        name = 'M124 drain '+saved['nonce']
        op = p.api('/sites/'+main['id']+'/php-workers', {'name':name, 'entry':path.name, 'restart_policy':'always', 'memory_mb':64, 'tasks_max':16, 'stop_seconds':40})
        saved['worker'] = {'id':op['worker_id'], 'name':name}; save()
        w = opwait(main, op); assert w['status'] == 'running' and w['pid'] > 0
        saved['prepared'] = True; save()
    elif mode.startswith('probe'):
        main, target = saved['sites']
        before = protected(target)
        job = p.api('/sites/'+main['id']+'/php', {'release_id':'php-8.2.33'})['job_id']
        saved['jobs'].append(job); saved['probe_job'] = job; save()
        until = time.monotonic()+60
        while True:
            payload = json.loads(sql('SELECT payload FROM jobs WHERE id=?', (job,))[0][0])
            attempt = payload.get('root_apply_request', {}).get('attempt_id')
            path = pathlib.Path('/var/lib/panel-executor/site-worker-transactions')/((attempt or '')+'.json')
            if attempt and path.exists():
                snap = json.loads(path.read_text())
                if snap['phase'] == 'draining': break
            assert time.monotonic() < until, 'Missed actual draining phase'
            time.sleep(.05)
        unit = 'panel-php-worker-'+saved['worker']['id']+'.service'
        props = dict(line.split('=',1) for line in subprocess.check_output(['systemctl','show',unit,'--property=ControlGroup,MainPID,ActiveState'], text=True).splitlines())
        cg = pathlib.Path('/sys/fs/cgroup')/props['ControlGroup'].lstrip('/')/'cgroup.events'
        assert 'populated 1' in cg.read_text(), props
        conn = RootHTTP('executor'); started = time.monotonic()
        # Old-version reproduction deliberately uses an invalid JobID: even
        # if the old request resumes after its client disconnects, it cannot move files.
        body = {'site':target, 'job_id':('invalid' if mode.endswith('old') else uuid.uuid4().hex)}
        try:
            conn.request('POST','/v1/sites/'+target['id']+'/archive',json.dumps(body),{'Content-Type':'application/json'})
            response = conn.getresponse(); value = json.loads(response.read())
            outcome = {'status':response.status, 'body':value}
        except TimeoutError:
            outcome = {'timeout':True}
        finally:
            conn.close()
        elapsed = time.monotonic()-started
        after = json.loads(path.read_text())
        assert after['phase'] == 'draining', 'Drain already finished during probe'
        if mode.endswith('old'):
            assert outcome.get('timeout') and elapsed >= 2.8, outcome
        else:
            assert outcome.get('status') == 409 and '共享 Web' in outcome['body']['error'] and elapsed < 2, outcome
        assert protected(target) == before
        saved['probe'] = {'attempt':attempt, 'seconds':elapsed, 'outcome':outcome, 'phase_before':'draining', 'phase_after':after['phase'],
                          'actual_process':props, 'cgroup_events':cg.read_text(), 'protected_sha256':before}
        save()
        p.wait(job, timeout=120)
        assert protected(target) == before
        assert p.page(main)[0] == 200 and '实际运行 PHP 8.2.33' in p.page(main)[1]
        saved['switch_completed'] = True; save()
    elif mode.startswith('cleanup'):
        main, target = saved['sites']
        for job in saved['jobs']: p.wait(job, timeout=150)
        w = saved.get('worker')
        if w:
            existing = p.api('/sites/'+main['id']+'/php-workers')['workers']
            if any(item['id'] == w['id'] for item in existing):
                opwait(main, p.api('/sites/'+main['id']+'/php-workers/'+w['id'], {'confirm_name':w['name']}, method='DELETE'))
        for file in saved['files']: pathlib.Path(file).unlink(missing_ok=True)
        for site in reversed(saved['sites']):
            current = next(s for s in p.api('/sites') if s['id'] == site['id'])
            if current['status'] == 'archived': continue
            if current['php_version_id']:
                p.wait(p.api('/sites/'+site['id']+'/php', {'release_id':''})['job_id'], timeout=90)
            p.wait(p.api('/sites/'+site['id'], {'confirm_domain':site['domain']}, method='DELETE')['job_id'], timeout=90)
        old = {row[0]:row for row in saved['before']}
        assert all(list(row) == old[row[0]] for row in rows() if row[0] in old)
        assert sql('PRAGMA integrity_check')[0][0] == 'ok'
        saved.update(cleaned=True, existing_sites_unchanged=True, sqlite_integrity='ok'); save()
    else:
        raise SystemExit('Expected prepare/probe/cleanup-old or -new')
except BaseException:
    save(); traceback.print_exc(); raise
print(json.dumps({'mode':mode, 'release':saved['release'], 'prepared':saved.get('prepared'), 'probe':saved.get('probe'), 'cleaned':saved.get('cleaned')}, ensure_ascii=False), flush=True)
