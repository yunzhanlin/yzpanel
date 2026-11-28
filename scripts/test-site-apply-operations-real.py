#!/usr/bin/env python3
"""Persisted website apply / lost RPC / Core restart acceptance, isolated VM only.

SIGSTOP is a fault injection into the existing executor, not a simulated pass.
A systemd timer resumes it even if this harness dies. No online host is allowed.
"""
import json, os, pathlib, signal, sqlite3, subprocess, time, uuid, urllib.request
from panel_client import PanelClient

if os.environ.get('PANEL_VM_LOCAL') != '1' or os.geteuid() != 0:
    raise SystemExit('Isolated root QA VM only')
if os.uname().nodename != 'lima-panel-install-debian12':
    raise SystemExit('Expected isolated Debian12 acceptance VM')
access = pathlib.Path('/etc/panel/first-login.json')
entry = json.loads(access.read_text())['entry']
os.environ.update(PANEL_ACCESS_FILE=str(access), PANEL_BASE='http://127.0.0.1:27727/'+entry,
                  PANEL_ORIGIN='http://127.0.0.1:27727', PANEL_HTTP_TIMEOUT='10')
p = PanelClient(); nonce = uuid.uuid4().hex[:10]
def wait_ready():
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline=time.monotonic()+30
    while True:
        try:
            with opener.open(os.environ['PANEL_BASE']+'/api/ready',timeout=2) as response:
                if response.status==200:return
        except Exception:pass
        assert time.monotonic()<deadline,'Panel HTTP did not become ready after systemd start'
        time.sleep(.2)
db = '/var/lib/panel/panel.db'
def query(sql, args=()):
    with sqlite3.connect('file:'+db+'?mode=ro', uri=True) as c:
        return c.execute(sql, args).fetchall()
before = query('SELECT id,php_version_id,status,settings_json,settings_revision FROM sites ORDER BY id')
pid = int(subprocess.check_output(['systemctl','show','-p','MainPID','--value','panel-executor'],text=True).strip())
assert pid > 1 and 'panel-executor' in pathlib.Path('/proc/'+str(pid)+'/cmdline').read_text()
timer = 'panel-m119-resume-'+nonce
report = {'release': pathlib.Path('/opt/panel/current').resolve().name, 'automatic_rebind': False,
          'checks': [], 'fault': 'existing Root executor SIGSTOP for 105 seconds before ACK'}
site = None; job_id = None; paused = False
try:
    subprocess.run(['systemd-run','--quiet','--unit='+timer,'--on-active=150s',
                    '--property=Type=oneshot','/bin/kill','-CONT',str(pid)],check=True)
    os.kill(pid,signal.SIGSTOP); paused=True; start=time.monotonic()
    job_id = p.api('/sites', {'name':'M119 持久任务验收 '+nonce,'slug':'m119-'+nonce,
                              'domain':'m119-'+nonce+'.localhost','php_version_id':''})['job_id']
    deadline=time.monotonic()+15
    while True:
        found=query('SELECT site_id,state,payload FROM jobs WHERE id=?',(job_id,))
        payload=json.loads(found[0][2])
        if 'root_apply_request' in payload:break
        assert time.monotonic()<deadline,'Core request was not persisted before submission'
        time.sleep(.1)
    frozen=payload['root_apply_request']; site_id=found[0][0]
    assert frozen['job_id']==job_id and frozen['site']['id']==site_id and len(frozen['attempt_id'])==32
    # Survive a real RPC duration longer than the fixed 90s HTTP deadline.
    while time.monotonic()-start<105:
        state=query('SELECT state FROM jobs WHERE id=?',(job_id,))[0][0]
        assert state=='running',state
        time.sleep(1)
    assert query('SELECT status FROM sites WHERE id=?',(site_id,))[0][0]=='provisioning'
    report['paused_seconds']=round(time.monotonic()-start,2)
    print('105s RPC interruption retained running job and frozen attempt',flush=True)
    # Stop Core while Root is unavailable. Resume Root before starting Core,
    # because panel's actual ExecStartPre correctly requires executor health.
    old_core_pid=subprocess.check_output(['systemctl','show','-p','MainPID','--value','panel'],text=True).strip()
    subprocess.run(['systemctl','stop','panel'],check=True,timeout=15)
    assert query('SELECT state FROM jobs WHERE id=?',(job_id,))[0][0]=='running'
    os.kill(pid,signal.SIGCONT);paused=False
    subprocess.run(['systemctl','start','panel'],check=True,timeout=45)
    new_core_pid=subprocess.check_output(['systemctl','show','-p','MainPID','--value','panel'],text=True).strip()
    assert old_core_pid!=new_core_pid
    wait_ready()
    p=PanelClient();job=p.wait(job_id,timeout=60)
    site=next(v for v in p.api('/sites') if v['id']==site_id)
    assert site['status']=='running' and p.page(site)[0]==200
    saved=json.loads(query('SELECT payload FROM jobs WHERE id=?',(job_id,))[0][0])['root_apply_request']
    assert saved==frozen,'Core restart regenerated executor request'
    records=[]
    for path in pathlib.Path('/var/lib/panel-executor/site-apply-operations').glob('*.json'):
        v=json.loads(path.read_text())
        if v['job_id']==job_id:records.append(v)
    assert len(records)==1 and records[0]['id']==frozen['attempt_id'] and records[0]['state']=='succeeded'
    assert records[0]['acknowledged'],records[0]
    receipt=records[0]; configuration=pathlib.Path('/etc/panel/sites-enabled')/(site_id+'.conf')
    old_bytes=configuration.read_bytes(); old_mtime=configuration.stat().st_mtime_ns
    replay=subprocess.run(['curl','--silent','--show-error','--fail-with-body','--max-time','5',
                           '--unix-socket','/run/panel-executor/control.sock','-H','Content-Type: application/json',
                           '--data-binary','@-','http://executor/v1/site-apply-operations'],
                          input=json.dumps(frozen),text=True,capture_output=True,check=True)
    repeated=json.loads(replay.stdout)
    assert repeated['id']==receipt['id'] and repeated['state']=='succeeded'
    assert configuration.read_bytes()==old_bytes and configuration.stat().st_mtime_ns==old_mtime,'duplicate submission reran apply'
    assert query("SELECT count(*) FROM audit_logs WHERE actor='executor' AND action='create_site' AND target=?",(site_id,))[0][0]==1
    report.update(job_id=job_id, attempt_id=receipt['id'], root_records_for_job=1, exact_request_retained=True,
                  core_pid_changed=True, duplicate_kept_config_mtime=True, http=200)
    report['checks']=['real 105s lost RPC retains Core job; no fabricated failure or success',
                      'Core process stop/start observes same frozen request and one Root operation',
                      'replayed accepted request returns persisted receipt without applying config again']
    report['ok']=True
finally:
    if paused:
        os.kill(pid,signal.SIGCONT)
    subprocess.run(['systemctl','stop',timer+'.timer',timer+'.service'],check=False,capture_output=True)
    subprocess.run(['systemctl','start','panel'],check=True,timeout=45)
    wait_ready()
    if site is None and job_id is not None:
        p=PanelClient()
        try:
            p.wait(job_id,timeout=60)
            site=next(v for v in p.api('/sites') if v['id']==query('SELECT site_id FROM jobs WHERE id=?',(job_id,))[0][0])
        except Exception:pass
    if site is not None:
        p=PanelClient()
        archive=p.api('/sites/'+site['id'],{'confirm_domain':site['domain']},method='DELETE')
        p.wait(archive['job_id'],timeout=60)
        assert query('SELECT status FROM sites WHERE id=?',(site['id'],))[0][0]=='archived'
        report['test_site_archived']=True
    after=query('SELECT id,php_version_id,status,settings_json,settings_revision FROM sites ORDER BY id')
    prior_ids={v[0] for v in before}
    assert [v for v in after if v[0] in prior_ids]==before,'existing sites changed'
    report['existing_site_rows_unchanged']=True
    report['sqlite_integrity']=query('PRAGMA integrity_check')[0][0]
    assert report['sqlite_integrity']=='ok'
    report['services']=[subprocess.check_output(['systemctl','is-active',v],text=True).strip() for v in ['panel','panel-executor','nginx']]
    assert report['services']==['active']*3
    destination=pathlib.Path(os.environ.get('PANEL_SITE_APPLY_REPORT','/tmp/m119-site-apply-real.json'))
    destination.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n');os.chmod(destination,0o644)
print(json.dumps({'ok':report['ok'],'checks':report['checks'],'test_site_archived':report.get('test_site_archived')},ensure_ascii=False),flush=True)
