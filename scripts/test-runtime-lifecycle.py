"""Real Linux lifecycle acceptance; only the unbound Nginx 1.31.5 program is retired."""
from panel_client import PanelClient,ROOT
import json,time,uuid,os
p=PanelClient();release='nginx-1.31.5';prefix='/opt/panel/runtimes/nginx/1.31.5';archive='/opt/panel/runtimes/.retired/'+release
report={'release':release,'checks':[]}
snapshot_script=os.environ.get('PANEL_SNAPSHOT_SCRIPT','/workspace/scripts/snapshot-runtime-state.py')
report_path=ROOT/os.environ.get('PANEL_RUNTIME_LIFECYCLE_REPORT','.local/runtime-lifecycle-acceptance.json')
def lifecycle(action,expected='succeeded'):
 j=p.api('/runtimes/'+release+'/lifecycle/'+action,{'confirm_version':release})['job_id'];p.wait(j,expected,180);return j
def root_call(release,action):
 result=p.vm('sudo','curl','-sS','--unix-socket','/run/panel-executor/control.sock','-H','Content-Type: application/json','-d',json.dumps({'job_id':uuid.uuid4().hex,'release_id':release,'action':action}),'http://executor/v1/runtimes/lifecycle')
 return json.loads(result.stdout)
def state():return json.loads(p.vm('sudo','python3',snapshot_script).stdout)
try:
 inventory=p.api('/runtimes');assert inventory['active_nginx']=='nginx-1.30.4'
 refs=p.api('/runtimes/'+release+'/references');assert not refs['referenced'],refs
 for bound in ['php-8.4.25','mysql-8.4.11','nginx-1.30.4']:
  refs=p.api('/runtimes/'+bound+'/references');assert refs['referenced']
  try:p.api('/runtimes/'+bound+'/lifecycle/retire',{'confirm_version':bound});raise AssertionError('bound version accepted')
  except RuntimeError:pass
  actual=root_call(bound,'retire');assert actual.get('error') and actual['status']=='unchanged',actual
 report['checks'].append('API and root executor independently refuse bound PHP, selected Nginx, and MySQL manifests')
 before=state();original=p.vm('sudo','sha256sum',prefix+'/sbin/nginx').stdout.split()[0]
 # Exercise real contention with the same startup/shared lock used by the service wrappers.
 p.vm('sudo','systemd-run','--unit=panel-acceptance-lifecycle-lock','--property=RuntimeMaxSec=30','/usr/bin/flock','-s','/var/lib/panel-executor/runtime-lifecycle.lock','/usr/bin/sleep','25')
 time.sleep(.5)
 busy_job=lifecycle('retire','failed');p.vm('sudo','systemctl','stop','panel-acceptance-lifecycle-lock')
 p.api('/jobs/'+busy_job+'/retry',{});p.wait(busy_job)
 assert p.vm('sudo','test','-e',prefix,check=False).returncode!=0
 assert p.vm('sudo','test','-f',archive+'/program/sbin/nginx').returncode==0
 assert release in [x['id'] for x in p.api('/runtimes')['retired']]
 assert release not in [x['id'] for x in p.api('/runtimes')['installed']]
 report['checks'].append('real startup lock refuses retirement; retry atomically moves only the unbound program into the private copy')
 # Corrupt only this acceptance-created copy, then restore the exact original bytes for recovery.
 p.vm('sudo','python3','-c',"from pathlib import Path;p=Path('"+archive+"/program/sbin/nginx');b=p.read_bytes();Path('"+archive+"/acceptance-binary.backup').write_bytes(b);p.write_bytes(b+b'acceptance-corruption')")
 lifecycle('restore','failed')
 assert p.vm('sudo','test','-e',prefix,check=False).returncode!=0
 p.vm('sudo','python3','-c',"from pathlib import Path;b=Path('"+archive+"/acceptance-binary.backup');Path('"+archive+"/program/sbin/nginx').write_bytes(b.read_bytes());b.unlink()")
 lifecycle('restore')
 assert p.vm('sudo','sha256sum',prefix+'/sbin/nginx').stdout.split()[0]==original
 assert 'nginx/1.31.5' in p.vm('sudo',prefix+'/sbin/nginx','-v').stderr
 report['checks'].append('tampered binary fails full copy verification; exact repaired copy restores and actual Nginx version passes')
 # A fresh same-version installation can coexist with the older private copy.
 lifecycle('retire')
 install=p.api('/runtimes/install',{'release_id':release})['job_id'];p.wait(install,timeout=1200)
 fresh=p.vm('sudo','sha256sum',prefix+'/sbin/nginx').stdout.split()[0]
 # Restore must not overwrite an installed prefix, including a root caller.
 collision=root_call(release,'restore');assert collision.get('error') and collision['status']=='unchanged',collision
 lifecycle('purge')
 assert p.vm('sudo','test','-e',archive,check=False).returncode!=0
 assert p.vm('sudo','sha256sum',prefix+'/sbin/nginx').stdout.split()[0]==fresh
 report['checks'].append('fresh same-version install survives permanent purge of the old copy; existing prefix cannot be overwritten')
 after=state()
 for key in before:
  if key=='runtime_jobs':continue
  assert before[key]==after[key],key
 report['checks'].append('all site files, ownership, configs, PHP bindings, MySQL data/checksums, users and service states match before/after')
 inventory=p.api('/runtimes');assert inventory['active_nginx']=='nginx-1.30.4' and not inventory['retired']
 report['installed']=[x['id'] for x in inventory['installed']];report['active_nginx']=inventory['active_nginx'];report['before']=before;report['after']=after
 report_path.write_text(json.dumps(report,ensure_ascii=False,indent=2));print('PASS runtime lifecycle, busy retry, checksum rejection, restoration and isolated permanent purge',flush=True)
finally:
 p.vm('sudo','systemctl','stop','panel-acceptance-lifecycle-lock',check=False)
 p.close()
