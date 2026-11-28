#!/usr/bin/env python3
"""Preserve managed systemd files and service intent during release updates."""
import argparse,base64,hashlib,json,os,pathlib,re,stat,subprocess,sys,tempfile,time

LIMIT=256*1024

def ordinary(path,root,uid=0,directory=False):
    path=pathlib.Path(path);root=pathlib.Path(root)
    path.relative_to(root)
    for parent in [root,*reversed(path.parents)]:
        if parent==root or root in parent.parents:
            st=parent.lstat()
            if not stat.S_ISDIR(st.st_mode) or st.st_uid!=uid or st.st_mode&0o022:
                raise ValueError(f'unsafe managed parent: {parent}')
    st=path.lstat()
    if (not (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode)) or st.st_uid!=uid or st.st_mode&0o022 or (not directory and (st.st_nlink!=1 or st.st_size>LIMIT))):
        raise ValueError(f'unsafe managed path: {path}')
    return st

def read_optional(path,root,uid=0):
    try: st=ordinary(path,root,uid)
    except FileNotFoundError:return None
    return {'content':base64.b64encode(path.read_bytes()).decode(),'mode':stat.S_IMODE(st.st_mode)}

def rendered(path):
    return path.read_bytes().replace(b'/opt/panel/bin/',b'/opt/panel/current/bin/').replace(b'/opt/panel/web',b'/opt/panel/current/web').replace(b'development ',b'')

def command(*args):
    return subprocess.run(['/usr/bin/systemctl',*args],capture_output=True,text=True)

def nginx_intent(runner=command):
    enabled=runner('is-enabled','nginx.service').stdout.strip()
    active=runner('show','nginx.service','--property=ActiveState','--value').stdout.strip()
    if enabled not in ('enabled','disabled') or active not in ('active','inactive'):
        raise ValueError('website Nginx must have a stable active/inactive and enabled/disabled state')
    return {'enabled':enabled,'active':active}

def parse_nginx_intent(value):
    parts=value.split('|')
    if len(parts)!=2 or parts[0] not in ('active','inactive') or parts[1] not in ('enabled','disabled'):
        raise ValueError('invalid original website intent')
    return {'active':parts[0],'enabled':parts[1]}

def settled_original_oneshot(root,previous,name,before,uid,runner):
    """Observe a pinned periodic oneshot finishing; never stop it for an update."""
    units=root/'etc/systemd/system';old=previous/'systemd'/name
    if before is None or not old.exists() or re.findall(rb'^Type=(\S+)\s*$',rendered(old),re.M)!=[b'oneshot']:
        raise ValueError(f'unstable or custom managed service state: {name}')
    # Only an existing paired timer from the same verified release admits this
    # wait. A new, foreign or unpaired service keeps the original refusal.
    paired={}
    for timer in (previous/'systemd').glob('*.timer'):
        targets=re.findall(rb'^Unit=(\S+)\s*$',rendered(timer),re.M)
        if targets==[name.encode()] or not targets and timer.stem+'.service'==name:
            image=read_optional(units/timer.name,root,uid)
            if image is None or base64.b64decode(image['content'])!=rendered(timer):
                raise ValueError(f'custom paired timer blocks update: {timer.name}')
            paired[timer.name]=image
    if not paired:raise ValueError(f'unpaired activating managed service: {name}')
    remain=b'RemainAfterExit=yes' in rendered(old).splitlines()
    settled='active' if remain else 'inactive';deadline=time.monotonic()+15
    fields=('LoadState','Type','FragmentPath','DropInPaths','Transient','RemainAfterExit','ActiveState','MainPID','ControlPID','Job')
    announced=False
    while True:
        if read_optional(units/name,root,uid)!=before or any(read_optional(units/n,root,uid)!=image for n,image in paired.items()):
            raise ValueError(f'managed service or paired timer changed while waiting: {name}')
        args=('show',name,'--property='+','.join(fields))
        # Status reads must not inherit systemctl's unbounded manager wait.
        try:
            result=subprocess.run(['/usr/bin/systemctl',*args],capture_output=True,text=True,timeout=3) if runner is command else runner(*args)
        except subprocess.TimeoutExpired as error:
            raise ValueError(f'original managed oneshot status unavailable; update not started: {name}') from error
        props={}
        for line in result.stdout.splitlines():
            k,sep,v=line.partition('=')
            if not sep or k not in fields or k in props:raise ValueError(f'cannot inspect original oneshot: {name}')
            props[k]=v
        expected={'LoadState':'loaded','Type':'oneshot','FragmentPath':str(units/name),'DropInPaths':'','Transient':'no','RemainAfterExit':'yes' if remain else 'no'}
        if result.returncode or set(props)!=set(fields) or any(props[k]!=v for k,v in expected.items()) or any(not re.fullmatch(r'0|[1-9][0-9]*',props[k]) for k in ('MainPID','ControlPID')):
            raise ValueError(f'original managed oneshot identity changed: {name}')
        active=props['ActiveState']
        if active==settled and props['MainPID']==props['ControlPID']=='0' and not props['Job']:
            if read_optional(units/name,root,uid)!=before or any(read_optional(units/n,root,uid)!=image for n,image in paired.items()):
                raise ValueError(f'managed service or paired timer changed while waiting: {name}')
            return active
        if active not in ('activating',settled):raise ValueError(f'original managed oneshot did not finish safely: {name}')
        if time.monotonic()>=deadline:raise ValueError(f'original managed oneshot still running; update not started: {name}')
        if not announced:
            print(f'waiting for original managed oneshot without stopping it: {name}',file=sys.stderr,flush=True);announced=True
        time.sleep(.1)

def bounded_properties(name,fields,runner=command):
    args=('show',name,'--property='+','.join(fields))
    try:
        result=subprocess.run(['/usr/bin/systemctl',*args],capture_output=True,text=True,timeout=3) if runner is command else runner(*args)
    except subprocess.TimeoutExpired as error:
        raise ValueError(f'original failed oneshot status unavailable: {name}') from error
    props={}
    for line in result.stdout.splitlines():
        k,sep,v=line.partition('=')
        if not sep or k not in fields or k in props:raise ValueError(f'incomplete failed oneshot observation: {name}')
        props[k]=v
    if result.returncode or set(props)!=set(fields):raise ValueError(f'incomplete failed oneshot observation: {name}')
    return props

FAILED_ONESHOT_FIELDS=('LoadState','Type','FragmentPath','DropInPaths','Transient','RemainAfterExit','ActiveState','MainPID','ControlPID','Job','ControlGroup','Result','ExecMainCode','ExecMainStatus','InvocationID','ExecMainExitTimestampMonotonic')

def failed_original_oneshot(root,previous,candidate,name,before,uid,runner):
    """Capture a completed failure, without clearing it or replaying its command.

    A failed periodic oneshot is quiescent intent plus original failure evidence.
    It must never become a successful run or permission to restart the service.
    """
    units=root/'etc/systemd/system';old=previous/'systemd'/name;new=candidate/'systemd'/name
    if before is None or not old.exists() or not new.exists():raise ValueError(f'unverified failed oneshot: {name}')
    images=[rendered(old),rendered(new)]
    if any(re.findall(rb'^Type=(\S+)\s*$',image,re.M)!=[b'oneshot'] or b'RemainAfterExit=yes' in image.splitlines() for image in images):
        raise ValueError(f'failed non-periodic service blocks update: {name}')
    paired={}
    for timer in (previous/'systemd').glob('*.timer'):
        image=rendered(timer);targets=re.findall(rb'^Unit=(\S+)\s*$',image,re.M)
        if targets==[name.encode()] or not targets and timer.stem+'.service'==name:
            actual=read_optional(units/timer.name,root,uid)
            if actual is None or base64.b64decode(actual['content'])!=image:raise ValueError(f'custom paired timer blocks update: {timer.name}')
            paired[timer.name]=hashlib.sha256(image).hexdigest()
    if not paired:raise ValueError(f'unpaired failed service blocks update: {name}')
    props=completed_oneshot_failure(name,units/name,runner)
    if read_optional(units/name,root,uid)!=before or base64.b64decode(before['content'])!=images[0]:raise ValueError(f'failed service image changed while observing: {name}')
    if any(read_optional(units/n,root,uid) is None or hashlib.sha256(base64.b64decode(read_optional(units/n,root,uid)['content'])).hexdigest()!=h for n,h in paired.items()):raise ValueError(f'paired timer changed while observing failed service: {name}')
    print(f'preserving original failed periodic oneshot evidence without reset or replay: {name}',file=sys.stderr,flush=True)
    return {'format':1,'service_sha256':hashlib.sha256(images[0]).hexdigest(),'paired_timers':paired,'fragment_path':props['FragmentPath'],'result':props['Result'],'exec_main_code':int(props['ExecMainCode']),'exec_main_status':int(props['ExecMainStatus']),'invocation_id':props['InvocationID'],'exit_monotonic':int(props['ExecMainExitTimestampMonotonic'])}

def completed_oneshot_failure(name,fragment,runner):
    props=bounded_properties(name,FAILED_ONESHOT_FIELDS,runner)
    check_completed_oneshot_failure(name,fragment,props)
    return props

def check_completed_oneshot_failure(name,fragment,props):
    expected={'LoadState':'loaded','Type':'oneshot','FragmentPath':str(fragment),'DropInPaths':'','Transient':'no','RemainAfterExit':'no','ActiveState':'failed','MainPID':'0','ControlPID':'0','Job':'','ControlGroup':'','Result':'exit-code','ExecMainCode':'1'}
    if any(props[k]!=v for k,v in expected.items()) or not re.fullmatch(r'[1-9][0-9]*',props['ExecMainStatus']) or not 1<=int(props['ExecMainStatus'])<=255 or not re.fullmatch(r'[0-9a-f]{32}',props['InvocationID']) or not re.fullmatch(r'[1-9][0-9]*',props['ExecMainExitTimestampMonotonic']):
        raise ValueError(f'failed oneshot is not a verified completed exit: {name}')

def validate_original_failure(data,name,state):
    failure=state.get('observed_failure')
    if failure is None:return
    fields={'format','service_sha256','paired_timers','fragment_path','result','exec_main_code','exec_main_status','invocation_id','exit_monotonic'}
    if not isinstance(failure,dict) or set(failure)!=fields or type(failure['format']) is not int or failure['format']!=1 or state['active']!='inactive' or not name.endswith('.service') or '@' in name:raise ValueError('invalid original failed oneshot evidence')
    old=data['files'][name]['previous'];image=base64.b64decode(old['content'],validate=True) if old is not None else b''
    if re.findall(rb'^Type=(\S+)\s*$',image,re.M)!=[b'oneshot'] or b'RemainAfterExit=yes' in image.splitlines() or hashlib.sha256(image).hexdigest()!=failure['service_sha256']:raise ValueError('original failed oneshot image binding changed')
    if failure['result']!='exit-code' or type(failure['exec_main_code']) is not int or failure['exec_main_code']!=1 or type(failure['exec_main_status']) is not int or not 1<=failure['exec_main_status']<=255 or type(failure['exit_monotonic']) is not int or failure['exit_monotonic']<=0 or not isinstance(failure['invocation_id'],str) or re.fullmatch(r'[0-9a-f]{32}',failure['invocation_id']) is None:raise ValueError('invalid original failure outcome')
    if not isinstance(failure['fragment_path'],str) or not failure['fragment_path'].endswith('/etc/systemd/system/'+name) or not pathlib.Path(failure['fragment_path']).is_absolute():raise ValueError('invalid original failure fragment')
    paired=failure['paired_timers']
    if not isinstance(paired,dict) or not paired:raise ValueError('missing original failed oneshot timer')
    for timer,h in paired.items():
        item=data['files'].get(timer)
        if not timer.endswith('.timer') or item is None or item['previous'] is None:raise ValueError('missing original failed oneshot timer image')
        body=base64.b64decode(item['previous']['content'],validate=True);targets=re.findall(rb'^Unit=(\S+)\s*$',body,re.M)
        if not (targets==[name.encode()] or not targets and timer[:-6]+'.service'==name) or hashlib.sha256(body).hexdigest()!=h:raise ValueError('original failed oneshot timer binding changed')

def observe_failed_oneshot_quiescent(name,state,runner=command):
    """Natural retry/rollback may leave inactive or the original failed state.

    Do not stop/reset/restart this leaf. Timers are restored separately, after
    the writer services and their quiescent intent have been verified.
    """
    deadline=time.monotonic()+15
    while True:
        p=bounded_properties(name,FAILED_ONESHOT_FIELDS,runner)
        expected={'LoadState':'loaded','Type':'oneshot','FragmentPath':state['observed_failure']['fragment_path'],'DropInPaths':'','Transient':'no','RemainAfterExit':'no'}
        if any(p[k]!=v for k,v in expected.items()):raise ValueError(f'original failed oneshot identity changed during recovery: {name}')
        if p['ActiveState'] in ('inactive','failed') and p['MainPID']==p['ControlPID']=='0' and p['Job']==p['ControlGroup']=='':
            success=p['Result']=='success' and p['ExecMainStatus']=='0'
            failure=p['Result']=='exit-code' and p['ExecMainCode']=='1' and re.fullmatch(r'[1-9][0-9]*',p['ExecMainStatus']) and 1<=int(p['ExecMainStatus'])<=255
            if (p['ActiveState']=='inactive' and success) or failure:return p['ActiveState']
            raise ValueError(f'original failed oneshot has unknown outcome: {name}')
        if p['ActiveState']!='activating' or time.monotonic()>=deadline:raise ValueError(f'original failed oneshot not quiescent: {name}')
        time.sleep(.1)

def capture(root,previous,candidate,uid=0,runner=command,website_intent=None):
    units=root/'etc/systemd/system';names={x.name for source in (previous,candidate) for x in (source/'systemd').iterdir() if x.suffix in ('.service','.timer')}
    files={};states={}
    for name in sorted(names):
        if not re.fullmatch(r'panel(?:-[a-z0-9@-]+)?\.(service|timer)',name):raise ValueError('invalid managed unit name')
        old=previous/'systemd'/name;new=candidate/'systemd'/name
        before=read_optional(units/name,root,uid)
        if old.exists():
            if before is None or base64.b64decode(before['content'])!=rendered(old):raise ValueError(f'custom or missing managed unit blocks update: {name}')
        elif before is not None:raise ValueError(f'foreign unit blocks update: {name}')
        files[name]={'previous':before,'candidate':base64.b64encode(rendered(new)).decode() if new.exists() else None}
        if '@' not in name:
            enabled=runner('is-enabled',name).stdout.strip();active=runner('show',name,'--property=ActiveState','--value').stdout.strip();observed_failure=None
            if active=='activating' and name.endswith('.service'):
                active=settled_original_oneshot(root,previous,name,before,uid,runner)
                # Enablement is an independent operator choice, not a default
                # inferred from a timer firing during the read-only wait.
                enabled=runner('is-enabled',name).stdout.strip()
            if active=='failed' and name.endswith('.service'):
                observed_failure=failed_original_oneshot(root,previous,candidate,name,before,uid,runner);active='inactive'
            if enabled in ('','not-found'):
                # Debian 12 emits an empty stdout and a nonzero exit status for
                # a missing unit. Prove absence; never mistake an inspection
                # failure or a foreign loaded service for a new panel unit.
                absent=before is None and not old.exists() and runner('show',name,'--property=LoadState','--value').stdout.strip()=='not-found'
                # A timer has no tracked process properties. Only a service
                # must additionally prove both its main/control PIDs are zero.
                stopped=active=='inactive' and (name.endswith('.timer') or all(runner('show',name,'--property='+p,'--value').stdout.strip()=='0' for p in ('MainPID','ControlPID')))
                if not absent or not stopped:raise ValueError(f'cannot prove new managed service absent: {name}')
                enabled='not-found'
            if enabled not in ('enabled','disabled','static','indirect','not-found') or active not in ('active','inactive',''):
                raise ValueError(f'unstable or custom managed service state: {name}')
            states[name]={'enabled':enabled,'active':active or 'inactive'}
            if observed_failure is not None:states[name]['observed_failure']=observed_failure
    return {'format':2,'previous_release':str(previous),'candidate_units_sha256':hashlib.sha256(json.dumps({k:v['candidate'] for k,v in files.items()},sort_keys=True).encode()).hexdigest(),'files':files,'states':states,'external_states':{'nginx.service':website_intent or nginx_intent(runner)}}

def save(snapshot,data,root,uid=0):
    if snapshot.exists() or snapshot.is_symlink():
        ordinary(snapshot,root,uid)
        if json.loads(snapshot.read_text())!=data:raise ValueError('managed unit snapshot conflict; preserve prior backup')
        return
    snapshot.parent.mkdir(mode=0o700,parents=True,exist_ok=True);ordinary(snapshot.parent,root,uid,True)
    raw=json.dumps(data,sort_keys=True,indent=2).encode()
    fd=os.open(snapshot,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())

def load(snapshot,root,uid=0):
    ordinary(snapshot,root,uid);data=json.loads(snapshot.read_text())
    if data.get('format') not in (1,2) or not isinstance(data.get('files'),dict):raise ValueError('invalid managed unit backup')
    if data['format']==2 and set(data.get('external_states',{}))!={'nginx.service'}:raise ValueError('website intent missing from update backup')
    if data['format']==1 and 'external_states' in data:raise ValueError('legacy update backup cannot contain website intent')
    for name in data['files']:
        if not re.fullmatch(r'panel(?:-[a-z0-9@-]+)?\.(service|timer)',name):raise ValueError('invalid managed unit backup name')
    all_states(data)
    return data

def validate_restore(root,data,uid=0):
    units=root/'etc/systemd/system'
    # Inspect every target before restoring any file. External edits stay intact.
    for name,item in data['files'].items():
        current=read_optional(units/name,root,uid)
        allowed=[None,item['previous']]
        if item['candidate'] is not None:allowed.append({'content':item['candidate'],'mode':0o644})
        if current not in allowed:raise ValueError(f'managed unit changed after update: {name}; preserve for review')
def restore(root,data,uid=0):
    validate_restore(root,data,uid)
    units=root/'etc/systemd/system'
    for name,item in data['files'].items():
        path=units/name;old=item['previous']
        if old is None:
            if path.exists():path.unlink()
        else:
            fd,temp=tempfile.mkstemp(prefix='.panel-restore-',dir=units)
            try:
                with os.fdopen(fd,'wb') as f:f.write(base64.b64decode(old['content'],validate=True));f.flush();os.fsync(f.fileno());os.fchmod(f.fileno(),old['mode'])
                os.replace(temp,path)
            finally:
                if os.path.exists(temp):os.unlink(temp)
    fd=os.open(units,os.O_RDONLY|os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

def all_states(data):
    external=data.get('external_states',{})
    if set(external)-{'nginx.service'}:raise ValueError('unrecognized external service intent')
    if 'nginx.service' in external:parse_nginx_intent(external['nginx.service']['active']+'|'+external['nginx.service']['enabled'])
    for name,state in data['states'].items():
        if name not in data['files'] or state['active'] not in ('active','inactive') or state['enabled'] not in ('enabled','disabled','static','indirect','not-found'):
            raise ValueError('invalid managed service intent')
        validate_original_failure(data,name,state)
    return {**data['states'],**external}

def checked(runner,*args):
    r=runner(*args)
    if r.returncode:raise ValueError(f'managed service recovery failed: {args[0]} {args[-1]}: {r.stderr.strip()}')

def existed(data,name):
    return name not in data['files'] or data['files'][name]['previous'] is not None

def restore_enablement(data,runner=command,allow_new_gateway=False,*,quiescent_failures=()):
    states=all_states(data)
    for name,state in states.items():
        if not existed(data,name) or (allow_new_gateway and name in ('panel-gateway.service','panel-gateway-recovery.service')):continue
        if state.get('observed_failure') is not None or name in quiescent_failures:
            if runner('is-enabled',name).stdout.strip()!=state['enabled']:raise ValueError(f'original failed oneshot enablement changed: {name}')
            continue
        checked(runner,'enable' if state['enabled']=='enabled' else 'disable',name)
        if runner('is-enabled',name).stdout.strip()!=state['enabled']:
            raise ValueError(f'managed autostart intent not restored: {name}')

def apply_website_intent(data,runner=command):
    states=all_states(data)
    if 'nginx.service' not in states:raise ValueError('original website intent missing; inspect update backup')
    state=states['nginx.service']
    checked(runner,'enable' if state['enabled']=='enabled' else 'disable','nginx.service')
    checked(runner,'restart' if state['active']=='active' else 'stop','nginx.service')
    if runner('show','nginx.service','--property=ActiveState','--value').stdout.strip()!=state['active'] or runner('is-enabled','nginx.service').stdout.strip()!=state['enabled']:
        raise ValueError('website service intent not restored')

def observe_periodic_restore_leaf(data,name,timers,root,uid,candidate,runner):
    """Observe the verified timer leaf until it exits without interrupting it."""
    units=root/'etc/systemd/system'
    state=data['states'].get(name)
    if state is None or state['active']!='inactive' or not name.endswith('.service') or '@' in name:
        raise ValueError(f'managed service intent not restored: {name}')

    def expected_image(unit):
        entry=data['files'][unit]
        if candidate:
            encoded=entry.get('candidate')
            return {'content':encoded,'mode':0o644} if encoded is not None else None
        return entry['previous']

    def verify_images():
        old=data['files'][name]['previous']
        expected=expected_image(name)
        for image in (old,expected):
            body=base64.b64decode(image['content'],validate=True) if image is not None else b''
            if re.findall(rb'^Type=(\S+)\s*$',body,re.M)!=[b'oneshot'] or b'RemainAfterExit=yes' in body.splitlines():
                raise ValueError(f'failed non-periodic service blocks restore: {name}')
        if read_optional(units/name,root,uid)!=expected:
            raise ValueError(f'failed service image changed during restore: {name}')
        paired=[]
        for timer in timers:
            old_timer=data['files'][timer]['previous']
            if not old_timer or not timer_targets(old_timer,timer,name):
                continue
            current_timer=expected_image(timer)
            if current_timer is None or not timer_targets(current_timer,timer,name) or read_optional(units/timer,root,uid)!=current_timer:
                raise ValueError(f'failed service timer changed during restore: {timer}')
            status=bounded_properties(timer,('LoadState','FragmentPath','DropInPaths','Transient','ActiveState','Job'),runner)
            if status!={'LoadState':'loaded','FragmentPath':str(units/timer),'DropInPaths':'','Transient':'no','ActiveState':'inactive','Job':''}:
                raise ValueError(f'failed service timer is not the expected stopped timer: {timer}')
            paired.append(timer)
        if not paired:
            raise ValueError(f'unpaired failed service blocks restore: {name}')

    verify_images()
    expected={'LoadState':'loaded','Type':'oneshot','FragmentPath':str(units/name),'DropInPaths':'','Transient':'no','RemainAfterExit':'no'}
    deadline=time.monotonic()+15
    while True:
        props=bounded_properties(name,FAILED_ONESHOT_FIELDS,runner)
        if any(props[k]!=v for k,v in expected.items()):
            raise ValueError(f'failed service identity changed during restore: {name}')
        if props['ActiveState']!='activating':
            break
        if time.monotonic()>=deadline:
            raise ValueError(f'periodic service still running during restore: {name}')
        time.sleep(.1)
    if props['ActiveState']=='failed':
        check_completed_oneshot_failure(name,units/name,props)
        print(f'preserving periodic oneshot failure observed during restore: {name} invocation={props["InvocationID"]} status={props["ExecMainStatus"]}',file=sys.stderr,flush=True)
    elif props['ActiveState']!='inactive' or props['MainPID']!='0' or props['ControlPID']!='0' or props['Job'] or props['ControlGroup'] or props['Result']!='success' or props['ExecMainStatus']!='0':
        raise ValueError(f'periodic service did not finish cleanly during restore: {name}')
    verify_images()


def timer_targets(image,timer,service):
    body=base64.b64decode(image['content'],validate=True)
    targets=re.findall(rb'^Unit=(\S+)\s*$',body,re.M)
    return targets==[service.encode()] or not targets and timer[:-6]+'.service'==service


def managed_timers(data):
    return {name:state for name,state in all_states(data).items() if name.endswith('.timer') and existed(data,name)}


def quiesce_managed_timers(data,runner=command,*,root=pathlib.Path('/'),uid=0):
    timers=managed_timers(data)
    for name in timers:checked(runner,'stop',name)
    for name,state in data['states'].items():
        if not name.endswith('.service') or state['active']!='inactive' or not existed(data,name):
            continue
        if not any(timer_targets(data['files'][timer]['previous'],timer,name) for timer in timers):
            continue
        if runner('show',name,'--property=ActiveState','--value').stdout.strip() in ('activating','failed'):
            observe_periodic_restore_leaf(data,name,timers,root,uid,False,runner)


def restore_timer_activity(data,runner=command):
    for name,state in managed_timers(data).items():
        if state['active']=='active':checked(runner,'restart',name)
        actual=runner('show',name,'--property=ActiveState','--value').stdout.strip()
        enabled=runner('is-enabled',name).stdout.strip()
        if actual!=state['active'] or enabled!=state['enabled']:raise ValueError(f'managed timer intent not restored: {name}')


def restore_states(data,runner=command,*,root=pathlib.Path('/'),uid=0,candidate=False,start_timers=True):
    states=all_states(data);checked(runner,'daemon-reload')
    # A restarted timer can immediately run its inactive oneshot service. Stop
    # triggers before restoring/checking services, then restore timer intent
    # last. An inactive service is not a promise that its timer will never run.
    timers=managed_timers(data)
    for name in timers:checked(runner,'stop',name)
    quiescent_leaves=set()
    for name,state in states.items():
        if name not in timers and state['active']=='inactive' and state.get('observed_failure') is None and name in data['states'] and existed(data,name):
            if runner('show',name,'--property=ActiveState','--value').stdout.strip() in ('activating','failed'):
                observe_periodic_restore_leaf(data,name,timers,root,uid,candidate,runner)
                quiescent_leaves.add(name)
    restore_enablement(data,runner,quiescent_failures=quiescent_leaves)
    for name,state in states.items():
        if name not in timers and state['active']!='active' and existed(data,name):
            if state.get('observed_failure') is not None:
                observe_failed_oneshot_quiescent(name,state,runner)
            elif name not in quiescent_leaves:
                checked(runner,'stop',name)
    first=['panel-terminal.service','panel-terminal-root.service','panel-executor.service','panel.service']
    for name in first+[n for n in states if n not in first]:
        state=states.get(name)
        if name not in timers and state and state['active']=='active':checked(runner,'restart',name)
    for name,state in states.items():
        if name in timers or not existed(data,name):continue
        actual=runner('show',name,'--property=ActiveState','--value').stdout.strip()
        enabled=runner('is-enabled',name).stdout.strip()
        if state.get('observed_failure') is not None:
            actual=observe_failed_oneshot_quiescent(name,state,runner)
            if enabled!=state['enabled']:raise ValueError(f'managed failed oneshot enablement changed: {name}')
        elif actual=='failed' and enabled==state['enabled'] and name in data['states']:
            observe_periodic_restore_leaf(data,name,timers,root,uid,candidate,runner)
        elif actual!=state['active'] or enabled!=state['enabled']:raise ValueError(f'managed service intent not restored: {name}')
    if start_timers:restore_timer_activity(data,runner)

def mask_nginx():
    if nginx_intent()['active']!='inactive':raise ValueError('only a stopped website can be masked for package installation')
    path=pathlib.Path('/run/systemd/system/nginx.service')
    if path.exists() or path.is_symlink():raise ValueError('runtime website override already exists; preserve it')
    checked(command,'mask','--runtime','nginx.service')
    ordinary(path.parent,pathlib.Path('/'),directory=True)
    st=path.lstat()
    if not stat.S_ISLNK(st.st_mode) or st.st_uid!=0 or os.readlink(path)!='/dev/null':raise ValueError('runtime website mask not verified')
    return f'{st.st_dev}:{st.st_ino}'

def unmask_nginx(token):
    if not re.fullmatch(r'[0-9]+:[0-9]+',token):raise ValueError('invalid runtime website mask receipt')
    path=pathlib.Path('/run/systemd/system/nginx.service');ordinary(path.parent,pathlib.Path('/'),directory=True);st=path.lstat()
    if not stat.S_ISLNK(st.st_mode) or st.st_uid!=0 or os.readlink(path)!='/dev/null' or f'{st.st_dev}:{st.st_ino}'!=token:
        raise ValueError('runtime website mask changed; preserve for inspection')
    path.unlink();checked(command,'daemon-reload')

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('operation',choices=['snapshot','restore','nginx-intent','mask-nginx','unmask-nginx','website','enablement']);p.add_argument('snapshot',type=pathlib.Path,nargs='?');p.add_argument('--previous',type=pathlib.Path);p.add_argument('--candidate',type=pathlib.Path);p.add_argument('--nginx-intent');p.add_argument('--mask-token');p.add_argument('--allow-new-gateway',action='store_true');a=p.parse_args()
    if os.geteuid()!=0:p.error('managed unit operations require root')
    try:
        if a.operation=='nginx-intent':
            state=nginx_intent();print(state['active']+'|'+state['enabled']);return
        if a.operation=='mask-nginx':print(mask_nginx());return
        if a.operation=='unmask-nginx':unmask_nginx(a.mask_token or '');return
        if a.snapshot is None:p.error('operation requires a private backup path')
        if a.operation=='website':apply_website_intent(load(a.snapshot,pathlib.Path('/')));return
        if a.operation=='enablement':restore_enablement(load(a.snapshot,pathlib.Path('/')),allow_new_gateway=a.allow_new_gateway);return
        if a.operation=='snapshot':
            if a.previous is None or a.candidate is None:p.error('snapshot requires previous and candidate')
            data=capture(pathlib.Path('/'),a.previous,a.candidate,website_intent=parse_nginx_intent(a.nginx_intent) if a.nginx_intent else None);save(a.snapshot,data,pathlib.Path('/'))
        else:
            data=load(a.snapshot,pathlib.Path('/'));validate_restore(pathlib.Path('/'),data)
            # Disable and stop newly introduced units while their candidate file
            # still exists. Removing it first makes systemctl disable unreliable.
            for name,item in data['files'].items():
                if item['previous'] is None and '@' not in name and (pathlib.Path('/etc/systemd/system')/name).exists():
                    for action in ('stop','disable'):
                        r=command(action,name)
                        if r.returncode:raise ValueError(f'new managed unit cleanup failed: {name}: {r.stderr.strip()}')
            restore(pathlib.Path('/'),data);restore_states(data)
        print('managed unit '+a.operation+' verified')
    except (OSError,ValueError) as e:p.exit(1,str(e)+'\n')
if __name__=='__main__':main()
