#!/usr/bin/env python3
"""Durable package protection and release publication for existing installations.

Unpublished trials roll back. Committed updates recover forward without losing
user writes, including the first migration from a shared control entry.
"""
import argparse
import base64
import importlib.util
import grp
import pwd
import sqlite3
import time
import urllib.request
import contextlib
import fcntl
import hashlib
import json
import os
import pathlib
import re
import stat
import subprocess
import tempfile
import uuid

LOCAL_HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}))

VERSION = re.compile(r'[0-9]+\.[0-9]+\.[0-9]+(?:[.-][a-z0-9]+)*')
LIMIT = 256 * 1024
MYSQL_RECOVERY_POLICY = '/etc/systemd/system/panel-mysql-restore-recovery-.service.d/10-namespace.conf'
MYSQL_RECOVERY_POLICY_SOURCE = 'config/mysql-restore-worker-namespace.conf'
MYSQL_RECOVERY_POLICY_BYTES = b'[Service]\nRestrictNamespaces=yes\n'
SERVICE = b'''[Unit]
Description=Recover interrupted panel package website protection
After=nginx.service
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /opt/panel/installer-recovery/website-guard.py recover
TimeoutStartSec=120s
UMask=0077
NoNewPrivileges=true
ProtectHome=true
[Install]
WantedBy=multi-user.target
'''
TIMER = b'''[Unit]
Description=Check interrupted panel package website protection
[Timer]
OnBootSec=30s
OnUnitActiveSec=30s
AccuracySec=1s
Unit=yunzhan-installer-guard.service
[Install]
WantedBy=timers.target
'''

def digest(data):
    return hashlib.sha256(data).hexdigest()

def command(*args):
    return subprocess.run(['/usr/bin/systemctl', *args], capture_output=True, text=True)

def process(pid, proc=pathlib.Path('/proc')):
    try:
        text = (proc / str(pid) / 'stat').read_text()
        values = text[text.rindex(')') + 2:].split()
        return {'pid': int(pid), 'state': values[0], 'sid': int(values[3]), 'start': int(values[19])}
    except FileNotFoundError:
        return None

class Guard:
    def __init__(self, root=pathlib.Path('/'), uid=0, runner=command, proc=pathlib.Path('/proc')):
        self.root = root.resolve(); self.uid = uid; self.runner = runner; self.proc = proc
        self.directory = self.path('/var/lib/panel-installer')
        self.record = self.directory / 'website.json'
        self.mask = self.path('/etc/systemd/system/nginx.service')
        self.lease = self.path('/opt/panel/releases/.release.lock')
        self.code = self.path('/opt/panel/installer-recovery/website-guard.py')
        self.receipt = self.code.parent / 'bootstrap.json'
        self.service = self.path('/etc/systemd/system/yunzhan-installer-guard.service')
        self.timer = self.path('/etc/systemd/system/yunzhan-installer-guard.timer')
        self.managed_code = self.code.parent / 'managed-units.py'
        self.writing = self.directory / 'writing'
        self.staging_env = self.directory / 'core-staging.env'
        self.db = self.path('/var/lib/panel/panel.db')

    def path(self, value):
        return self.root / value.lstrip('/')

    def parents(self, path):
        path.relative_to(self.root)
        for parent in [self.root, *reversed(path.parents), path]:
            if parent == self.root or self.root in parent.parents:
                s = parent.lstat()
                if not stat.S_ISDIR(s.st_mode) or s.st_uid != self.uid or s.st_mode & 0o022:
                    raise ValueError('unsafe installer parent: ' + str(parent))

    def ordinary(self, path):
        self.parents(path.parent); s = path.lstat()
        if not stat.S_ISREG(s.st_mode) or s.st_uid != self.uid or s.st_mode & 0o022 or s.st_nlink != 1 or s.st_size > LIMIT:
            raise ValueError('unsafe installer file: ' + str(path))
        return s

    def mkdir(self, path):
        self.parents(self.root)
        current = self.root
        for part in path.relative_to(self.root).parts:
            current = current / part
            if not current.exists() and not current.is_symlink():
                current.mkdir(mode=0o700)
            self.parents(current)

    def sync(self, directory):
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)

    def private_backup_root(self, family):
        if family not in ('mysql', 'sites', 'mariadb', 'recovery-exports'): raise ValueError('invalid backup family')
        # The download executor requires a Root-private backup directory.
        # Pin every ancestor and the final directory before tightening its mode;
        # never chmod through a relative link or alter backup children.
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            def checked(directory):
                s = os.fstat(directory)
                if not stat.S_ISDIR(s.st_mode) or s.st_uid != self.uid or s.st_mode & 0o022:
                    raise ValueError('unsafe private backup directory')
                return s
            checked(fd)
            for component in ('var', 'backups', 'panel', family):
                try:
                    child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                except FileNotFoundError:
                    os.mkdir(component, 0o700, dir_fd=fd)
                    child = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                try: checked(child)
                except BaseException:
                    os.close(child)
                    raise
                os.close(fd); fd = child
            mode = stat.S_IMODE(checked(fd).st_mode)
            if family == 'recovery-exports' and mode != 0o700:
                raise ValueError('existing recovery export permissions differ; not repaired')
            if mode not in (0o700, 0o750, 0o755):
                raise ValueError('unexpected private backup directory permissions')
            os.fchmod(fd, 0o700); os.fsync(fd)
            return {'original_mode': oct(mode), 'private_mode': '0o700'}
        finally: os.close(fd)

    def private_mysql_backup_root(self):
        return self.private_backup_root('mysql')

    def private_backup_roots(self):
        return {family: self.private_backup_root(family) for family in ('mysql', 'sites', 'mariadb', 'recovery-exports')}

    def atomic(self, path, data, mode=0o600, staging_parent=None, gid=None):
        self.parents(path.parent)
        if staging_parent is not None: self.parents(staging_parent)
        if path.exists() or path.is_symlink(): self.ordinary(path)
        fd, name = tempfile.mkstemp(prefix='.installer-', dir=staging_parent or path.parent)
        try:
            with os.fdopen(fd, 'wb') as f:
                f.write(data); f.flush()
                if gid is not None: os.fchown(f.fileno(),self.uid,gid)
                os.fchmod(f.fileno(), mode); os.fsync(f.fileno())
            os.replace(name, path); self.sync(path.parent)
        finally:
            if os.path.exists(name): os.unlink(name)

    @contextlib.contextmanager
    def lock(self):
        self.mkdir(self.directory); path = self.directory / 'guard.lock'
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            self.ordinary(path); fcntl.flock(fd, fcntl.LOCK_EX); yield
        finally: os.close(fd)

    def checked(self, *args):
        r = self.runner(*args)
        if r.returncode: raise ValueError('installer guard command failed: ' + args[0] + ': ' + r.stderr.strip())

    def prepare_lease(self):
        self.mkdir(self.lease.parent)
        fd = os.open(self.lease, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try: self.ordinary(self.lease)
        finally: os.close(fd)

    @contextlib.contextmanager
    def maintenance_lease(self):
        # Same fixed inode and lock order as the installed Go executor. Keep
        # every ancestor pinned; never unlink or repair a foreign lock file.
        parent = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        fd = None
        try:
            def directory(value):
                info = os.fstat(value)
                if not stat.S_ISDIR(info.st_mode) or info.st_uid != self.uid or info.st_mode & 0o022:
                    raise ValueError('unsafe control maintenance parent')
            directory(parent)
            for part in ('var', 'lib', 'panel-executor'):
                try: child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                except FileNotFoundError:
                    os.mkdir(part, 0o700, dir_fd=parent); os.fsync(parent)
                    child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                try: directory(child)
                except BaseException: os.close(child); raise
                os.close(parent); parent = child
            fd = os.open('control-maintenance.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=parent)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or info.st_uid != self.uid or info.st_nlink != 1 or info.st_size != 0:
                raise ValueError('unsafe control maintenance lease')
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            named = os.stat('control-maintenance.lock', dir_fd=parent, follow_symlinks=False)
            if info != os.fstat(fd) or (info.st_dev,info.st_ino) != (named.st_dev,named.st_ino):
                raise ValueError('control maintenance lease changed')
            os.fsync(parent)
            yield
        finally:
            if fd is not None: os.close(fd)
            os.close(parent)

    @contextlib.contextmanager
    def release_lease(self, inherited=False):
        initial = self.ordinary(self.lease)
        if initial.st_size != 0: raise ValueError('unsafe installer release lease size')
        fd = 9 if inherited else os.open(self.lease, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            a, b = os.fstat(fd), self.lease.lstat()
            if a != initial or a != b: raise ValueError('incorrect installer lease descriptor')
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
        finally:
            # An inherited descriptor shares the parent's open-file description.
            # Never explicitly unlock it here.
            if not inherited: os.close(fd)

    @contextlib.contextmanager
    def recovery_lease(self, inherited=False):
        with self.release_lease(inherited), self.maintenance_lease(): yield

    def bootstrap(self, source):
        with self.lock():
            if self.record.exists() or self.record.is_symlink(): raise ValueError('unfinished installer website guard; recover it before updating')
            if self.path('/var/lib/panel-installer/first.json').exists(): raise ValueError('unfinished first install; recover it before updating helpers')
            contents = {str(self.code): source.read_bytes(), str(self.managed_code): (source.parent / 'managed-units.py').read_bytes(), str(self.service): SERVICE, str(self.timer): TIMER}
            fresh_source = source.parent / 'fresh-install.py'
            if fresh_source.exists():
                spec = importlib.util.spec_from_file_location('installer_fresh', fresh_source)
                fresh = importlib.util.module_from_spec(spec); spec.loader.exec_module(fresh)
                contents[str(self.code.parent / 'fresh-install.py')] = fresh_source.read_bytes()
                contents[str(self.path('/etc/systemd/system/yunzhan-first-install-resume.service'))] = fresh.RESUME_SERVICE
            barriers = ('panel.service','panel-executor.service','panel-terminal.service','panel-terminal-root.service')
            for unit in barriers:
                path = self.path('/etc/systemd/system/' + unit + '.d/00-yunzhan-installer.conf')
                data = b'[Unit]\nConditionPathExists=!/var/lib/panel-installer/writing\n'
                if unit == 'panel.service': data += b'[Service]\nEnvironmentFile=-/var/lib/panel-installer/core-staging.env\n'
                contents[str(path)] = data
            if self.receipt.exists() or self.receipt.is_symlink():
                self.ordinary(self.receipt); previous = json.loads(self.receipt.read_text())
                if previous.get('format') != 1 or not set(previous.get('files', {})).issubset(contents): raise ValueError('invalid installer bootstrap receipt')
                for name, sha in previous['files'].items():
                    file = pathlib.Path(name)
                    if file.exists() or file.is_symlink():
                        self.ordinary(file)
                        if digest(file.read_bytes()) not in (sha, digest(contents[name])): raise ValueError('installer recovery bootstrap changed; preserve it')
            else:
                for name, expected in contents.items():
                    file = pathlib.Path(name)
                    if file.exists() or file.is_symlink():
                        self.ordinary(file)
                        if file.read_bytes() != expected: raise ValueError('foreign installer recovery bootstrap; preserve it')
            for name in set(contents) - set(previous.get('files', {})) if self.receipt.exists() else set(contents):
                file = pathlib.Path(name)
                if file.exists() or file.is_symlink():
                    self.ordinary(file)
                    if file.read_bytes() != contents[name]: raise ValueError('foreign installer barrier; preserve it')
            for name, data in contents.items():
                file = pathlib.Path(name); self.mkdir(file.parent); self.atomic(file, data, 0o755 if file == self.code else 0o644)
            self.atomic(self.receipt, json.dumps({'format': 1, 'files': {k: digest(v) for k, v in contents.items()}}, sort_keys=True).encode())
            self.checked('daemon-reload'); self.checked('enable', self.service.name); self.checked('enable', '--now', self.timer.name)

    def fingerprint(self):
        current = self.path('/opt/panel/current'); self.parents(current.parent); s = current.lstat()
        if not stat.S_ISLNK(s.st_mode) or s.st_uid != self.uid: raise ValueError('invalid current release link')
        target = os.readlink(current)
        prefix = str(self.path('/opt/panel/releases')) + '/'
        if not target.startswith(prefix) or not VERSION.fullmatch(target[len(prefix):]): raise ValueError('invalid current release target')
        release = pathlib.Path(target) / 'RELEASE'; marker = self.path('/etc/panel-release')
        for p in (release, marker): self.ordinary(p)
        return {'release': target, 'release_metadata': digest(release.read_bytes()), 'marker': digest(marker.read_bytes())}

    def boot(self):
        return (self.proc / 'sys/kernel/random/boot_id').read_text().strip()

    def save(self, record):
        self.atomic(self.record, json.dumps(record, sort_keys=True, indent=2).encode())

    def load(self):
        self.ordinary(self.record); r = json.loads(self.record.read_text())
        required = {'format', 'nonce', 'candidate', 'boot', 'owner', 'before', 'intent', 'mask_token', 'phase', 'state'}
        if r.get('format') == 2: required.add('update')
        if set(r) != required or r['format'] not in (1,2) or not re.fullmatch('[a-f0-9]{32}', r['nonce']) or not VERSION.fullmatch(r['candidate']): raise ValueError('invalid installer guard record')
        if r['phase'] not in ('packages', 'release-update', 'quiescing', 'writing', 'validating', 'published', 'rolling-back') or r['state'] not in ('prepared', 'masked', 'restoring'): raise ValueError('invalid installer guard phase')
        prefix = str(self.path('/opt/panel/releases')) + '/'
        if set(r['before']) != {'release','release_metadata','marker'} or not r['before']['release'].startswith(prefix) or not VERSION.fullmatch(r['before']['release'][len(prefix):]) or not all(re.fullmatch('[a-f0-9]{64}', r['before'][k]) for k in ('release_metadata','marker')): raise ValueError('invalid original release fingerprint')
        if not re.fullmatch('[a-f0-9-]{36}', r['boot']) or set(r['owner']) != {'pid','state','sid','start'} or r['owner']['pid'] != r['owner']['sid'] or r['owner']['pid'] <= 1 or r['owner']['start'] <= 0: raise ValueError('invalid installer session identity')
        if r['intent']['active'] not in ('active', 'inactive') or r['intent']['enabled'] not in ('enabled', 'disabled'): raise ValueError('invalid installer website intent')
        if r['mask_token'] is not None and not re.fullmatch('[0-9]+:[0-9]+', r['mask_token']): raise ValueError('invalid durable website mask receipt')
        if (r['intent']['active'] == 'inactive') != (r['mask_token'] is not None): raise ValueError('website mask/intent conflict')
        if r['format'] == 2: self.validate_update(r)
        return r

    def staging(self, r):
        return self.mask.parent / ('.yunzhan-installer-mask-' + r['nonce'])

    def link_token(self, path):
        self.parents(path.parent); s = path.lstat()
        if not stat.S_ISLNK(s.st_mode) or s.st_uid != self.uid or os.readlink(path) != '/dev/null': raise ValueError('website protection was replaced; preserve it')
        return str(s.st_dev) + ':' + str(s.st_ino)

    def begin(self, owner, candidate):
        with self.lock():
            if self.record.exists() or self.record.is_symlink(): raise ValueError('unfinished installer website guard')
            for path in (self.writing,self.staging_env):
                if path.exists() or path.is_symlink(): raise ValueError('orphan installer barrier; preserve for review')
            identity = process(owner, self.proc)
            if not identity or identity['pid'] != identity['sid'] or identity['state'] in ('Z','X'): raise ValueError('installer must own a dedicated process session')
            before = self.fingerprint()
            # begin precedes dependency/package changes. Waiting until
            # update-prepare would allow apt to restart SSH/Fail2ban while an
            # unconfirmed SSH transaction is still protected by its timer.
            # CLI callers hold release EX and maintenance EX; this checker is
            # deliberately read-only and does not recursively acquire them.
            self.access_update_ready(pathlib.Path(before['release']))
            if self.db.exists() or self.db.is_symlink(): self.database_update_ready()
            intent = {'active': self.runner('show', 'nginx.service', '--property=ActiveState', '--value').stdout.strip(), 'enabled': self.runner('is-enabled', 'nginx.service').stdout.strip()}
            if intent['active'] not in ('active','inactive') or intent['enabled'] not in ('enabled','disabled'): raise ValueError('website must have a stable unmasked service state')
            r = {'format':1, 'nonce':uuid.uuid4().hex, 'candidate':candidate, 'boot':self.boot(), 'owner':identity, 'before':before, 'intent':intent, 'mask_token':None, 'phase':'packages', 'state':'prepared'}
            if intent['active'] == 'inactive':
                for path in (self.mask, self.path('/run/systemd/system/nginx.service')):
                    if path.exists() or path.is_symlink(): raise ValueError('existing website override blocks durable protection')
                staged = self.staging(r); self.parents(staged.parent); staged.symlink_to('/dev/null'); self.sync(staged.parent)
                r['mask_token'] = self.link_token(staged)
            self.save(r)  # durable receipt precedes the visible service mask
            if r['mask_token']:
                staged = self.staging(r)
                os.link(staged, self.mask, follow_symlinks=False); self.sync(self.mask.parent)
                self.checked('daemon-reload'); r['state'] = 'masked'; self.save(r)
                staged.unlink(); self.sync(staged.parent)
            return intent['active'] + '|' + intent['enabled']

    def owner(self, r, pid):
        actual = process(pid, self.proc)
        if self.boot() != r['boot'] or not actual or any(actual[k] != r['owner'][k] for k in ('pid','sid','start')) or actual['state'] in ('Z','X'): raise ValueError('installer owner identity does not match')

    def session_live(self, r):
        if self.boot() != r['boot']: return False
        for path in self.proc.iterdir():
            if path.name.isdecimal():
                p = process(int(path.name), self.proc)
                if p and p['sid'] == r['owner']['sid'] and p['state'] not in ('Z','X'): return True
        return False

    def handoff(self, owner):
        with self.lock():
            r = self.load(); self.owner(r, owner); r['phase'] = 'release-update'; self.save(r)

    def restore(self, r, reason):
        # Check all owned links before removing anything; prepared/restoring
        # permit absence at explicitly journaled interruption boundaries.
        links = [p for p in (self.mask, self.staging(r)) if p.exists() or p.is_symlink()] if r['mask_token'] else []
        for path in links:
            if self.link_token(path) != r['mask_token']: raise ValueError('website protection identity changed; preserve it')
        if r['mask_token'] and not self.mask.is_symlink() and r['state'] == 'masked': raise ValueError('website protection disappeared unexpectedly')
        r['state'] = 'restoring'; self.save(r)
        for path in links: path.unlink()
        self.sync(self.mask.parent); self.checked('daemon-reload')
        self.checked('enable' if r['intent']['enabled'] == 'enabled' else 'disable', 'nginx.service')
        self.checked('stop' if r['intent']['active'] == 'inactive' else 'start', 'nginx.service')
        actual = {'active': self.runner('show', 'nginx.service', '--property=ActiveState', '--value').stdout.strip(), 'enabled': self.runner('is-enabled', 'nginx.service').stdout.strip()}
        if actual != r['intent']: raise ValueError('website protection recovery did not restore intent')
        history = self.directory / ('website-' + r['nonce'] + '.json')
        if history.exists() or history.is_symlink():
            self.ordinary(history); archived = json.loads(history.read_text()); result = archived.pop('result', None)
            if archived != r or result not in ('recovered','released','aborted'): raise ValueError('installer history conflicts; retain pending receipt')
        else:
            archived = dict(r, result=reason); self.atomic(history, json.dumps(archived, sort_keys=True, indent=2).encode())
        self.record.unlink(); self.sync(self.directory)

    def finish(self, owner, abort=False):
        with self.lock():
            if not self.record.exists() and not self.record.is_symlink(): return
            r = self.load(); self.owner(r, owner)
            if r.get('update'):
                if abort:
                    if r['phase'] == 'published': raise ValueError('candidate published; preserve current database and retry recovery')
                    self.rollback_update(r); return
                if r['phase'] != 'published': raise ValueError('candidate has not been published')
                self.check_health(r)
            if abort and self.fingerprint() != r['before']: raise ValueError('release changed before abort; full update recovery needs review')
            self.restore(r, 'aborted' if abort else 'released')

    def managed(self):
        self.ordinary(self.managed_code)
        spec = importlib.util.spec_from_file_location('installer_managed', self.managed_code)
        m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
        return m

    def remove_marker(self, path, expected):
        if path.exists() or path.is_symlink():
            self.ordinary(path)
            if path.read_bytes() != expected: raise ValueError('installer barrier changed; preserve it')
            path.unlink(); self.sync(path.parent)

    def validate_update(self, r):
        u = r.get('update')
        required = {'units','candidate','marker_before','marker_after','files','db'}
        if not isinstance(u, dict) or set(u) not in (required, required | {'shared'}):
            raise ValueError('invalid update transaction')
        if u['candidate'] != str(self.path('/opt/panel/releases/' + r['candidate'])):
            raise ValueError('incorrect candidate release path')
        m=self.managed(); m.all_states(u['units'])
        if u['units'].get('format') != 2 or u['units'].get('previous_release') != r['before']['release'] or u['units'].get('external_states') != {'nginx.service':r['intent']}:
            raise ValueError('update unit snapshot conflicts with original state')
        if any(not re.fullmatch(r'panel(?:-[a-z0-9@-]+)?\.(service|timer)',name) for name in u['units']['files']): raise ValueError('invalid update unit name')
        sha=digest(json.dumps({k:v['candidate'] for k,v in u['units']['files'].items()},sort_keys=True).encode())
        if sha != u['units'].get('candidate_units_sha256'): raise ValueError('update candidate unit receipt changed')
        expected = {'/etc/systemd/system/nginx.service.d/panel.conf'}
        if 'shared' not in u: expected.add('/etc/panel/gateway/nginx.conf')
        elif set(u['shared']) != {'main','access','gateway'}: raise ValueError('invalid shared entry snapshot')
        if self.mysql_recovery_policy_source(pathlib.Path(u['candidate'])) is not None:
            expected.add(MYSQL_RECOVERY_POLICY)
        if set(u['files']) != expected: raise ValueError('invalid managed update configuration paths')
        if MYSQL_RECOVERY_POLICY in u['files']:
            item=u['files'][MYSQL_RECOVERY_POLICY]
            canonical={'content':base64.b64encode(MYSQL_RECOVERY_POLICY_BYTES).decode(),'mode':0o644}
            if set(item)!={'previous','candidate'} or item['candidate']!=canonical or item['previous'] not in (None,canonical):
                raise ValueError('invalid recorded MySQL recovery namespace policy')
        if u['db'] is not None and (set(u['db']) != {'sha256','bytes','uid','gid','mode'} or not re.fullmatch('[a-f0-9]{64}',u['db']['sha256']) or u['db']['mode'] != 0o600):
            raise ValueError('invalid database snapshot receipt')

    def payload(self, path):
        s = self.ordinary(path)
        return {'content':base64.b64encode(path.read_bytes()).decode(),'mode':stat.S_IMODE(s.st_mode)}

    def mysql_recovery_policy_source(self, source):
        # Old releases have no policy. Absence is retained in the update journal;
        # a new package cannot adopt a policy placed by somebody else.
        path=source/MYSQL_RECOVERY_POLICY_SOURCE
        self.parents(source)
        if not path.parent.exists() and not path.parent.is_symlink(): return None
        self.parents(path.parent)
        if not path.exists() and not path.is_symlink(): return None
        info=self.ordinary(path)
        if stat.S_IMODE(info.st_mode)!=0o644 or path.read_bytes()!=MYSQL_RECOVERY_POLICY_BYTES:
            raise ValueError('invalid packaged MySQL recovery namespace policy')
        return MYSQL_RECOVERY_POLICY_BYTES

    def mysql_recovery_policy_host(self):
        path=self.path(MYSQL_RECOVERY_POLICY)
        self.parents(path.parent.parent)
        if not path.parent.exists() and not path.parent.is_symlink(): return None
        self.parents(path.parent)
        if any(p.name!=path.name for p in path.parent.iterdir()):
            raise ValueError('foreign MySQL recovery namespace drop-in; preserve it')
        if not path.exists() and not path.is_symlink(): return None
        payload=self.payload(path)
        if path.stat().st_gid!=(0 if self.uid==0 else os.getgid()):
            raise ValueError('MySQL recovery namespace policy group changed')
        return payload

    def write_mysql_recovery_policy(self, data):
        if data!=MYSQL_RECOVERY_POLICY_BYTES: raise ValueError('invalid MySQL recovery namespace policy write')
        self.mysql_recovery_policy_host()
        path=self.path(MYSQL_RECOVERY_POLICY); self.mkdir(path.parent)
        # A killed atomic writer can leave its private stage. Keep it outside
        # the drop-in directory so recovery never adopts/deletes an unknown
        # sibling, nor confuses its stage with another effective drop-in.
        self.atomic(path,data,0o644,staging_parent=path.parent.parent,gid=0 if self.uid==0 else os.getgid())

    def db_info(self, path, backup=False):
        uid = self.uid if self.root != pathlib.Path('/') or backup else pwd.getpwnam('panel').pw_uid
        self.parents(path.parent) if backup else None
        s = path.lstat()
        if not stat.S_ISREG(s.st_mode) or s.st_uid != uid or s.st_mode & 0o077 or s.st_nlink != 1:
            raise ValueError('unsafe panel database or snapshot')
        if not backup:
            self.parents(path.parent.parent)
            parent = path.parent.lstat()
            if not stat.S_ISDIR(parent.st_mode) or parent.st_uid not in (self.uid,uid) or parent.st_mode & 0o022:
                raise ValueError('unsafe panel database directory')
        h=hashlib.sha256()
        with path.open('rb') as f:
            for block in iter(lambda:f.read(1024*1024), b''): h.update(block)
        return {'sha256':h.hexdigest(),'bytes':s.st_size,'uid':s.st_uid,'gid':s.st_gid,'mode':stat.S_IMODE(s.st_mode)}

    def database_backup(self, r):
        return self.directory / ('database-' + r['nonce'] + '.db')

    def candidate_files(self, r, mixed=False):
        u = r['update']; old = r['before']['release']; candidate = u['candidate']
        verifier = pathlib.Path(candidate) / 'verify-release.sh'
        self.parents(verifier.parent); self.ordinary(verifier)
        for release in (old,candidate):
            path = pathlib.Path(release); self.parents(path)
            if self.root == pathlib.Path('/'):
                arguments = [str(verifier), str(path)]
                if release == old: arguments.append('--allow-pruned-installers')
                result = subprocess.run(arguments,capture_output=True,text=True)
                if result.returncode: raise ValueError('update release verification failed')
        current = self.path('/opt/panel/current'); self.parents(current.parent); st = current.lstat()
        if not stat.S_ISLNK(st.st_mode) or st.st_uid != self.uid or os.readlink(current) not in ((old,candidate) if mixed else (candidate,)):
            raise ValueError('current release changed during update; preserve it')
        self.ordinary(self.path('/etc/panel-release'))
        allowed = (u['marker_before'],u['marker_after']) if mixed else (u['marker_after'],)
        if base64.b64encode(self.path('/etc/panel-release').read_bytes()).decode() not in allowed:
            raise ValueError('release marker changed during update; preserve it')
        self.managed().validate_restore(self.root,u['units'],self.uid)
        for name,item in u['files'].items():
            path = self.path(name)
            actual = self.mysql_recovery_policy_host() if name==MYSQL_RECOVERY_POLICY else self.payload(path)
            permitted = [item['previous'],item['candidate']] if mixed else [item['candidate']]
            if actual not in permitted: raise ValueError('managed update configuration changed; preserve it')
        if 'shared' in u and r['phase'] != 'published':
            for key,name in (('main','/etc/nginx/nginx.conf'),('access','/etc/panel/panel-access.conf'),('gateway','/etc/panel/gateway/nginx.conf')):
                if self.managed().read_optional(self.path(name),self.root,self.uid) != u['shared'][key]:
                    raise ValueError('shared entry changed before publication; preserve it')
            if self.path('/etc/panel/gateway/mode.json').exists() or self.path('/etc/panel/gateway/mode.json').is_symlink():
                raise ValueError('shared entry migrated before publication; preserve it')

    def stop_writers(self):
        # Core is stopped first, so no new job or HTTP mutation can be admitted.
        self.checked('stop','panel.service')
        # Existing independent jobs must drain; killing them would lose their
        # durable result. Never stop website/FPM/database runtime instances.
        result = self.runner('list-units','--all','--no-legend','--plain','--state=activating,active,deactivating','panel-*.service')
        if result.returncode: raise ValueError('cannot inspect independent panel jobs')
        busy = re.compile(r'(?:panel-(?:install|docker-install|docker-job|sftp-job|compose-job|mysql-job|app-dependencies|waf-engine-build|nginx-rollback|firewall-rollback|ssh-change|ssh-rollback)@.*|panel-ssh-(?:apply|commit|rollback)-[0-9a-f]{32}|panel-mysql-rehearsal-[0-9a-f]{32}|panel-mysql-cleanup-[0-9a-f]{32}-[0-9a-f]{32}|panel-intrusion-migrate-[0-9a-f]{32}|panel-intrusion-backend-observe-[0-9a-f]{32}-[0-9a-f]{32})\.service\Z')
        if any(busy.match(line.split()[0]) for line in result.stdout.splitlines() if line.split()):
            raise ValueError('independent panel job is active; preserve original service and retry after it drains')
        self.checked('stop','panel-executor.service','panel-terminal.service','panel-terminal-root.service')
        for name in ('panel.service','panel-executor.service','panel-terminal.service','panel-terminal-root.service'):
            active=self.runner('show',name,'--property=ActiveState','--value').stdout.strip()
            if active == 'failed':
                # systemctl stop may leave a cached failed state after a failed
                # ExecStartPre. Clear it only after proving both tracked PIDs
                # are zero; a failed label alone does not prove quiescence.
                for prop in ('MainPID','ControlPID'):
                    if self.runner('show',name,'--property='+prop,'--value').stdout.strip() != '0':
                        raise ValueError('failed panel writer still has a tracked process')
                self.checked('reset-failed',name)
                active=self.runner('show',name,'--property=ActiveState','--value').stdout.strip()
            if active != 'inactive': raise ValueError('panel writer did not stop')

    def intrusion_startup_parent(self):
        # Optional app container only. Existing administrator files, masks,
        # directories and modes are left untouched; the app qualifies them
        # separately before it may publish its two fixed leaves.
        for name in ('/etc/systemd/system/fail2ban.service.d','/etc/systemd/system/.panel-intrusion-startup-trash','/etc/panel/security-apps/.startup-trash'):
            path=self.path(name)
            if path.exists() or path.is_symlink(): continue
            self.mkdir(path)

    def run_installed_security_checker(self, executor, flag):
        # The previous executor sealed new-file ownership using its primary
        # group. Give its read-only checker that same group during upgrades.
        identity = {}
        if self.root == pathlib.Path('/'):
            try:
                identity = {'group': grp.getgrnam('panel').gr_gid}
            except KeyError as exc:
                raise ValueError('installed panel group is unavailable for security recovery inspection') from exc
        return subprocess.run([str(executor), flag], capture_output=True, text=True, timeout=10, **identity)

    def intrusion_update_ready(self, previous=None):
        # The new journal is independent of the legacy security directory.
        # Inspect presence through pinned, trusted directories; never open a
        # pending leaf (which may be a FIFO/link), create a lock, or repair it.
        opened=[]; observed=[]
        def identity(s):
            return (s.st_dev,s.st_ino,s.st_uid,s.st_gid,s.st_mode,s.st_mtime_ns,s.st_ctime_ns)
        def directory(s):
            if not stat.S_ISDIR(s.st_mode) or s.st_uid!=self.uid or s.st_mode & 0o7022 or s.st_mode & 0o700!=0o700:
                raise ValueError('unsafe intrusion recovery parent; not treated as missing or repaired')
        def inspect(fd,name):
            try: s=os.stat(name,dir_fd=fd,follow_symlinks=False)
            except FileNotFoundError: s=None
            observed.append((fd,name,s)); return s
        retired=False; retired_checked=False
        def retirement_checker():
            nonlocal retired_checked
            if previous is None:
                raise ValueError('intrusion factory retirement requires compatible installed checker')
            checker=previous/'bin/panel-executor'
            self.parents(checker.parent);info=checker.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=self.uid or info.st_mode&0o022 or info.st_nlink!=1 or not info.st_mode&0o111 or not 0<info.st_size<=128*1024*1024:
                raise ValueError('unsafe installed intrusion factory retirement checker')
            try: checked=self.run_installed_security_checker(checker,'--check-intrusion-factory-retirement')
            except (subprocess.TimeoutExpired,OSError) as exc:
                raise ValueError('installed intrusion factory retirement checker could not finish') from exc
            if checked.returncode!=0:
                raise ValueError('unfinished or invalid intrusion factory retirement blocks update; recover original job first')
            retired_checked=True
        try:
            fd=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);opened.append(fd)
            root_info=os.fstat(fd);directory(root_info);history=False;complete=True
            migration=False; migration_fd=fd
            for name in ('var','lib','panel-executor','intrusion-migration-workers'):
                info=inspect(migration_fd,name)
                if info is None: break
                directory(info)
                if name=='intrusion-migration-workers' and info.st_mode & 0o077:
                    raise ValueError('unsafe private intrusion migration history')
                child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=migration_fd);opened.append(child)
                if identity(info)!=identity(os.fstat(child)):
                    raise ValueError('intrusion migration parent changed while opening')
                migration_fd=child
                if name=='panel-executor' and inspect(migration_fd,'intrusion-migration-factory') is not None:
                    raise ValueError('unfinished or unknown intrusion target configuration blocks update; retain original attempt')
                if name=='panel-executor':
                    retired_info=inspect(migration_fd,'intrusion-factory-retired')
                    if retired_info is not None:
                        directory(retired_info)
                        if retired_info.st_mode&0o077:
                            raise ValueError('unsafe private intrusion factory retirement history')
                        retired=True
                if name=='intrusion-migration-workers': migration=True
            for name in ('etc','panel','security-apps'):
                info=inspect(fd,name)
                if info is None: complete=False;break
                directory(info)
                child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd);opened.append(child)
                if identity(info)!=identity(os.fstat(child)):
                    raise ValueError('intrusion recovery parent changed while opening')
                fd=child
            if complete:
                if inspect(fd,'intrusion.pending.json') is not None:
                    raise ValueError('unfinished or unknown intrusion recovery blocks update; recover original job first')
                backend=[(label,inspect(fd,name)) for name,label in (
                    ('intrusion-backend-operations','backend recovery'),
                    ('intrusion-backend-recovery','backend observer'),
                    ('intrusion-backend-ticket-actions','ticket handoff'))]
                if inspect(fd,'intrusion-startup-files') is not None:
                    raise ValueError('unfinished or unknown intrusion startup files block update; retain original attempt')
                if inspect(fd,'intrusion-startup-current') is not None:
                    raise ValueError('unfinished or unknown intrusion startup coordinator blocks update; retain original attempt')
                if inspect(fd,'intrusion-startup-protection') is not None:
                    raise ValueError('unfinished or unknown intrusion startup native protection blocks update; retain original attempt')
                startup=[(label,inspect(fd,name)) for name,label in (
                    ('intrusion-startup-retired','startup retirement'),
                    ('intrusion-startup-archives','startup archive'),
                    ('intrusion-startup-terminals','startup terminal'),
                    ('intrusion-startup-closures','startup closure'))]
                closure_info=startup[-1][1]
                if closure_info is not None:
                    directory(closure_info)
                    if closure_info.st_mode&0o077:
                        raise ValueError('unsafe private intrusion startup closure history')
                    retired=True
                if previous is not None and any(info is not None for _,info in startup):
                    if retired:
                        retirement_checker()
                    else:
                        checker=previous/'bin/panel-executor'
                        self.parents(checker.parent)
                        info=checker.lstat()
                        if not stat.S_ISREG(info.st_mode) or info.st_uid!=self.uid or info.st_mode&0o022 or info.st_nlink!=1 or not info.st_mode&0o111 or not 0<info.st_size<=128*1024*1024:
                            raise ValueError('unsafe installed intrusion startup history checker')
                        try: checked=self.run_installed_security_checker(checker,'--check-intrusion-startup-history')
                        except (subprocess.TimeoutExpired,OSError) as exc:
                            raise ValueError('installed intrusion startup history checker could not finish') from exc
                        if checked.returncode!=0:
                            raise ValueError('unfinished or invalid intrusion startup history blocks update; recover with the installed release first')
                    history=True
                else:
                    for label,info in backend+startup:
                        if info is not None:
                            raise ValueError('unfinished or unknown intrusion '+label+' blocks update; retain original attempt')
                info=inspect(fd,'intrusion-transactions')
                if info is not None:
                    directory(info)
                    if info.st_mode & 0o077: raise ValueError('unsafe private intrusion recovery history')
                    history=True
            if retired and not retired_checked:
                retirement_checker()
                history=True
            if migration:
                if previous is None:
                    raise ValueError('intrusion migration history requires compatible installed checker')
                checker=previous/'bin/panel-executor'
                self.parents(checker.parent);info=checker.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_uid!=self.uid or info.st_mode&0o022 or info.st_nlink!=1 or not info.st_mode&0o111 or not 0<info.st_size<=128*1024*1024:
                    raise ValueError('unsafe installed intrusion migration history checker')
                try: checked=self.run_installed_security_checker(checker,'--check-intrusion-migration-history')
                except (subprocess.TimeoutExpired,OSError) as exc:
                    raise ValueError('installed intrusion migration checker could not finish') from exc
                if checked.returncode!=0:
                    raise ValueError('unfinished or invalid intrusion migration history blocks update; recover original job first')
                history=True
            if identity(root_info)!=identity(self.root.lstat()):
                raise ValueError('intrusion recovery root changed during inspection')
            for parent,name,old in observed:
                try: current=os.stat(name,dir_fd=parent,follow_symlinks=False)
                except FileNotFoundError: current=None
                if (old is None)!=(current is None) or (old is not None and identity(old)!=identity(current)):
                    raise ValueError('intrusion recovery path changed during inspection')
            return history
        finally:
            for fd in reversed(opened): os.close(fd)

    def access_update_ready(self, previous):
        intrusion_history=self.intrusion_update_ready(previous)
        self.mysql_rehearsal_update_ready(previous)
        waf_pending = self.path("/etc/panel/security-apps/waf-transactions/pending.json")
        if waf_pending.exists() or waf_pending.is_symlink():
            raise ValueError("unfinished WAF configuration blocks update; recover with installed release first")
        tuning_pending = self.path("/var/lib/panel-executor/nginx-performance/pending.json")
        if tuning_pending.exists() or tuning_pending.is_symlink():
            raise ValueError("unfinished Nginx performance configuration blocks update; recover with installed release first")
        ssh_directory=self.path('/var/lib/panel-executor/ssh-config-changes')
        if ssh_directory.exists() or ssh_directory.is_symlink():
            self.parents(ssh_directory)
            info=ssh_directory.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != self.uid or info.st_mode & 0o077:
                raise ValueError('unsafe SSH recovery directory')
            executor=previous/'bin/panel-executor'
            self.parents(executor.parent); info=executor.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != self.uid or info.st_mode & 0o022 or info.st_nlink != 1 or not info.st_mode & 0o111 or not 0 < info.st_size <= 128*1024*1024:
                raise ValueError('unsafe installed SSH recovery checker')
            try: checked=subprocess.run([str(executor),'--check-ssh-changes'],capture_output=True,text=True,timeout=10)
            except subprocess.TimeoutExpired as exc: raise ValueError('installed SSH recovery checker timed out; preserve original transaction') from exc
            if checked.returncode != 0: raise ValueError('unfinished or invalid SSH recovery blocks update; recover with the installed release first')
        security_directory=self.path('/var/lib/panel-executor/security-recovery')
        if intrusion_history and not (security_directory.exists() or security_directory.is_symlink()):
            raise ValueError('intrusion recovery history lacks original compatibility directory; preserve it')
        if security_directory.exists() or security_directory.is_symlink():
            self.parents(security_directory)
            info=security_directory.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != self.uid or info.st_mode & 0o077:
                raise ValueError('unsafe security recovery directory')
            executor=previous/'bin/panel-executor'
            self.parents(executor.parent); info=executor.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != self.uid or info.st_mode & 0o022 or info.st_nlink != 1 or not info.st_mode & 0o111 or not 0 < info.st_size <= 128*1024*1024:
                raise ValueError('unsafe installed security recovery checker')
            try: checked=self.run_installed_security_checker(executor,'--check-security-apps-recovery')
            except subprocess.TimeoutExpired as exc: raise ValueError('installed security recovery checker timed out; preserve original transaction') from exc
            if checked.returncode != 0: raise ValueError('unfinished or invalid security recovery blocks update; recover with the installed release first')
        access_operation=self.path('/var/lib/panel-executor/panel-access-operation.json')
        restore_directory=self.path('/var/lib/panel-executor/site-archive-restores')
        access_present=access_operation.exists() or access_operation.is_symlink()
        restore_present=restore_directory.exists() or restore_directory.is_symlink()
        if access_present or restore_present:
            if access_present: self.ordinary(access_operation)
            if restore_present: self.parents(restore_directory)
            executor=previous/'bin/panel-executor'
            self.parents(executor.parent); info=executor.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid != self.uid or info.st_mode & 0o022 or info.st_nlink != 1 or not info.st_mode & 0o111 or not 0 < info.st_size <= 128*1024*1024:
                raise ValueError('unsafe installed access recovery checker')
            try: checked=subprocess.run([str(executor),'--check-panel-access-recovery'],capture_output=True,text=True,timeout=10)
            except subprocess.TimeoutExpired as exc: raise ValueError('installed access recovery checker timed out; preserve pending transaction') from exc
            if checked.returncode != 0: raise ValueError('unfinished or invalid panel access recovery blocks update; access or archive restore must recover with the installed release first')

    def mysql_rehearsal_update_ready(self, previous):
        directory=self.path('/var/lib/panel-executor/mysql-rehearsals')
        if not directory.exists() and not directory.is_symlink(): return
        self.parents(directory); info=directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != self.uid or info.st_mode & 0o077:
            raise ValueError('unsafe MySQL rehearsal directory')
        # The installed version owns its journal schema and observations. Never
        # reinterpret it with candidate code or infer idle from a missing PID.
        executor=previous/'bin/panel-executor'
        self.parents(executor.parent); info=executor.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != self.uid or info.st_mode & 0o022 or info.st_nlink != 1 or not info.st_mode & 0o111 or not 0 < info.st_size <= 128*1024*1024:
            raise ValueError('unsafe installed MySQL rehearsal checker')
        try: checked=subprocess.run([str(executor),'--check-mysql-rehearsals'],capture_output=True,text=True,timeout=10)
        except subprocess.TimeoutExpired as exc: raise ValueError('MySQL rehearsal checker timed out; preserve original attempt and release') from exc
        if checked.returncode: raise ValueError('unfinished or invalid MySQL rehearsal blocks update; observe or stop original attempt with installed release')

    def mariadb_update_ready(self, release):
        if self.root != pathlib.Path('/'): return
        backup_root=self.path('/var/backups/panel/mariadb')
        if not backup_root.exists() and not backup_root.is_symlink(): return
        self.private_backup_root('mariadb')
        executor=release/'bin/panel-executor'
        self.parents(executor.parent); info=executor.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != self.uid or info.st_mode & 0o022 or info.st_nlink != 1 or not info.st_mode & 0o111 or not 0 < info.st_size <= 128*1024*1024:
            raise ValueError('unsafe candidate MariaDB recovery checker')
        try: checked=subprocess.run([str(executor),'--check-mariadb-overwrites'],capture_output=True,text=True,timeout=15)
        except subprocess.TimeoutExpired as exc: raise ValueError('MariaDB recovery check timed out; preserve the installed release') from exc
        if checked.returncode: raise ValueError('unfinished or invalid MariaDB replacement blocks update; recover with the installed release first')

    def database_update_ready(self):
        self.db_info(self.db)
        with sqlite3.connect('file:'+str(self.db)+'?mode=ro',uri=True) as db:
            tables={x[0] for x in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            # Pending upper runs can exist before any lower job/direct row.
            # Unknown states are not proof of completion. Preserve their exact
            # old release and records before packages, shutdown and snapshots.
            if 'schedule_runs' in tables and db.execute("SELECT count(*) FROM schedule_runs WHERE state IS NULL OR state NOT IN ('succeeded','failed','skipped')").fetchone()[0]:
                raise ValueError('pending or invalid schedule run blocks update; inspect the original run with the installed release first')
            for table in ('jobs','runtime_jobs','mysql_jobs','mariadb_backup_jobs','backup_collections','schedule_cleanup_jobs','schedule_direct_jobs','site_schedule_cleanup_jobs','mariadb_schedule_cleanup_jobs','acme_orders'):
                if table in tables and db.execute('SELECT count(*) FROM '+table+" WHERE state IN ('queued','running','needs_attention','processing','pending','cleanup_pending')").fetchone()[0]:
                    raise ValueError('pending panel task blocks update; resume original task first')
            if 'mysql_restore_cleanup' in tables and db.execute("SELECT count(*) FROM mysql_restore_cleanup WHERE state IS NULL OR state!='completed'").fetchone()[0]:
                raise ValueError('pending or invalid MySQL restore cleanup blocks update; retire the original administrator first')
            if 'mysql_restore_recovery_requests' in tables and db.execute("SELECT count(*) FROM mysql_restore_recovery_requests WHERE state IS NULL OR state!='completed'").fetchone()[0]:
                raise ValueError('pending or invalid MySQL restore recovery control blocks update; deliver the original decision first')
            # A terminal job is not proof that Root received Core's exact ACK.
            # Unknown or damaged ACK states must also retain the old release.
            if 'site_apply_acknowledgements' in tables and db.execute("SELECT count(*) FROM site_apply_acknowledgements WHERE state IS NULL OR state!='complete'").fetchone()[0]:
                raise ValueError('pending or invalid site acknowledgement blocks update; confirm with the installed release first')

    def access_renderer_ready(self, release):
        if self.root != pathlib.Path('/'): return
        executor=release/'bin/panel-executor'
        self.parents(executor.parent); info=executor.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != self.uid or info.st_mode & 0o022 or info.st_nlink != 1 or not info.st_mode & 0o111 or not 0 < info.st_size <= 128*1024*1024:
            raise ValueError('unsafe candidate access renderer checker')
        # The full read-only checks walk the retained website and ingress
        # transactions twice. Give the internal deadline time to report.
        try: result=subprocess.run([str(executor),'--check-panel-access-renderer'],capture_output=True,text=True,timeout=40)
        except subprocess.TimeoutExpired as exc: raise ValueError('candidate access renderer checker timed out; preserve original entry') from exc
        if result.returncode == 75: raise ValueError('candidate access renderer check exceeded its inspection deadline; preserve original entry')
        if result.returncode < 0: raise ValueError('candidate access renderer checker was interrupted; preserve original entry')
        if result.returncode: raise ValueError('unknown or uncommitted access configuration blocks update; preserve original entry')

    def preflight_update(self):
        before = self.fingerprint()
        self.access_update_ready(pathlib.Path(before['release']))
        self.database_update_ready()
        if self.fingerprint() != before:
            raise ValueError('installed release changed during preflight')

    def prepare_update(self, owner, release, units):
        with self.lock():
            r=self.load(); self.owner(r,owner)
            if r['phase'] != 'packages' or r['before'] != self.fingerprint(): raise ValueError('update preparation must precede release mutation')
            if release != self.path('/opt/panel/releases/'+r['candidate']): raise ValueError('invalid prepared candidate')
            m=self.managed(); data=m.load(units,self.root,self.uid)
            if data['previous_release'] != r['before']['release'] or data.get('external_states',{}).get('nginx.service') != r['intent']:
                raise ValueError('update snapshot does not match original state')
            previous=pathlib.Path(r['before']['release']); files={}; shared=None
            self.access_update_ready(previous)
            self.database_update_ready()
            self.mariadb_update_ready(release)
            self.access_renderer_ready(release)
            mode_path=self.path('/etc/panel/gateway/mode.json')
            targets=[('/etc/systemd/system/nginx.service.d/panel.conf','config/nginx-panel.conf',0o644)]
            if mode_path.exists() or mode_path.is_symlink():
                self.ordinary(mode_path)
                if json.loads(mode_path.read_text()) != {'format':1,'mode':'independent'}: raise ValueError('unknown gateway mode')
                targets.append(('/etc/panel/gateway/nginx.conf','config/nginx-gateway.conf',0o640))
            else:
                shared={key:m.read_optional(self.path(name),self.root,self.uid) for key,name in (('main','/etc/nginx/nginx.conf'),('access','/etc/panel/panel-access.conf'),('gateway','/etc/panel/gateway/nginx.conf'))}
                if shared['main'] is None or shared['access'] is None or base64.b64decode(shared['main']['content']).count(b'  include /etc/panel/panel-access.conf;\n') != 1:
                    raise ValueError('shared entry configuration is not managed')
                if shared['gateway'] is not None and base64.b64decode(shared['gateway']['content']) != (release/'config/nginx-gateway.conf').read_bytes():
                    raise ValueError('custom shared gateway configuration; preserve it')
                journal=self.path('/var/lib/panel-executor/panel-gateway-migration.json')
                if journal.exists() or journal.is_symlink():
                    self.ordinary(journal)
                    if json.loads(journal.read_text()).get('state') != 'rolled_back': raise ValueError('unfinished shared gateway migration')
            for target,source,mode in targets:
                path=self.path(target); old=m.rendered(previous/source) if target.startswith('/etc/systemd/') else (previous/source).read_bytes()
                if self.payload(path)['content'] != base64.b64encode(old).decode(): raise ValueError('custom update configuration blocks durable update')
                new=m.rendered(release/source) if target.startswith('/etc/systemd/') else (release/source).read_bytes()
                files[target]={'previous':self.payload(path),'candidate':{'content':base64.b64encode(new).decode(),'mode':mode}}
            namespace=self.mysql_recovery_policy_source(release)
            old_namespace=self.mysql_recovery_policy_source(previous)
            if old_namespace is not None and namespace is None:
                raise ValueError('candidate removed MySQL recovery namespace policy')
            if namespace is not None:
                actual=self.mysql_recovery_policy_host()
                expected=None if old_namespace is None else {'content':base64.b64encode(old_namespace).decode(),'mode':0o644}
                if actual!=expected: raise ValueError('foreign MySQL recovery namespace policy blocks update')
                files[MYSQL_RECOVERY_POLICY]={'previous':expected,'candidate':{'content':base64.b64encode(namespace).decode(),'mode':0o644}}
            metadata=dict(line.split('=',1) for line in (release/'RELEASE').read_text().splitlines())
            if metadata.get('PANEL_VERSION') != r['candidate'] or metadata.get('PANEL_ARCH') not in ('amd64','arm64'): raise ValueError('invalid candidate metadata')
            r.update(format=2,phase='quiescing',update={'units':data,'candidate':str(release),'marker_before':base64.b64encode(self.path('/etc/panel-release').read_bytes()).decode(),'marker_after':base64.b64encode(('version='+r['candidate']+'\narch='+metadata['PANEL_ARCH']+'\n').encode()).decode(),'files':files,'db':None})
            if shared is not None: r['update']['shared']=shared
            self.save(r)  # journal precedes barrier and writer shutdown
            self.atomic(self.writing,r['nonce'].encode()); self.atomic(self.staging_env,b'PANEL_INSTALLER_STAGING=1\n')
            # Keep release-owned timer triggers out of the unpublished window.
            # The journal retains their original state for both final paths.
            m.quiesce_managed_timers(data,self.runner,root=self.root,uid=self.uid)
            self.stop_writers()
            # Recheck with Core admission closed: no pending receipt may cross
            # a release/schema change even if it raced the initial check.
            self.access_update_ready(previous)
            self.access_renderer_ready(release)
            self.database_update_ready()
            self.mariadb_update_ready(release)
            # Checkpoint only after all Core handles are closed; snapshot no
            # longer races a request admitted just after a prior .backup.
            with sqlite3.connect('file:'+str(self.db)+'?mode=rw',uri=True) as db:
                if db.execute('PRAGMA integrity_check').fetchone()[0] != 'ok': raise ValueError('panel database is not intact')
                if db.execute('PRAGMA wal_checkpoint(TRUNCATE)').fetchone()[0] != 0: raise ValueError('panel database writer still busy')
                path=self.database_backup(r)
                if path.exists() or path.is_symlink(): raise ValueError('update database snapshot already exists')
                with sqlite3.connect(path) as out: db.backup(out)
            path.chmod(0o600)
            with path.open('rb') as f: os.fsync(f.fileno())
            self.sync(path.parent); info=self.db_info(self.db); backup=self.db_info(path,True)
            with sqlite3.connect('file:'+str(path)+'?mode=ro',uri=True) as out:
                if out.execute('PRAGMA integrity_check').fetchone()[0] != 'ok': raise ValueError('database snapshot is not intact')
            info.update(sha256=backup['sha256'],bytes=backup['bytes'])
            r['update']['db']=info; r['phase']='writing'; self.save(r)

    def replace_current(self, target, r):
        path=self.path('/opt/panel/current'); staged=path.parent/('.installer-current-'+r['nonce'])
        if staged.exists() or staged.is_symlink():
            st=staged.lstat()
            if not stat.S_ISLNK(st.st_mode) or st.st_uid != self.uid or os.readlink(staged) not in (target,r['before']['release'],r['update']['candidate']): raise ValueError('foreign staged current link')
            staged.unlink()
        staged.symlink_to(target); self.sync(staged.parent); os.replace(staged,path); self.sync(path.parent)

    def apply_update(self, owner):
        with self.lock():
            r=self.load(); self.owner(r,owner)
            if r['phase'] != 'writing': raise ValueError('update has no stopped database snapshot')
            self.candidate_files(r,True)
            for name,item in r['update']['units']['files'].items():
                path=self.path('/etc/systemd/system/'+name)
                if item['candidate'] is not None: self.atomic(path,base64.b64decode(item['candidate']),0o644)
            for name,item in r['update']['files'].items():
                if name==MYSQL_RECOVERY_POLICY: self.write_mysql_recovery_policy(base64.b64decode(item['candidate']['content']))
                else: self.atomic(self.path(name),base64.b64decode(item['candidate']['content']),item['candidate']['mode'])
            self.replace_current(r['update']['candidate'],r)
            self.atomic(self.path('/etc/panel-release'),base64.b64decode(r['update']['marker_after']),0o644)
            self.checked('daemon-reload')

    def start_units(self, r, candidate=False):
        m=self.managed(); data=json.loads(json.dumps(r['update']['units'])); data.pop('external_states',None); data['format']=1
        if candidate and 'shared' in r['update']:
            # The old installation did not own an independent gateway. Its new
            # state is verified by migration, not overwritten with old intent.
            for name in list(data['states']):
                if name.startswith('panel-gateway'): data['states'].pop(name)
        # Files are restored by rollback; this only restores the recorded fixed
        # service intent for either intact version, without touching runtimes.
        m.restore_states(data,self.runner,root=self.root,uid=self.uid,candidate=candidate,start_timers=not candidate)

    def check_health(self, r):
        self.candidate_files(r)
        if self.root != pathlib.Path('/'): return
        exe=r['update']['candidate']+'/bin/panel-executor'
        result=subprocess.run([exe,'--nginx-operation','test'],capture_output=True,text=True)
        if result.returncode: raise ValueError('candidate website configuration test failed')
        deadline=time.monotonic()+35
        while True:
            try:
                with LOCAL_HTTP.open('http://127.0.0.1:19100/api/ready', timeout=3) as response:
                    data=json.load(response)
                if data.get('status')=='ok' and data.get('executor')=='ready': break
            except (OSError,ValueError): pass
            if time.monotonic()>deadline: raise ValueError('candidate Core/executor did not become ready')
            time.sleep(.5)
        if 'shared' in r['update'] and r['phase'] != 'published': return
        result=subprocess.run(['/usr/bin/curl','-fsS','--max-time','3','--unix-socket','/run/panel-gateway/health.sock','http://localhost/health'],capture_output=True,text=True)
        if result.returncode or json.loads(result.stdout) != {'component':'panel-gateway','format':2}: raise ValueError('candidate control gateway is not ready')

    def trial_update(self, owner):
        with self.lock():
            r=self.load(); self.owner(r,owner)
            if r['phase'] != 'writing': raise ValueError('candidate trial must follow writing')
            self.candidate_files(r); r['phase']='validating'; self.save(r)
            self.remove_marker(self.writing,r['nonce'].encode())
            self.start_units(r,True); self.check_health(r)

    def publish_update(self, owner):
        with self.lock():
            r=self.load(); self.owner(r,owner)
            if r['phase'] != 'validating': raise ValueError('candidate has not been trialed')
            self.check_health(r); r['phase']='published'; self.save(r)  # no rollback beyond this durable point
            self.complete_published(r)

    def complete_published(self, r):
        self.candidate_files(r)
        self.remove_marker(self.writing,r['nonce'].encode())
        self.start_units(r,True)
        if self.root == pathlib.Path('/'):
            # Commit first: a migration may already be durable when its owner
            # dies. Never restore an older binary/database over that journal.
            # Core remains in staging until the public entry is verified.
            env=dict(os.environ)
            if self.staging_env.exists(): env['PANEL_INSTALLER_STAGING']='1'
            else: env.pop('PANEL_INSTALLER_STAGING',None)
            exe=r['update']['candidate']+'/bin/panel-executor'
            for operation in ('--recover-panel-gateway','--migrate-panel-gateway','--normalize-panel-access-renderer'):
                result=subprocess.run([exe,operation],env=env,capture_output=True,text=True)
                if result.returncode: raise ValueError('committed gateway/access update requires recovery: '+result.stderr.strip())
            if 'shared' in r['update']:
                self.checked('enable','panel-gateway.service','panel-gateway-recovery.service')
                self.checked('start','panel-gateway.service')
        name='panel-ssh-recovery.service'
        item=r['update']['units']['files'].get(name)
        if item is not None and item['previous'] is None:
            self.checked('enable',name)
        # The listener is inert without a recovery marker. New installations
        # need boot enablement, but rollback must never enable candidate units.
        name='panel-recovery-progress.service'
        item=r['update']['units']['files'].get(name)
        if item is not None and item['previous'] is None:
            self.checked('enable',name)
            if self.runner('is-enabled',name).stdout.strip()!='enabled':
                raise ValueError('new recovery progress autostart not enabled')
        self.remove_marker(self.staging_env,b'PANEL_INSTALLER_STAGING=1\n')
        self.checked('restart','panel.service'); self.check_health(r)
        self.managed().restore_timer_activity(r['update']['units'],self.runner)
        # A new recovery timer has no previous user intent. Start it only
        # after the durable publication decision; interrupted completion will
        # retry this fixed bootstrap. Existing timers keep their saved intent.
        for name in ('panel-security-recovery.timer','panel-mysql-overwrite-recovery.timer','panel-ssh-recovery.timer'):
            item=r['update']['units']['files'].get(name)
            if item is not None and item['previous'] is None:
                self.checked('enable','--now',name)

    def restore_database(self, r):
        info=r['update']['db']
        if info is None: return  # candidate has never run; keep latest old writes
        path=self.database_backup(r); actual=self.db_info(path,True)
        if any(actual[k]!=info[k] for k in ('sha256','bytes','mode')): raise ValueError('database snapshot changed; preserve it')
        self.db_info(self.db)
        for suffix in ('-wal','-shm'):
            side=pathlib.Path(str(self.db)+suffix)
            if side.exists() or side.is_symlink():
                s=side.lstat()
                if not stat.S_ISREG(s.st_mode) or s.st_uid!=info['uid'] or s.st_nlink!=1: raise ValueError('database sidecar changed; preserve it')
        fd,name=tempfile.mkstemp(prefix='.installer-db-',dir=self.db.parent)
        try:
            with os.fdopen(fd,'wb') as out,path.open('rb') as source:
                for block in iter(lambda:source.read(1024*1024),b''): out.write(block)
                os.fchown(out.fileno(),info['uid'],info['gid']); os.fchmod(out.fileno(),0o600); out.flush(); os.fsync(out.fileno())
            for suffix in ('-wal','-shm'): pathlib.Path(str(self.db)+suffix).unlink(missing_ok=True)
            os.replace(name,self.db); self.sync(self.db.parent)
        finally:
            if os.path.exists(name): os.unlink(name)

    def rollback_update(self, r):
        if r['phase']=='published': raise ValueError('published update cannot discard database writes')
        self.candidate_files(r,True)  # inspect everything before changing anything
        r['phase']='rolling-back'; self.save(r); self.atomic(self.writing,r['nonce'].encode())
        self.stop_writers()
        self.managed().restore(self.root,r['update']['units'],self.uid)
        for name,item in r['update']['files'].items():
            if name==MYSQL_RECOVERY_POLICY and item['previous'] is None:
                self.remove_marker(self.path(name),MYSQL_RECOVERY_POLICY_BYTES)
            elif name==MYSQL_RECOVERY_POLICY: self.write_mysql_recovery_policy(base64.b64decode(item['previous']['content']))
            else: self.atomic(self.path(name),base64.b64decode(item['previous']['content']),item['previous']['mode'])
        self.replace_current(r['before']['release'],r)
        self.atomic(self.path('/etc/panel-release'),base64.b64decode(r['update']['marker_before']),0o644)
        self.restore_database(r)
        self.remove_marker(self.staging_env,b'PANEL_INSTALLER_STAGING=1\n')
        self.remove_marker(self.writing,r['nonce'].encode()); self.checked('daemon-reload')
        self.start_units(r)
        if self.root == pathlib.Path('/') and r['update']['units']['states'].get('panel.service',{}).get('active') == 'active':
            with LOCAL_HTTP.open('http://127.0.0.1:19100/api/ready', timeout=3) as response:
                if json.load(response).get('status') != 'ok': raise ValueError('original Core recovery is not ready')
        if self.fingerprint()!=r['before']: raise ValueError('original release not restored')
        self.restore(r,'recovered')

    def recover(self, inherited=False):
        first = self.path('/var/lib/panel-installer/first.json')
        if first.exists() or first.is_symlink():
            try:
                with self.recovery_lease(inherited), self.lock():
                    code = self.code.parent / 'fresh-install.py'; self.ordinary(code)
                    spec = importlib.util.spec_from_file_location('installer_fresh', code)
                    fresh = importlib.util.module_from_spec(spec); spec.loader.exec_module(fresh)
                    return fresh.Fresh(self).schedule()
            except BlockingIOError:
                return 'first installer lease active; protection retained'
        if not self.record.exists() and not self.record.is_symlink(): return 'no pending package protection'
        try:
            with self.recovery_lease(inherited), self.lock():
                if not self.record.exists() and not self.record.is_symlink(): return 'no pending package protection'
                r = self.load()
                if self.session_live(r): return 'installer session or package child still active; protection retained'
                if r.get('update'):
                    if r['phase'] == 'published':
                        self.complete_published(r); self.restore(r, 'recovered')
                        return 'published candidate recovered; current database preserved'
                    self.rollback_update(r)
                    return 'unpublished update rolled back; original release and database restored'
                if r['phase'] != 'packages' or self.fingerprint() != r['before']: raise ValueError('release update interrupted; preserve website protection for full transaction recovery')
                self.restore(r, 'recovered'); return 'interrupted package protection recovered; original website intent restored'
        except BlockingIOError:
            return 'installer lease active; protection retained'

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('operation', choices=('prepare-lock','bootstrap','begin','handoff','finish','abort','recover','update-preflight','update-prepare','update-apply','update-validate','update-publish','private-mysql-backups','private-backup-roots','intrusion-startup-parent'))
    p.add_argument('--root', type=pathlib.Path, default=pathlib.Path('/'))
    p.add_argument('--units', type=pathlib.Path); p.add_argument('--release', type=pathlib.Path)
    p.add_argument('--owner', type=int); p.add_argument('--candidate'); p.add_argument('--inherited-lock', action='store_true')
    a = p.parse_args()
    if os.geteuid() != 0: p.error('installer protection requires root')
    if a.operation not in ('private-mysql-backups','private-backup-roots','intrusion-startup-parent') and a.root != pathlib.Path('/'):
        p.error('custom root is only supported for private backup directory setup')
    if not a.root.is_absolute() or a.root.is_symlink():
        p.error('target root must be an absolute ordinary directory')
    g = Guard(a.root)
    try:
        protected = a.operation in ('bootstrap','begin','handoff','finish','abort','update-prepare','update-apply','update-validate','update-publish')
        with g.recovery_lease(a.inherited_lock) if protected else contextlib.nullcontext():
            if a.operation == 'private-mysql-backups': print(json.dumps(g.private_mysql_backup_root()))
            elif a.operation == 'private-backup-roots': print(json.dumps(g.private_backup_roots()))
            elif a.operation == 'intrusion-startup-parent': g.intrusion_startup_parent()
            elif a.operation == 'prepare-lock': g.prepare_lease()
            elif a.operation == 'bootstrap': g.bootstrap(pathlib.Path(__file__))
            elif a.operation == 'begin':
                if not a.candidate or not VERSION.fullmatch(a.candidate) or not a.owner: raise ValueError('valid owner and candidate are required')
                print(g.begin(a.owner, a.candidate))
            elif a.operation == 'update-preflight': g.preflight_update()
            elif a.operation == 'update-prepare': g.prepare_update(a.owner, a.release, a.units)
            elif a.operation == 'update-apply': g.apply_update(a.owner)
            elif a.operation == 'update-validate': g.trial_update(a.owner)
            elif a.operation == 'update-publish': g.publish_update(a.owner)
            elif a.operation == 'handoff': g.handoff(a.owner)
            elif a.operation in ('finish','abort'): g.finish(a.owner, abort=a.operation == 'abort')
            else: print(g.recover(a.inherited_lock))
    except (OSError,ValueError,KeyError,TypeError,sqlite3.Error) as e: p.exit(1, str(e) + '\n')

if __name__ == '__main__': main()
