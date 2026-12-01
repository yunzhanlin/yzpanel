#!/usr/bin/env python3
"""Durable, forward-only first installation. Existing accounts are never reset."""
import argparse
import base64
import contextlib
import ctypes
import fcntl
import hashlib
import importlib.util
import json
import os
import pathlib
import pwd
import grp
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid

# Helpers execute from a checksum-bound release, including forward recovery.
# Importing them must never add unindexed bytecode to that immutable payload.
sys.dont_write_bytecode = True

RESUME_SERVICE = b'''[Unit]
Description=Resume an interrupted first panel installation
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 /opt/panel/installer-recovery/fresh-install.py resume
TimeoutStartSec=1800s
KillMode=control-group
UMask=0077
NoNewPrivileges=true
ProtectHome=true
'''
STAGING = b'PANEL_INSTALLER_STAGING=1\nPANEL_INSTALLER_FIRST_BOOTSTRAP=1\n'
PHASES = ('packages', 'writing', 'validating', 'published', 'complete')
USERS = {'panel': '/var/lib/panel', 'panel-build': '/var/cache/panel-build',
         'panel-import': '/nonexistent', 'panel-task': '/var/lib/panel-tasks',
         'panel-redis': '/srv/panel/redis', 'panel-mariadb': '/srv/panel/mariadb'}
ROOT_DIRS = '''/var/lib/panel-updater /opt/panel/runtimes /opt/panel/php-extensions /etc/panel/sites-enabled
/etc/panel/mysql /etc/panel/redis /etc/panel/mariadb /etc/panel/node /etc/panel/compose
/var/lib/panel-executor /var/lib/panel-executor/admin-scripts /var/lib/panel-executor/sftp-jobs
/var/lib/panel-executor/sftp-users /var/lib/panel-executor/docker-jobs /var/lib/panel-tasks
/var/lib/panel-build-deps /var/backups/panel/system /var/backups/panel/mysql
/var/backups/panel/mariadb /var/backups/panel/sites /srv/panel/sites /srv/panel/mysql
/srv/panel/redis /srv/panel/mariadb /srv/panel/sftp /var/cache/panel-nginx
/var/cache/panel-gateway /etc/panel/security-apps
/etc/panel/waf /etc/panel/waf/http.d /etc/panel/waf/server.d /etc/panel/sites-archive
/srv/panel/sites/.archives /etc/systemd/system/nginx.service.d /etc/fail2ban/jail.d'''.split()


def run(*args, **kwargs):
    result = subprocess.run(args, check=False, **kwargs)
    if result.returncode:
        raise ValueError('first install command failed: ' + args[0])
    return result


def ssh_listen_ports(output):
    ports = set()
    for line in output.splitlines():
        fields = line.split()
        if not fields or fields[0].lower() != 'port':
            continue
        if len(fields) != 2 or not re.fullmatch(r'[0-9]{1,5}', fields[1]) or not 1 <= int(fields[1]) <= 65535:
            raise ValueError('invalid SSH listen port')
        ports.add(int(fields[1]))
    if not ports:
        raise ValueError('SSH listen ports missing; refusing default fallback')
    return ','.join(str(port) for port in sorted(ports))


def ssh_jail_image(output):
    ports = ssh_listen_ports(output)
    return ('[sshd]\nbackend = systemd\nbanaction = nftables\nport = '+ports+'\n').encode()


def module(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


def rename_directory_exclusive(source, target):
    """Kernel publication must never replace a directory created by another writer."""
    library = ctypes.CDLL(None, use_errno=True)
    if sys.platform == 'linux':
        operation = library.renameat2
        operation.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
        result = operation(-100, os.fsencode(source), -100, os.fsencode(target), 1)
    elif sys.platform == 'darwin':  # Host packaging tests; not a supported install OS.
        operation = library.renamex_np
        operation.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint)
        result = operation(os.fsencode(source), os.fsencode(target), 4)
    else:
        raise ValueError('exclusive directory publication is unavailable')
    if result != 0:
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), str(target))


class Fresh:
    def __init__(self, guard):
        self.g = guard
        self.record = guard.directory / 'first.json'
        self.current = guard.path('/opt/panel/current')
        self.marker = guard.path('/etc/panel-release')

    def save(self, r):
        self.g.atomic(self.record, json.dumps(r, sort_keys=True).encode())

    def load(self):
        self.g.ordinary(self.record)
        if stat.S_IMODE(self.record.stat().st_mode) != 0o600:
            raise ValueError('first install receipt must be private')
        r = json.loads(self.record.read_text())
        keys = {'format','kind','nonce','candidate','arch','platform','boot','owner','phase','mask_token','mask_state','files','sums'}
        if (set(r) != keys or r['format'] != 1 or r['kind'] != 'first-install'
                or not re.fullmatch('[a-f0-9]{32}', r['nonce'])
                or not re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+(?:[.-][a-z0-9]+)*', r['candidate'])
                or r['arch'] not in ('amd64','arm64') or r['platform'] not in ('debian-12','debian-13','ubuntu-22.04','ubuntu-24.04','ubuntu-26.04')
                or r['phase'] not in PHASES or r['mask_state'] not in ('prepared','masked','removing','removed')
                or not re.fullmatch('[0-9]+:[0-9]+', r['mask_token'])
                or not re.fullmatch('[a-f0-9-]{36}', r['boot'])
                or set(r['owner']) != {'pid','state','sid','start'} or r['owner']['pid'] != r['owner']['sid'] or r['owner']['pid'] <= 1 or r['owner']['start'] <= 0
                or not re.fullmatch('[a-f0-9]{64}', r['sums'])):
            raise ValueError('invalid first install receipt')
        if r['phase'] != 'packages' and not r['files']:
            raise ValueError('first install file receipt missing')
        allowed = self.file_names(self.release(r), r['platform']) | {'/etc/panel-release'}
        if r['files'] and set(r['files']) != allowed:
            raise ValueError('invalid first install configuration paths')
        for name, item in r['files'].items():
            modes = (0o755,) if name == '/usr/local/sbin/yzpanel-update' else (0o600,0o640,0o644)
            if set(item) != {'before','after','mode','gid'} or item['mode'] not in modes or not isinstance(item['gid'],int) or item['gid'] < 0:
                raise ValueError('invalid first install file payload')
            for key in ('before','after'):
                if item[key] is not None:
                    base64.b64decode(item[key],validate=True)
        self.check_namespace_payload(r)
        return r

    def check_namespace_payload(self, r):
        name='/etc/systemd/system/panel-mysql-restore-recovery-.service.d/10-namespace.conf'
        if name in r['files']:
            data=self.g.mysql_recovery_policy_source(self.release(r))
            expected={'before':None,'after':base64.b64encode(data).decode(),'mode':0o644,'gid':0} if data is not None else None
            if r['files'][name]!=expected: raise ValueError('invalid first install MySQL namespace policy payload')

    def release(self, r):
        return self.g.path('/opt/panel/releases/' + r['candidate'])

    def file_names(self, source, platform):
        names = {'/etc/nginx/nginx.conf','/etc/systemd/system/nginx.service.d/panel.conf',
                 '/etc/panel/panel-access.conf','/etc/panel/firewall.nft','/etc/fail2ban/jail.d/panel-sshd.local'}
        if (source/'install-updater.py').is_file():
            names |= {'/etc/panel/release-signing.pub','/usr/local/sbin/yzpanel-update'}
        for f in (source / 'systemd').iterdir():
            # This one signed Apache cache namespace mount is already part of
            # the normal release/upgrade inventory. No arbitrary mount name,
            # directory, symlink or nonregular unit becomes installable here.
            if not (re.fullmatch(r'panel(?:-[a-z0-9@-]+)?\.(service|timer)', f.name)
                    or f.name == r'var-cache-panel\x2dapache\x2dbody.mount'):
                raise ValueError('invalid first install managed unit')
            self.g.ordinary(f)
            names.add('/etc/systemd/system/' + f.name)
        if self.g.mysql_recovery_policy_source(source) is not None:
            names.add('/etc/systemd/system/panel-mysql-restore-recovery-.service.d/10-namespace.conf')
        if platform == 'ubuntu-22.04': names |= {'/etc/panel/default-ssl.key','/etc/panel/default-ssl.crt'}
        return names

    def verify_source(self, r):
        source = self.release(r)
        self.g.parents(source); self.g.ordinary(source / 'SHA256SUMS')
        if hashlib.sha256((source/'SHA256SUMS').read_bytes()).hexdigest() != r['sums']:
            raise ValueError('immutable first install release changed')
        run('/bin/bash', str(source/'verify-release.sh'), str(source), stdout=subprocess.DEVNULL)
        return source

    def schedule(self):
        r = self.load()
        if self.g.session_live(r):
            return 'first installer or package child still active; protection retained'
        self.verify_source(r)
        self.g.checked('start','--no-block','yunzhan-first-install-resume.service')
        return 'interrupted first installation scheduled for forward recovery'

    def optional(self, path):
        if not path.exists() and not path.is_symlink(): return None
        self.g.ordinary(path)
        return path.read_bytes()

    def preflight(self, source, platform):
        module(source/"waf-state-directory.py", "fresh_waf_state").prepare(self.g.root, False)
        module(source/"waf-build-directories.py", "fresh_waf_build").prepare(self.g.root, False)
        module(source/"native-build-directories.py", "fresh_native_build").prepare(self.g.root, False)
        if self.g.mysql_recovery_policy_source(source) is not None: self.g.mysql_recovery_policy_host()
        for name in self.file_names(source, platform) | {'/opt/panel/current','/etc/panel-release','/etc/panel','/var/lib/panel',
                '/var/lib/panel-executor','/var/lib/panel-tasks','/srv/panel','/etc/systemd/system/nginx.service'}:
            p = self.g.path(name)
            if p.exists() or p.is_symlink(): raise ValueError('foreign host configuration blocks first install: ' + name)
        for path in (self.g.writing,self.g.staging_env,self.g.path('/run/systemd/system/nginx.service')):
            if path.exists() or path.is_symlink(): raise ValueError('foreign first install protection')
        for unit in (source/'systemd').iterdir():
            dropin=self.g.path('/etc/systemd/system/'+unit.name+'.d')
            if dropin.exists() or dropin.is_symlink():
                self.g.parents(dropin)
                for file in dropin.iterdir():
                    if file.name!='00-yunzhan-installer.conf': raise ValueError('foreign managed unit drop-in blocks first install')
                    self.g.ordinary(file)
                    expected=b'[Unit]\nConditionPathExists=!/var/lib/panel-installer/writing\n'
                    if unit.name=='panel.service': expected+=b'[Service]\nEnvironmentFile=-/var/lib/panel-installer/core-staging.env\n'
                    if unit.name not in ('panel.service','panel-executor.service','panel-terminal.service','panel-terminal-root.service') or file.read_bytes()!=expected: raise ValueError('foreign first install barrier drop-in')
        if self.g.path('/etc/systemd/system/nginx.service.d').exists(): raise ValueError('foreign Nginx service drop-ins block first install')
        for name in USERS:
            try: pwd.getpwnam(name)
            except KeyError: pass
            else: raise ValueError('existing account blocks first install: ' + name)
            try: grp.getgrnam(name)
            except KeyError: pass
            else: raise ValueError('existing group blocks first install: ' + name)
        for port in (80,443,19100,19101,19102,19443):
            result = run('/usr/bin/ss','-H','-ltn','sport = :'+str(port), capture_output=True,text=True)
            if result.stdout.strip(): raise ValueError('occupied first install port: ' + str(port))
        if self.g.path('/usr/sbin/nft').exists():
            result = subprocess.run(['/usr/sbin/nft','list','table','inet','panel'],capture_output=True,text=True)
            if result.returncode == 0: raise ValueError('foreign firewall table blocks first install')
            if 'No such file or directory' not in result.stderr: raise ValueError('cannot inspect host firewall')

    def begin(self, source, version, arch, platform, owner):
        if self.record.exists() or self.record.is_symlink(): raise ValueError('first installation already pending')
        if self.g.record.exists() or self.g.record.is_symlink(): raise ValueError('another installation pending')
        self.preflight(source,platform)
        # The lease creates private ancestors; Core must traverse the release tree.
        for name in ('/opt/panel','/opt/panel/releases'):
            self.g.parents(self.g.path(name));self.g.path(name).chmod(0o755)
        target = self.g.path('/opt/panel/releases/' + version)
        if target.exists() or target.is_symlink():
            self.g.parents(target)
            run('/bin/bash', str(target/'verify-release.sh'), str(target), stdout=subprocess.DEVNULL)
            if (target/'SHA256SUMS').read_bytes() != (source/'SHA256SUMS').read_bytes():
                raise ValueError('immutable first install version conflict')
        else:
            stage = target.parent / ('.first-release-' + uuid.uuid4().hex)
            shutil.copytree(source,stage,symlinks=False)
            for p in [stage,*stage.rglob('*')]:
                if p.is_dir(): p.chmod(0o755)
            run('/bin/bash', str(stage/'verify-release.sh'), str(stage),stdout=subprocess.DEVNULL)
            # The recovery source must survive a power loss before package changes.
            for file in stage.rglob('*'):
                if file.is_file():
                    fd=os.open(file,os.O_RDONLY|os.O_NOFOLLOW)
                    try:os.fsync(fd)
                    finally:os.close(fd)
            for directory in sorted((x for x in stage.rglob('*') if x.is_dir()),key=lambda p:len(p.parts),reverse=True):self.g.sync(directory)
            self.g.sync(stage)
            os.rename(stage,target); self.g.sync(target.parent)
        self.g.bootstrap(source/'installer-guard.py')
        nonce = uuid.uuid4().hex
        stage_mask = self.g.mask.parent / ('.yunzhan-first-mask-' + nonce)
        stage_mask.symlink_to('/dev/null'); self.g.sync(stage_mask.parent)
        identity = module(source/'installer-guard.py','fresh_process').process(owner,self.g.proc)
        if not identity or identity['pid'] != identity['sid']: raise ValueError('first install needs a dedicated session')
        r = {'format':1,'kind':'first-install','nonce':nonce,'candidate':version,'arch':arch,'platform':platform,
             'boot':self.g.boot(),'owner':identity,'phase':'packages','mask_token':self.g.link_token(stage_mask),
             'mask_state':'prepared','files':{},'sums':hashlib.sha256((target/'SHA256SUMS').read_bytes()).hexdigest()}
        self.save(r)
        return r

    def mask(self, r):
        stage = self.g.mask.parent / ('.yunzhan-first-mask-' + r['nonce'])
        links = [p for p in (stage,self.g.mask) if p.exists() or p.is_symlink()]
        for p in links:
            if self.g.link_token(p) != r['mask_token']: raise ValueError('first install mask identity changed')
        if r['mask_state'] == 'prepared':
            if not links: raise ValueError('first install mask receipt lost')
            if not self.g.mask.is_symlink(): os.link(stage,self.g.mask,follow_symlinks=False); self.g.sync(self.g.mask.parent)
            if stage.is_symlink(): stage.unlink(); self.g.sync(stage.parent)
            r['mask_state'] = 'masked'; self.save(r)
        elif r['mask_state'] == 'masked' and not self.g.mask.is_symlink():
            raise ValueError('first install mask disappeared')
        self.g.checked('daemon-reload')

    def unmask(self, r):
        if r['mask_state'] == 'masked':
            if self.g.link_token(self.g.mask) != r['mask_token']: raise ValueError('first install mask changed')
            r['mask_state'] = 'removing'; self.save(r)
        if r['mask_state'] == 'removing':
            if self.g.mask.is_symlink() or self.g.mask.exists():
                if self.g.link_token(self.g.mask) != r['mask_token']: raise ValueError('first install mask changed')
                self.g.mask.unlink(); self.g.sync(self.g.mask.parent)
            r['mask_state'] = 'removed'; self.save(r)
        if r['mask_state'] != 'removed': raise ValueError('first install mask not ready for removal')
        self.g.checked('daemon-reload')

    def own_marker(self, path, data):
        value = self.optional(path)
        if value is not None and value != data: raise ValueError('foreign first install barrier')
        if value is None: self.g.atomic(path,data)

    def packages(self, r):
        self.mask(r)
        self.own_marker(self.g.writing,r['nonce'].encode())
        self.own_marker(self.g.staging_env,STAGING)
        env = dict(os.environ,DEBIAN_FRONTEND='noninteractive')
        # Only this durable package phase may repair an interrupted dpkg run.
        configured=subprocess.run(['/usr/bin/dpkg','--configure','-a'],env=env)
        if configured.returncode:
            run('/usr/bin/apt-get','-f','install','-y','--no-install-recommends',env=env)
            run('/usr/bin/dpkg','--configure','-a',env=env)
        run('/usr/bin/apt-get','update',env=env)
        packages = '''ca-certificates curl nginx sqlite3 nftables openssh-server fail2ban python3-systemd acl unzip xz-utils build-essential autoconf pkg-config libxml2-dev libsqlite3-dev libssl-dev libcurl4-openssl-dev libonig-dev libzip-dev zlib1g-dev libpng-dev libfreetype6-dev libicu-dev libpcre2-dev libapr1-dev libaprutil1-dev libnghttp2-dev bison flex re2c gpg gpg-agent libnuma1 libncurses6 libtinfo6 libyajl2'''.split()
        packages += ['libaio1' if r['platform'] in ('debian-12','ubuntu-22.04') else 'libaio1t64', 'libjpeg-turbo8-dev' if r['platform'].startswith('ubuntu') else 'libjpeg62-turbo-dev']
        run('/usr/bin/apt-get','install','-y','--no-install-recommends',*packages,env=env)
        table = subprocess.run(['/usr/sbin/nft','list','table','inet','panel'],capture_output=True,text=True)
        if table.returncode == 0: raise ValueError('foreign firewall table appeared before managed configuration')
        if 'No such file or directory' not in table.stderr: raise ValueError('cannot prove initial firewall table absent')
        source = self.verify_source(r)
        native = module(source/"native-build-directories.py", "fresh_native_build")
        logs = native.prepare_application_logs(self.g.root, True)
        self.accounts_and_directories(legacy_logs=logs == native.LEGACY_GATEWAY_LOG)
        module(source/"waf-state-directory.py", "fresh_waf_state").prepare(self.g.root, True)
        module(source/"waf-build-directories.py", "fresh_waf_build").prepare(self.g.root, True)
        self.prepare_files(r)
        r['phase'] = 'writing'; self.save(r)

    def accounts_and_directories(self, legacy_logs=True):
        self.g.intrusion_startup_parent()
        for name, home in USERS.items():
            try: account = pwd.getpwnam(name)
            except KeyError:
                try: grp.getgrnam(name)
                except KeyError: run('/usr/sbin/groupadd','--system',name)
                run('/usr/sbin/useradd','--system','--gid',name,'--home-dir',home,'--shell','/usr/sbin/nologin',name)
                account = pwd.getpwnam(name)
            if account.pw_dir != home or account.pw_shell != '/usr/sbin/nologin' or account.pw_uid == 0 or account.pw_gid != grp.getgrnam(name).gr_gid:
                raise ValueError('first install account changed: ' + name)
        root_dirs = [*ROOT_DIRS]
        if legacy_logs:
            root_dirs.append('/var/log/apache2')
        for name in ['/etc/panel','/srv/panel',*root_dirs]:
            p = self.g.path(name); self.g.mkdir(p); p.chmod(0o755)
        for name in ('/var/lib/panel-updater','/var/lib/panel-executor/admin-scripts','/var/lib/panel-executor/sftp-jobs','/var/lib/panel-executor/sftp-users','/var/lib/panel-executor/docker-jobs','/etc/panel/compose','/etc/panel/sites-archive','/srv/panel/sites/.archives','/var/backups/panel/system'):
            self.g.path(name).chmod(0o700)
        self.g.private_backup_roots()
        for name, owner, group, mode in [('/var/lib/panel','panel','panel',0o750),('/var/cache/panel-build','root','root',0o755),('/var/lib/panel-tasks/work','panel-task','panel-task',0o750)]:
            p = self.g.path(name)
            self.owned_directory(p,pwd.getpwnam(owner).pw_uid,grp.getgrnam(group).gr_gid,mode)
        os.chown(self.g.path('/var/lib/panel-executor'),0,grp.getgrnam('panel').gr_gid); self.g.path('/var/lib/panel-executor').chmod(0o750)
        task_group = grp.getgrnam('panel-task').gr_gid
        os.chown(self.g.path('/var/lib/panel-tasks'),0,task_group)
        self.owned_directory(self.g.path('/var/lib/panel-tasks/jobs'),0,task_group,0o750)
        for sub in ('client','proxy','fastcgi','uwsgi','scgi'):
            p = self.g.path('/var/cache/panel-nginx/'+sub)
            self.owned_directory(p,pwd.getpwnam('www-data').pw_uid,grp.getgrnam('www-data').gr_gid,0o755)
        lock = self.g.path('/var/lib/panel-executor/runtime-lifecycle.lock')
        self.own_marker(lock,b'')
        packages = run('/usr/bin/dpkg-query','-W','-f=${binary:Package}\t${Version}\n',capture_output=True).stdout
        self.g.atomic(self.g.path('/var/lib/panel-build-deps/debian-packages.tsv'),packages,0o644)

    def owned_directory(self,path,uid,gid,mode):
        self.g.parents(path.parent)
        if not path.exists() and not path.is_symlink():
            temporary=path.parent/('.first-directory-'+uuid.uuid4().hex)
            temporary.mkdir(mode=0o700)
            try:
                os.chown(temporary,uid,gid);temporary.chmod(mode)
                self.g.sync(temporary);self.g.sync(temporary.parent)
                rename_directory_exclusive(temporary,path)
                self.g.sync(path.parent)
            finally:
                # An interrupted private stage has no live installation path.
                # Never recursively delete unexpected contents or another inode.
                if temporary.exists():temporary.rmdir()
        info=path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=uid or info.st_gid!=gid or stat.S_IMODE(info.st_mode)!=mode:
            raise ValueError('first install owned directory changed: '+str(path))

    def prepare_files(self, r):
        source = self.verify_source(r)
        raw = (source/'config/nginx.conf').read_bytes()
        files = {'/etc/nginx/nginx.conf':(raw,0o644,0),
                 '/etc/systemd/system/nginx.service.d/panel.conf':((source/'config/nginx-panel.conf').read_bytes().replace(b'/opt/panel/bin/',b'/opt/panel/current/bin/'),0o644,0),
                 '/etc/panel/panel-access.conf':(b'',0o640,grp.getgrnam('panel').gr_gid)}
        if (source/'install-updater.py').is_file():
            updater=module(source/'install-updater.py','fresh_updater')
            key=(source/'updater/release-signing.pub').read_bytes()
            if hashlib.sha256(key).hexdigest()!=updater.PUBLIC_KEY_SHA256:raise ValueError('first install release public key mismatch')
            files['/etc/panel/release-signing.pub']=(key,0o644,0)
            files['/usr/local/sbin/yzpanel-update']=(updater.COMMAND_BYTES,0o755,0)
        namespace=self.g.mysql_recovery_policy_source(source)
        if namespace is not None:
            self.g.mysql_recovery_policy_host()
            files['/etc/systemd/system/panel-mysql-restore-recovery-.service.d/10-namespace.conf']=(namespace,0o644,0)
        if r['platform'] == 'ubuntu-22.04':
            # Temporary files never become a public server certificate.
            temp = self.g.directory / ('default-ssl-'+r['nonce']); self.g.mkdir(temp)
            if not (temp/'key').exists() or not (temp/'crt').exists():
                run('/usr/bin/openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','3650','-subj','/CN=default.invalid','-addext','subjectAltName=DNS:default.invalid','-keyout',str(temp/'key'),'-out',str(temp/'crt'),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            files['/etc/panel/default-ssl.key']=((temp/'key').read_bytes(),0o600,0)
            files['/etc/panel/default-ssl.crt']=((temp/'crt').read_bytes(),0o644,0)
            files['/etc/nginx/nginx.conf']=(raw.replace(b'ssl_reject_handshake on;',b'ssl_certificate /etc/panel/default-ssl.crt; ssl_certificate_key /etc/panel/default-ssl.key; return 444;'),0o644,0)
        files['/etc/panel/firewall.nft']=(b'''# managed by panel; revision=1; enabled=false
table inet panel {
  chain input {
    type filter hook input priority filter; policy accept;
    iifname "lo" accept comment "panel rescue loopback"
    ct state established,related accept comment "panel established traffic"
    meta l4proto { icmp, ipv6-icmp } accept comment "panel network control"
    tcp dport { 22, 80, 443, 19443 } accept comment "panel fixed access ports"
  }
}
''',0o640,0)
        output = run('/usr/sbin/sshd','-T',capture_output=True,text=True).stdout
        files['/etc/fail2ban/jail.d/panel-sshd.local']=(ssh_jail_image(output),0o644,0)
        native = module(source/"native-build-directories.py", "fresh_native_unit")
        for f in (source/'systemd').iterdir():
            raw = native.logging_unit_image(self.g.root, f.name, f.read_bytes())
            raw = raw.replace(b'/opt/panel/bin/',b'/opt/panel/current/bin/').replace(b'/opt/panel/web',b'/opt/panel/current/web').replace(b'development ',b'')
            files['/etc/systemd/system/'+f.name] = (raw,0o644,0)
        files['/etc/panel-release']=(('version='+r['candidate']+'\narch='+r['arch']+'\n').encode(),0o644,0)
        payload = {}
        for name,(data,mode,gid) in files.items():
            path = self.g.path(name); old = self.optional(path)
            if old is not None:
                if name != '/etc/nginx/nginx.conf': raise ValueError('foreign first install file appeared: '+name)
                conffiles = run('/usr/bin/dpkg-query','-W','-f=${Conffiles}','nginx-common',capture_output=True,text=True).stdout
                expected = next((line.split()[1] for line in conffiles.splitlines() if line.split()[:1] == ['/etc/nginx/nginx.conf']),None)
                if expected != hashlib.md5(old).hexdigest(): raise ValueError('distribution Nginx configuration has been edited')
            payload[name]={'before':base64.b64encode(old).decode() if old is not None else None,'after':base64.b64encode(data).decode(),'mode':mode,'gid':gid}
        r['files']=payload

    def inspect_files(self,r,only_final=False):
        self.check_namespace_payload(r)
        for name,item in r['files'].items():
            if name=='/etc/systemd/system/panel-mysql-restore-recovery-.service.d/10-namespace.conf': self.g.mysql_recovery_policy_host()
            path=self.g.path(name); actual=self.optional(path)
            after=base64.b64decode(item['after']); before=base64.b64decode(item['before']) if item['before'] is not None else None
            if actual != after and (only_final or actual != before): raise ValueError('first install configuration changed: '+name)
            if actual == after:
                info=path.lstat()
                if stat.S_IMODE(info.st_mode)!=item['mode'] or info.st_gid!=item['gid']: raise ValueError('first install file permissions changed: '+name)

    def switch(self,r):
        target=str(self.release(r)); self.g.parents(self.current.parent)
        if self.current.exists() or self.current.is_symlink():
            s=self.current.lstat()
            if not stat.S_ISLNK(s.st_mode) or s.st_uid!=self.g.uid or os.readlink(self.current)!=target: raise ValueError('first install current release changed')
            return
        temporary=self.current.parent/('.first-current-'+r['nonce'])
        if not temporary.is_symlink(): temporary.symlink_to(target); self.g.sync(temporary.parent)
        if os.readlink(temporary)!=target: raise ValueError('first install staged current changed')
        os.link(temporary,self.current,follow_symlinks=False); self.g.sync(self.current.parent)
        temporary.unlink(); self.g.sync(temporary.parent)

    def atomic_payload(self,p,data,mode,gid):
        self.g.parents(p.parent)
        if p.exists() or p.is_symlink(): self.g.ordinary(p)
        fd,name=tempfile.mkstemp(prefix='.first-write-',dir=p.parent)
        try:
            with os.fdopen(fd,'wb') as out:
                os.fchmod(out.fileno(),mode); os.fchown(out.fileno(),self.g.uid,gid)
                out.write(data);out.flush();os.fsync(out.fileno())
            os.replace(name,p);self.g.sync(p.parent)
        finally:
            if os.path.exists(name):os.unlink(name)

    def write_files(self,r):
        self.inspect_files(r)
        self.own_marker(self.g.writing,r['nonce'].encode()); self.own_marker(self.g.staging_env,STAGING)
        for name,item in r['files'].items():
            p=self.g.path(name); after=base64.b64decode(item['after'])
            if self.optional(p)!=after:
                if name=='/etc/systemd/system/panel-mysql-restore-recovery-.service.d/10-namespace.conf': self.g.write_mysql_recovery_policy(after)
                else: self.atomic_payload(p,after,item['mode'],item['gid'])
        self.switch(r); self.inspect_files(r,True)
        r['phase']='validating'; self.save(r)

    def health(self,gateway=False):
        for _ in range(40):
            try:
                with urllib.request.urlopen('http://127.0.0.1:19100/api/ready',timeout=3) as response:
                    if json.load(response).get('status')=='ok': break
            except (OSError,ValueError): pass
            time.sleep(1)
        else: raise ValueError('first install Core readiness failed')
        if gateway:
            result=run('/usr/bin/curl','-fsS','--max-time','3','--unix-socket','/run/panel-gateway/health.sock','http://localhost/health',capture_output=True,text=True)
            if json.loads(result.stdout)!={'component':'panel-gateway','format':2}: raise ValueError('first install gateway health mismatch')

    def validate(self,r):
        # Core may have already replaced the empty default access configuration.
        for name in set(r['files'])-{'/etc/panel/panel-access.conf'}:
            item=r['files'][name];actual=self.optional(self.g.path(name))
            if actual!=base64.b64decode(item['after']): raise ValueError('first install validation file changed: '+name)
        self.switch(r)
        # Prepare the same fixed native sandbox mounts as the ordinary updater,
        # after original config validation and before any daemon starts. This
        # also repairs a missing prerequisite on the original resumed phase;
        # existing foreign ownership, modes, ACLs or links remain a refusal.
        source = self.release(r)
        module(source/'native-build-directories.py','fresh_native_build').prepare(self.g.root,True)
        self.own_marker(self.g.staging_env,STAGING)
        self.g.remove_marker(self.g.writing,r['nonce'].encode())
        self.unmask(r)
        self.g.mkdir(self.g.path('/run/panel-nginx'));self.g.path('/run/panel-nginx').chmod(0o755)
        self.g.checked('enable','nginx.service','panel-terminal.service','panel-terminal-root.service','panel-executor.service','panel.service','panel-nginx-recovery.service','panel-firewall-recovery.service','panel-firewall.service','panel-recovery-progress.service','panel-ssh-recovery.service')
        self.g.checked('enable','--now','panel-mysql-overwrite-recovery.timer')
        self.g.checked('enable','--now','panel-security-recovery.timer')
        self.g.checked('enable','--now','panel-ssh-recovery.timer')
        self.g.checked('restart','panel-nginx-recovery.service','panel-firewall-recovery.service','panel-firewall.service')
        self.g.checked('restart','panel-terminal.service','panel-terminal-root.service','panel-executor.service','panel.service')
        self.g.checked('restart','nginx.service'); self.g.checked('enable','--now','fail2ban.service')
        if self.g.runner('cat','docker.service').returncode==0: self.g.checked('enable','--now','panel-compose-recovery.service')
        self.health()
        source=self.release(r)
        run('/usr/bin/python3',str(source/'first-install.py'))
        run(str(source/'bin/panel-executor'),'--initialize-panel-access')
        r['phase']='published'; self.save(r)

    def published(self,r):
        # This branch never replays packages, initial config, bootstrap or database.
        self.switch(r)
        if self.optional(self.marker)!=base64.b64decode(r['files']['/etc/panel-release']['after']): raise ValueError('published first release marker changed')
        for name,item in r['files'].items():
            if name.startswith('/etc/systemd/system/') and self.optional(self.g.path(name))!=base64.b64decode(item['after']): raise ValueError('published managed unit changed')
        self.g.remove_marker(self.g.writing,r['nonce'].encode())
        env=dict(os.environ)
        if self.g.staging_env.exists():
            if self.optional(self.g.staging_env)!=STAGING: raise ValueError('published first staging changed')
            env['PANEL_INSTALLER_STAGING']='1';env['PANEL_INSTALLER_FIRST_BOOTSTRAP']='1'
        self.g.checked('daemon-reload')
        self.g.checked('start','panel-terminal.service','panel-terminal-root.service','panel-executor.service','panel.service')
        self.health()
        exe=str(self.release(r)/'bin/panel-executor')
        run(exe,'--recover-panel-gateway',env=env)
        run(exe,'--migrate-panel-gateway',env=env)
        self.g.checked('enable','panel-gateway.service','panel-gateway-recovery.service');self.g.checked('start','panel-gateway.service')
        self.g.remove_marker(self.g.staging_env,STAGING)
        self.g.checked('restart','panel.service'); self.health(True)
        r['phase']='complete';self.save(r)

    def finish(self,r):
        self.health(True)
        if self.g.writing.exists() or self.g.staging_env.exists() or self.g.mask.is_symlink(): raise ValueError('first install protection not cleared')
        history=self.g.directory/('first-'+r['nonce']+'.json')
        if history.exists():
            self.g.ordinary(history)
            if json.loads(history.read_text())!=r: raise ValueError('first install history conflict')
        else:self.g.atomic(history,json.dumps(r,sort_keys=True).encode())
        self.record.unlink();self.g.sync(self.record.parent)

    def check_recovery(self,source):
        module(source/"recovery-guard.py", "fresh_recovery_guard").check(self.g.root)

    def execute(self,r):
        source = self.verify_source(r)
        self.check_recovery(source)
        if r['phase']=='packages':self.packages(r)
        if r['phase']=='writing':self.write_files(r)
        if r['phase']=='validating':self.validate(r)
        if r['phase']=='published':self.published(r)
        if r['phase']=='complete':self.finish(r)


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('operation',choices=('install','resume'));p.add_argument('--source',type=pathlib.Path);p.add_argument('--version');p.add_argument('--arch');p.add_argument('--platform');a=p.parse_args()
    if os.geteuid()!=0:p.error('first installation requires root')
    if os.getsid(0)!=os.getpid():os.setsid()
    gmodule=module(pathlib.Path(__file__).with_name('installer-guard.py') if pathlib.Path(__file__).with_name('installer-guard.py').exists() else pathlib.Path(__file__).with_name('website-guard.py'),'fresh_guard')
    g=gmodule.Guard();f=Fresh(g)
    try:
        g.prepare_lease()
        # No installed executor can acquire release SH while we hold EX. A
        # brand-new install must complete its strict absence preflight before
        # the maintenance lease creates /var/lib/panel-executor. The durable
        # first-install receipt is published before this handoff; existing
        # directories are never adopted or exempted from preflight.
        with g.release_lease():
            if f.record.exists() or f.record.is_symlink():
                r=f.load()
                if a.operation=='install' and a.version!=r['candidate']:raise ValueError('pending first install needs its original immutable release')
                if g.session_live(r):raise ValueError('first installer or package child still active')
                r['owner']=gmodule.process(os.getpid(),g.proc);r['boot']=g.boot();f.save(r)
            else:
                if a.operation=='resume':print('no pending first installation');return
                if not a.source or not gmodule.VERSION.fullmatch(a.version or '') or a.arch not in ('amd64','arm64') or a.platform not in ('debian-12','debian-13','ubuntu-22.04','ubuntu-24.04','ubuntu-26.04'):raise ValueError('invalid first install request')
                r=f.begin(a.source.resolve(),a.version,a.arch,a.platform,os.getpid())
            with g.maintenance_lease(): f.execute(r)
            print('First installation complete; root-only credentials: /etc/panel/first-login.json')
            guidance=getattr(module(f.release(r)/'first-install.py','fresh_login_guidance'),'print_login_guidance',None)
            if guidance is not None:guidance()
            else:print('First-login details (root only): sudo cat /etc/panel/first-login.json')
    except (OSError,ValueError,KeyError,TypeError) as e:p.exit(1,str(e)+'; durable first-install receipt retained if created\n')

if __name__=='__main__':main()
