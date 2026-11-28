"""Original-job-bound current membership/native-command lease component.

No native command, ticket mutation, process signal or caller options. Normal
recovery dispatch must additionally bind durable original control records and
this channel's live proof; this module does not implement that dispatcher.
"""
import hashlib
import ipaddress
import json
import math
import os
import pathlib
import select
import socket
import stat
import struct
import threading
import time
from collections import OrderedDict

from fail2ban import version as _version
from fail2ban.server import action as _action_module
from fail2ban.server.action import ActionBase, CommandAction
from fail2ban.server.actions import Actions
from fail2ban.server.banmanager import BanManager
from fail2ban.server.mytime import MyTime
from fail2ban.server.ticket import BanTicket


def _gate_unique(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError('duplicate current coordination field')
        out[k] = v
    return out


def _gate_clock():
    return time.clock_gettime_ns(time.CLOCK_BOOTTIME)


def _gate_snapshot(manager):
    # The REAL non-reentrant membership lock is held. Never call the misleading
    # getTicketByID (which pops), clone/reinsert a ticket or change its time.
    entries = manager._BanManager__banList
    if type(entries) is not dict or len(entries) > 512:
        raise ValueError('unknown current membership ABI')
    rows = []
    default = manager.getBanTime()
    for key, ticket in entries.items():
        if type(ticket) is not BanTicket or ticket.getID() != key:
            raise ValueError('non-original current ticket')
        address = str(key)
        ip = ipaddress.ip_address(address)
        if str(ip) != address or getattr(ip, 'ipv4_mapped', None) is not None:
            raise ValueError('noncanonical current address')
        start, duration, end = ticket.getTime(), ticket.getBanTime(default), ticket.getEndOfBanTime(default)
        if type(start) not in (int, float) or not math.isfinite(start) or type(end) not in (int, float) or not math.isfinite(end) or type(duration) is not int or duration == 0 or not -1 <= duration < 1 << 53:
            raise ValueError('unknown current ticket lifetime')
        # These upstream properties are flag masks, not Python booleans.
        # Closed ABI: Ticket.BANNED=0x08 and Ticket.RESTORED=0x01.
        banned, restored = ticket.banned, ticket.restored
        if type(banned) is not int or banned not in (0, 8) or type(restored) is not int or restored not in (0, 1):
            raise ValueError('unknown current ticket flags')
        # A ticket added before a legacy command was started may not yet have
        # its banned flag. Observe that fact, do not mark it completed here.
        row = {'ip': address, 'object': id(ticket), 'start': start, 'duration': duration, 'end': end,
               'banned': bool(banned), 'restored': bool(restored), 'bancount': ticket.getBanCount(), 'epoch': ticket.banEpoch}
        label = '%s \t%s + %d = %s' % (address, MyTime.time2str(start), duration, MyTime.time2str(end))
        rows.append((ip.version, int(ip), row, label))
    rows.sort(key=lambda x: x[:2])
    return [r[2] for r in rows], [r[3] for r in rows]


class _CurrentMembershipLease:
    """One peer, fixed deadline, two real primitive locks, no RPC retries.

    Membership cannot add/pop while held; the stock command lock drains and
    excludes CommandAction native executions. Existing ticket durations may be
    changed by the upstream observer without that lock: expose fresh snapshots
    and leave any timing drift for the controller to reject, never overwrite it.
    """
    def __init__(self, manager, channel, deadline, peer_pidfd, frame, finish):
        if type(manager) is not BanManager or type(deadline) is not int:
            raise ValueError('fixed current manager and deadline required')
        self.manager, self.channel, self.deadline = manager, channel, deadline
        self.peer_pidfd, self.frame, self.finish = peer_pidfd, frame, finish
        self.cancelled = threading.Event()
        self.state_lock = threading.Lock()
        self.held = {}
        self.reason = 'prepared'
        self.finished = False

    def _finish(self, reason):
        with self.state_lock:
            if self.finished:
                return
            self.finished = True
            self.reason = reason
            self.cancelled.set()
            # Primitive locks allow independent bounded release. A race just
            # after acquire is handled by _acquire's cancelled check below.
            for name in ('membership', 'native'):
                lock = self.held.pop(name, None)
                if lock is not None:
                    lock.release()
            try:
                self.channel.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        self.finish(reason)

    def _acquire(self, name, lock):
        remaining = min(4.0, (self.deadline - _gate_clock()) / 1e9)
        if remaining <= 0 or not lock.acquire(timeout=remaining):
            raise TimeoutError('current coordination lock did not drain')
        with self.state_lock:
            if self.cancelled.is_set() or _gate_clock() >= self.deadline:
                lock.release()
                raise TimeoutError('current coordination was independently released')
            self.held[name] = lock

    def _send(self, phase):
        if self.cancelled.is_set() or _gate_clock() >= self.deadline:
            raise TimeoutError('current coordination expired')
        rows, labels = _gate_snapshot(self.manager)
        message = self.frame(phase, rows, labels)
        raw = json.dumps(message, separators=(',', ':'), allow_nan=False).encode() + b'\n'
        if len(raw) > 256 << 10:
            raise ValueError('current coordination frame capacity')
        self.channel.settimeout(min(4.0, max(.001, (self.deadline - _gate_clock()) / 1e9)))
        self.channel.sendall(raw)

    def _watch(self):
        while not self.cancelled.is_set():
            left = self.deadline - _gate_clock()
            if left <= 0:
                self._finish('deadline')
                return
            ready, _, _ = select.select([self.peer_pidfd], [], [], min(.05, left / 1e9))
            if ready:
                self._finish('peer_process_gone')
                return

    def run(self):
        watcher = threading.Thread(target=self._watch, name='panel-current-deadline', daemon=True)
        watcher.start()
        try:
            self._acquire('native', _action_module._cmd_lock)
            self._acquire('membership', self.manager._BanManager__lock)
            self._send('ready')
            for _ in range(16):
                raw = bytearray()
                while not raw.endswith(b'\n'):
                    if self.cancelled.is_set():
                        return
                    remaining = self.deadline - _gate_clock()
                    if remaining <= 0:
                        raise TimeoutError('current coordination deadline')
                    self.channel.settimeout(min(remaining / 1e9, 4.0 if raw else remaining / 1e9))
                    part = self.channel.recv(1)
                    if not part:
                        self._finish('peer_channel_closed')
                        return
                    raw.extend(part)
                    if len(raw) > 256:
                        raise ValueError('current coordination request capacity')
                request = json.loads(raw, object_pairs_hook=_gate_unique)
                if type(request) is not dict or set(request) != {'operation'} or request['operation'] not in ('check', 'release'):
                    raise ValueError('nonfixed current coordination operation')
                if request['operation'] == 'release':
                    self._finish('explicit_release')
                    return
                self._send('checked')
            raise ValueError('current coordination request count exceeded')
        except BaseException as exc:
            self._finish(type(exc).__name__ + ': ' + str(exc)[:2048])
        finally:
            self._finish('closed')
            self.channel.close()
            watcher.join(timeout=.2)


class Action(ActionBase):
    def __init__(self, jail, name):
        if name != 'panel-current-lease' or jail.name != 'sshd' or type(jail.actions) is not Actions or type(jail.actions.banManager) is not BanManager or _version.version != _LEASE['version'] or _version.version not in ('1.0.2', '1.1.0'):
            raise ValueError('fixed current coordinator ABI')
        if os.geteuid() != 0 or str(os.getpid()) != _LEASE['manager']['pid'] or pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip() != _LEASE['boot'] or pathlib.Path('/proc/self/stat').read_text().rsplit(') ', 1)[1].split()[19] != _LEASE['manager']['start'] or os.stat('/proc/self/ns/net').st_ino != _LEASE['netns']:
            raise ValueError('current manager instance or namespace changed')
        self.directory = pathlib.Path(__file__).parent
        if _LEASE['format'] != 2 or pathlib.Path(__file__).name != 'current_' + _LEASE['control'] + '.py' or str(self.directory) != str(pathlib.Path(_LEASE['security_dir']) / 'intrusion-legacy-current' / (_LEASE['id'] + '-' + _LEASE['attempt']) / _LEASE['control']):
            raise ValueError('fixed current coordinator source path')
        for p in (self.directory, *self.directory.parents):
            s = p.lstat()
            if not stat.S_ISDIR(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o022:
                raise ValueError('unsafe current coordinator ancestor')
        def read(p, maximum):
            before = p.lstat()
            if not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_gid != 0 or before.st_nlink != 1 or stat.S_IMODE(before.st_mode) != 0o600 or not 1 <= before.st_size <= maximum:
                raise ValueError('unsafe current coordinator evidence')
            fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
            with os.fdopen(fd, 'rb') as f:
                opened = os.fstat(f.fileno());data = f.read(maximum + 1);after = os.fstat(f.fileno())
            fields = lambda s: (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns)
            if len(data) > maximum or any(fields(s) != fields(before) for s in (opened, after, p.lstat())):
                raise ValueError('current coordinator evidence changed')
            return data
        self.module_sha = hashlib.sha256(read(pathlib.Path(__file__), 256 << 10)).hexdigest()
        binding = json.loads(read(self.directory / 'binding.json', 8192), object_pairs_hook=_gate_unique)
        expected = {'format': 1, 'id': _LEASE['id'], 'attempt': _LEASE['attempt'], 'control': _LEASE['control'], 'guard_sha256': _LEASE['guard_sha256'], 'spec_sha256': hashlib.sha256(_LEASE_SPEC_RAW.encode()).hexdigest(), 'module_sha256': self.module_sha}
        if type(binding) is not dict or type(binding.get('format')) is not int or binding != expected or hashlib.sha256(read(pathlib.Path(_LEASE['security_dir']) / 'intrusion.pending.json', 2 << 20)).hexdigest() != _LEASE['guard_sha256']:
            raise ValueError('current coordinator original binding changed')
        if _LEASE['deadline_boottime_ns'] - _LEASE['issued_boottime_ns'] != 30_000_000_000 or not _LEASE['issued_boottime_ns'] <= _gate_clock() < _LEASE['deadline_boottime_ns']:
            raise ValueError('current coordinator monotonic deadline')
        actions = jail.actions
        if list(actions) != ['iptables-multiport'] or type(actions['iptables-multiport']) is not CommandAction:
            raise ValueError('current legacy inventory changed')
        old = actions['iptables-multiport']
        properties = sorted(k for k in dir(old) if not k.startswith('_') and not callable(getattr(old, k)))
        if properties != _LEASE['legacy']['properties'] or any(str(getattr(old, k)) != v for k, v in _LEASE['legacy']['values'].items()):
            raise ValueError('current legacy recipe changed')
        super().__init__(jail, name)
        self._panel_identity = {'format': 2, 'id': _LEASE['id'], 'attempt': _LEASE['attempt'], 'control': _LEASE['control'], 'guard_sha256': _LEASE['guard_sha256'], 'spec_sha256': expected['spec_sha256'], 'module_sha256': self.module_sha, 'pid': str(os.getpid()), 'start': _LEASE['manager']['start'], 'worker_pid': _LEASE['worker_pid'], 'worker_start': _LEASE['worker_start'], 'netns': _LEASE['netns'], 'deadline_boottime_ns': _LEASE['deadline_boottime_ns']}
        self._panel_legacy = old
        self._panel_gate = None
        self._panel_started = False
        self._panel_state = 'prepared'
        self._panel_lock = threading.Lock()
        self.worker_pidfd = os.pidfd_open(int(_LEASE['worker_pid']))
        if pathlib.Path('/proc/%s/stat' % _LEASE['worker_pid']).read_text().rsplit(') ',1)[1].split()[19] != _LEASE['worker_start']:
            os.close(self.worker_pidfd)
            raise ValueError('current coordinator worker lifetime changed')
        # Keep original mapping references alive for in-flight legacy iterators.
        actions._actions = OrderedDict(actions._actions)
        threading.Thread(target=self._panel_unstarted_watch, name='panel-current-unstarted', daemon=True).start()

    def _panel_remove(self, reason):
        self._panel_state = reason
        current = self._jail.actions._actions
        if current.get(self._name) is self:
            self._jail.actions._actions = OrderedDict((k,v) for k,v in current.items() if k != self._name)

    def _panel_unstarted_watch(self):
        while _gate_clock() < _LEASE['deadline_boottime_ns']:
            if self._panel_started:
                return
            ready, _, _ = select.select([self.worker_pidfd], [], [], .02)
            if ready:
                # Constructor returns before Actions.add publishes the instance.
                # Wait for that exact instance rather than miss the publication.
                if self._jail.actions._actions.get(self._name) is self:
                    self._panel_remove('peer_gone_before_begin');os.close(self.worker_pidfd);return
        if not self._panel_started:
            self._panel_remove('unstarted_deadline');os.close(self.worker_pidfd)

    def _panel_begin(self):
        with self._panel_lock:
            if self._panel_started or self._panel_state != 'prepared':
                return self._panel_state
            self._panel_started = True
        def run():
            channel = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                channel.settimeout(4)
                address = 'panel-current-' + hashlib.sha256((_LEASE['id']+':'+_LEASE['attempt']+':'+_LEASE['control']).encode()).hexdigest()[:48]
                channel.connect('\0' + address)
                pid, uid, gid = struct.unpack('3i', channel.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                if str(pid) != _LEASE['worker_pid'] or uid != 0 or gid != 0 or pathlib.Path('/proc/%d/stat' % pid).read_text().rsplit(') ',1)[1].split()[19] != _LEASE['worker_start']:
                    raise ValueError('current coordinator peer identity')
                path = pathlib.Path('/proc/%d/exe' % pid)
                if os.readlink(path) != _LEASE['worker']['Path']:
                    raise ValueError('current coordinator peer program path changed')
                digest = hashlib.sha256(); size = 0
                with path.open('rb') as program:
                    before = os.fstat(program.fileno())
                    if not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_mode & 0o022 or not 0 < before.st_size <= 128 << 20:
                        raise ValueError('unsafe current coordinator peer program')
                    while True:
                        chunk = program.read(65536)
                        if not chunk: break
                        size += len(chunk)
                        if size > 128 << 20: raise ValueError('peer program capacity')
                        digest.update(chunk)
                    after = os.fstat(program.fileno())
                identity = lambda s: (s.st_dev,s.st_ino,s.st_size,s.st_mode,s.st_uid,s.st_gid,s.st_mtime_ns,s.st_ctime_ns)
                if identity(before) != identity(after) or size != before.st_size or digest.hexdigest() != _LEASE['worker']['SHA256']:
                    raise ValueError('current coordinator peer program changed')
                def frame(phase, rows, labels):
                    actions = self._jail.actions
                    if list(actions) != ['iptables-multiport', self._name] or actions[self._name] is not self or actions['iptables-multiport'] is not self._panel_legacy:
                        raise ValueError('current coordination mapping changed')
                    old = self._panel_legacy
                    properties = sorted(k for k in dir(old) if not k.startswith('_') and not callable(getattr(old, k)))
                    if properties != _LEASE['legacy']['properties'] or any(str(getattr(old, k)) != v for k, v in _LEASE['legacy']['values'].items()):
                        raise ValueError('current coordination recipe changed')
                    return {'format':1,'id':_LEASE['id'],'attempt':_LEASE['attempt'],'control':_LEASE['control'],'guard_sha256':_LEASE['guard_sha256'],'module_sha256':self.module_sha,'phase':phase,'deadline_boottime_ns':_LEASE['deadline_boottime_ns'],'netns':_LEASE['netns'],'pid':str(os.getpid()),'start':_LEASE['manager']['start'],'rows':rows,'wire':{'format':1,'pid':str(os.getpid()),'process_start':_LEASE['manager']['start'],'version':_version.version,'bans':labels}}
                self._panel_gate = _CurrentMembershipLease(self._jail.actions.banManager,channel,_LEASE['deadline_boottime_ns'],self.worker_pidfd,frame,self._panel_remove)
                self._panel_gate.run()
            except BaseException as exc:
                self._panel_remove(type(exc).__name__+': '+str(exc)[:2048]);channel.close()
            finally:
                os.close(self.worker_pidfd)
        threading.Thread(target=run,name='panel-current-hold',daemon=True).start()
        return 'started'

    def start(self): pass
    def ban(self, info): pass
    def unban(self, info): pass
    def stop(self):
        if self._panel_gate is not None:
            self._panel_gate._finish('action_stopped')
