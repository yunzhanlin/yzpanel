"""Fixed in-process current-ticket handoff component; not a normal entry point.

_PANEL is rendered from a validated original Go guard, never constructor/RPC
options. No ticket is created, reinserted, extended or reconstructed. The
controller and independent reconciler are still required around this component.
"""
import copy
import datetime
from collections import OrderedDict
import contextlib
import fcntl
import hashlib
import ipaddress
import math
import os
import pathlib
import re
import selectors
import shutil
import stat
import subprocess
import threading
import time

from fail2ban import version as _version
from fail2ban.server.action import CommandAction
from fail2ban.server.actions import Actions
from fail2ban.server.banmanager import BanManager
from fail2ban.server.mytime import MyTime
from fail2ban.server.ticket import BanTicket


def _panel_exception(exc):
    """Bounded private cause, with an explicit full-message digest if cut."""
    try:
        message = str(exc)
    except Exception:
        return {"type": type(exc).__module__ + "." + type(exc).__qualname__, "message_unavailable": True}
    raw = message.encode("utf-8", "backslashreplace")
    number = getattr(exc, "errno", None)
    return {"type": type(exc).__module__ + "." + type(exc).__qualname__,
            "message": raw[:8192].decode("utf-8", "ignore"), "message_bytes": len(raw),
            "message_sha256": hashlib.sha256(raw).hexdigest(), "message_truncated": len(raw) > 8192,
            "errno": number if type(number) is int else None}


def _panel_unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate original binding field")
        value[key] = item
    return value


class Action(CommandAction):
    def __init__(self, jail, name):
        if _version.version not in ("1.0.2", "1.1.0") or _version.version != _PANEL["version"]:
            raise ValueError("unqualified current-ticket ABI")
        if name != "nftables" or jail.name != "sshd" or type(jail.actions) is not Actions or type(jail.actions.banManager) is not BanManager:
            raise ValueError("fixed current-ticket jail/action required")
        self._panel_directory = pathlib.Path(__file__).parent
        if pathlib.Path(__file__).name != "ticket-action.py" or self._panel_directory.name != _PANEL["id"] + "-" + _PANEL["attempt"] or self._panel_directory.parent.name != "intrusion-backend-ticket-actions":
            raise ValueError("fixed original operation module required")
        self._panel_parents = {}
        self._panel_operation = self._panel_directory.parents[1] / "intrusion-backend-operations" / self._panel_directory.name
        self._panel_recovery = self._panel_directory.parents[1] / "intrusion-backend-recovery" / self._panel_directory.name
        for p in (self._panel_directory, *self._panel_directory.parents, self._panel_operation.parent, self._panel_operation, self._panel_recovery.parent, self._panel_recovery):
            s = p.lstat()
            if not stat.S_ISDIR(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o7022:
                raise ValueError("unsafe original operation ancestor")
            self._panel_parents[str(p)] = (s.st_dev, s.st_ino, s.st_uid, s.st_gid, s.st_mode)
        self._panel_source = self._panel_read_file("ticket-action.py", 256 << 10)
        self._panel_source_sha = hashlib.sha256(self._panel_source).hexdigest()
        self._panel_binding_raw = self._panel_read_file("binding.json", 8192)
        binding = json.loads(self._panel_binding_raw, object_pairs_hook=_panel_unique_object)
        if set(binding) != {"format", "id", "attempt", "guard_sha256", "module_sha256", "arm_sha256", "lease_device", "lease_inode"} or type(binding["format"]) is not int or any(binding.get(k) != _PANEL[k] for k in ("format", "id", "attempt", "guard_sha256")) or binding["module_sha256"] != self._panel_source_sha:
            raise ValueError("original dispatch lease binding changed")
        if any(type(binding[key]) is not int or not 0 <= binding[key] <= (1 << 64) - 1 for key in ("lease_device", "lease_inode")) or binding["lease_inode"] == 0:
            raise ValueError("unknown original lease inode")
        self._panel_lease_identity = binding["lease_device"], binding["lease_inode"]
        self._panel_arm_raw = self._panel_read_file("arm.json", 3 << 20)
        if hashlib.sha256(self._panel_arm_raw).hexdigest() != binding["arm_sha256"]:
            raise ValueError("original independent arm binding changed")
        self._panel_result = None
        self._panel_latched = False
        self._panel_result_raw = None
        self._panel_serial = 0
        self._panel_storage_failed = False
        self._panel_gate = threading.Lock()
        self._panel_native_gate = threading.RLock()
        self._panel_native_program = None
        self._panel_owner_failed = False
        self._panel_origin_raw = None
        self._panel_ready_raw = None
        self._panel_stopped = False
        descriptor = self._panel_open_lease()
        os.close(descriptor)
        self._panel_live()
        if list(jail.actions) != ["iptables-multiport"]:
            raise ValueError("stage must precede any extra/replacement action")
        super().__init__(jail, name)
        for key, value in _PANEL["target"].items():
            if key != "banEpoch":
                setattr(self, key, value)

    def _panel_read_file(self, leaf, maximum):
        if leaf not in ("ticket-action.py", "binding.json", "arm.json", "fence.json", "observation.json", "guard.json", "02-transfer.intent.json", "ticket-handoff.json", "intrusion.pending.json", "target-create.intent.json", "target-origin.json", "target-ready.json", "target-cleanup.intent.json", "target-cleanup.receipt.json", "target-detach.intent.json", "target-detach.resume.json", *('target-detach.resume-%02d.json'%i for i in range(2,17))):
            raise ValueError("nonfixed evidence name")
        for name, old in self._panel_parents.items():
            s = pathlib.Path(name).lstat()
            if (s.st_dev, s.st_ino, s.st_uid, s.st_gid, s.st_mode) != old:
                raise ValueError("original operation ancestor changed")
        parent = self._panel_directory
        if leaf == "intrusion.pending.json":
            parent = self._panel_directory.parents[1]
        elif leaf in ("guard.json", "02-transfer.intent.json"):
            parent = self._panel_operation
        elif leaf in ("arm.json", "fence.json", "observation.json"):
            parent = self._panel_recovery
        p = parent / leaf
        before = p.lstat()
        minimum = 0 if leaf == "target-cleanup.receipt.json" else 1
        if not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_nlink != 1 or stat.S_IMODE(before.st_mode) != 0o600 or not minimum <= before.st_size <= maximum:
            raise ValueError("unsafe original evidence inode")
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as f:
            opened = os.fstat(f.fileno())
            data = f.read(maximum + 1)
            after = os.fstat(f.fileno())
        identity = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        if len(data) > maximum or identity(before) != identity(opened) or identity(before) != identity(after) or identity(before) != identity(p.lstat()):
            raise ValueError("original evidence changed during read")
        return data

    def _panel_nft_identity(self):
        path = pathlib.Path('/usr/sbin/nft')
        if os.path.realpath(shutil.which('nft') or '') != str(path):
            raise ValueError('native action and fixed nft reader use different programs')
        for parent in path.parents:
            s = parent.lstat()
            if not stat.S_ISDIR(s.st_mode) or s.st_uid != 0 or s.st_mode & 0o022:
                raise ValueError('unsafe native nft program ancestor')
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_nlink != 1 or before.st_mode & 0o022 or not before.st_mode & 0o111 or not 0 < before.st_size <= 16 << 20:
            raise ValueError('unsafe native nft program')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, 'rb') as f:
            opened = os.fstat(f.fileno())
            digest = hashlib.sha256()
            size = 0
            while True:
                block = f.read(65536)
                if not block:
                    break
                size += len(block)
                if size > 16 << 20:
                    raise ValueError('native nft program exceeds budget')
                digest.update(block)
            after = os.fstat(f.fileno())
        identity = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        if size != before.st_size or any(identity(s) != identity(before) for s in (opened, after, path.lstat())):
            raise ValueError('native nft program changed during read')
        result = {'path': str(path), 'sha256': digest.hexdigest()}
        if self._panel_native_program is None:
            self._panel_native_program = result
        if self._panel_native_program != result:
            raise ValueError('original native nft program changed')
        return result

    def _panel_nft(self, operation):
        # A closed three-operation protocol. No caller command, shell, script,
        # address or retry is accepted here. Each original child is reaped.
        choices = {'tables': ['-j', 'list', 'tables'],
                   'table': ['-j', 'list', 'table', 'inet', _PANEL['policy']['table']],
                   'create': ['create', 'table', 'inet', _PANEL['policy']['table']]}
        if operation not in choices:
            raise ValueError('nonfixed target ownership operation')
        native = self._panel_nft_identity()
        p = subprocess.Popen([native['path'], *choices[operation]], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, close_fds=True)
        data = bytearray()
        selector = selectors.DefaultSelector()
        selector.register(p.stdout, selectors.EVENT_READ)
        until = time.monotonic() + 4
        try:
            while True:
                remaining = until - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError('original target ownership command deadline; not retried')
                if not selector.select(remaining):
                    continue
                chunk = os.read(p.stdout.fileno(), min(8192, (64 << 10) + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
                if len(data) > 64 << 10:
                    raise ValueError('fixed target ownership reply capacity')
            code = p.wait(timeout=max(.001, until - time.monotonic()))
            if code != 0:
                raise RuntimeError('original target ownership command failed: ' + bytes(data).decode('utf-8', 'backslashreplace')[:8192])
            self._panel_nft_identity()
            return bytes(data).decode('utf-8')
        finally:
            selector.close()
            p.stdout.close()
            if p.poll() is None:
                p.kill()
                p.wait()

    def _panel_target_image(self):
        directory = self._panel_nft('tables')
        doc = json.loads(directory, object_pairs_hook=_panel_unique_object)
        if set(doc) != {'nftables'} or type(doc['nftables']) is not list or len(doc['nftables']) > 4096:
            raise ValueError('unknown complete target directory')
        found = []
        for item in doc['nftables']:
            if type(item) is not dict or len(item) != 1:
                raise ValueError('unknown target directory object')
            if 'metainfo' in item:
                continue
            value = item.get('table')
            if type(value) is not dict or set(value) != {'family', 'name', 'handle'} or type(value['handle']) is not int or not 0 < value['handle'] < 1 << 53:
                raise ValueError('unknown complete target table identity')
            if value['family'] == 'inet' and value['name'] == _PANEL['policy']['table']:
                found.append(value['handle'])
        if not found:
            return directory, None, None
        if len(found) != 1:
            raise ValueError('duplicate target table')
        image = self._panel_nft('table')
        projection = self._panel_target_projection(image)
        if projection['table']['handle'] != found[0]:
            raise ValueError('target directory/table changed')
        return directory, image, projection

    def _panel_target_projection(self, image):
        policy = _PANEL['policy']
        doc = json.loads(image, object_pairs_hook=_panel_unique_object)
        if len(image.encode()) > 24 << 10 or set(doc) != {'nftables'} or type(doc['nftables']) is not list or not 1 <= len(doc['nftables']) <= 16:
            raise ValueError('unknown fixed target image')
        result, sets, rules, addresses = {}, set(), set(), set()
        for item in doc['nftables']:
            if type(item) is not dict or len(item) != 1:
                raise ValueError('unknown target object')
            kind, value = next(iter(item.items()))
            if kind == 'metainfo':
                continue
            if type(value) is not dict or type(value.get('handle')) is not int or not 0 < value['handle'] < 1 << 53 or value.get('family') != 'inet':
                raise ValueError('unknown target object handle')
            projected = copy.deepcopy(value)
            if kind == 'table':
                if set(value) != {'family', 'name', 'handle'} or value['name'] != policy['table']:
                    raise ValueError('unknown target table shape')
                key = 'table'
            else:
                if value.get('table') != policy['table']:
                    raise ValueError('foreign target object')
                if kind == 'chain':
                    if set(value) != {'family','table','name','handle','type','hook','prio','policy'} or value['name'] != policy['chain'] or (value['type'],value['hook'],value['prio'],value['policy']) != ('filter','input',-1,'accept'):
                        raise ValueError('unknown target chain shape')
                    key = 'chain'
                elif kind == 'set':
                    name = value.get('name')
                    if set(value)-{'family','table','name','handle','type','elem'} or not {'family','table','name','handle','type'} <= set(value) or name not in (policy['ipv4_set'],policy['ipv6_set']) or value['type'] != ('ipv4_addr' if name == policy['ipv4_set'] else 'ipv6_addr'):
                        raise ValueError('unknown target set shape')
                    values = value.get('elem',[])
                    if type(values) is not list:
                        raise ValueError('unknown target set values')
                    for label in values:
                        address = ipaddress.ip_address(label)
                        if type(label) is not str or str(address) != label or getattr(address,'ipv4_mapped',None) is not None or '%' in label or address in addresses or (address.version==4) != (name==policy['ipv4_set']):
                            raise ValueError('unknown target address')
                        addresses.add(address)
                    projected.pop('elem',None)
                    sets.add(name)
                    key = 'set:'+name
                elif kind == 'rule':
                    if set(value) != {'family','table','chain','handle','expr'} or value['chain'] != policy['chain'] or type(value['expr']) is not list or len(value['expr']) != 3:
                        raise ValueError('unknown target rule shape')
                    a,b,c = value['expr']
                    match = a.get('match') if type(a) is dict else None
                    wanted = policy['ports'][0] if len(policy['ports'])==1 else {'set':policy['ports']}
                    if a != {'match':{'op':'==','left':{'payload':{'protocol':'tcp','field':'dport'}},'right':wanted}}:
                        raise ValueError('unknown target port rule')
                    name = None
                    for family,setname in [('ip',policy['ipv4_set']),('ip6',policy['ipv6_set'])]:
                        if b == {'match':{'op':'==','left':{'payload':{'protocol':family,'field':'saddr'}},'right':'@'+setname}}:
                            name = setname
                            if c not in ({'reject':{'type':'icmp' if family=='ip' else 'icmpv6','expr':'port-unreachable'}},{'reject':{'type':'icmpx','expr':'port-unreachable'}}):
                                raise ValueError('unknown target verdict')
                    if name is None:
                        raise ValueError('unknown target source rule')
                    rules.add(name)
                    key = 'rule:'+name
                else:
                    raise ValueError('unknown target object kind')
            if key in result:
                raise ValueError('duplicate target object identity')
            result[key] = projected
        if 'table' not in result or sets != rules or sets and 'chain' not in result or len(addresses)>512:
            raise ValueError('incomplete fixed target image')
        return result

    def _panel_owner_write(self, leaf, value):
        self._panel_storage_failed = True
        raw = (json.dumps(value,sort_keys=True,separators=(',',':'))+'\n').encode()
        if leaf not in ('target-create.intent.json','target-origin.json','target-ready.json') or len(raw)>128<<10:
            raise ValueError('fixed target ownership evidence capacity')
        # Revalidate original ancestors before O_EXCL publication.
        self._panel_read_file('binding.json',8192)
        fd = os.open(self._panel_directory/leaf,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
        with os.fdopen(fd,'wb') as f:
            f.write(raw);f.flush();os.fsync(f.fileno())
        fd = os.open(self._panel_directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
        try:os.fsync(fd)
        finally:os.close(fd)
        self._panel_storage_failed = False
        return raw

    def _panel_owner_before(self, create=False):
        self._panel_live(dispatch=False)
        # Published by Root while holding the original dispatch EX. Missing,
        # damaged or ambiguous cleanup is never permission to recreate/repair.
        if os.path.lexists(self._panel_directory / 'target-cleanup.intent.json'):
            raise ValueError('original target cleanup quarantined; native callbacks disabled')
        if self._panel_owner_failed or self._panel_stopped:
            raise ValueError('original target operation failed or stopped; not replayed')
        directory,image,projection = self._panel_target_image()
        if self._panel_origin_raw is None:
            if any(os.path.lexists(self._panel_directory/n) for n in ('target-create.intent.json','target-origin.json','target-ready.json')) or image is not None:
                raise ValueError('unclaimed target or incomplete original creation; not adopted')
            if not create:
                return None
            self._panel_dispatch_fence()
            common = {'format':1,'id':_PANEL['id'],'attempt':_PANEL['attempt'],'guard_sha256':_PANEL['guard_sha256'],'module_sha256':self._panel_source_sha}
            intent = {**common,'operation':'exclusive-create-table','table':_PANEL['policy']['table'],'before':directory,'before_sha256':hashlib.sha256(directory.encode()).hexdigest(),'native':self._panel_nft_identity(),'netns':os.stat('/proc/self/ns/net').st_ino,'boot':_PANEL['boot'],'pid':_PANEL['pid'],'start':_PANEL['start']}
            self._panel_owner_failed = True
            create_raw = self._panel_owner_write('target-create.intent.json',intent)
            self._panel_dispatch_fence()
            self._panel_nft('create')
            _,image,projection = self._panel_target_image()
            if projection is None or set(projection)!={'table'}:
                raise ValueError('exclusive target creation did not yield one empty original table')
            origin = {**common,'create_intent_sha256':hashlib.sha256(create_raw).hexdigest(),'image':image,'image_sha256':hashlib.sha256(image.encode()).hexdigest()}
            self._panel_origin_raw = self._panel_owner_write('target-origin.json',origin)
            return projection
        if self._panel_read_file('target-origin.json',128<<10) != self._panel_origin_raw:
            raise ValueError('original target origin changed')
        origin = json.loads(self._panel_origin_raw,object_pairs_hook=_panel_unique_object)
        old = self._panel_target_projection(origin['image'])
        if projection is None or any(projection.get(k)!=v for k,v in old.items()):
            raise ValueError('original target table replaced or absent')
        if self._panel_ready_raw is not None:
            if self._panel_read_file('target-ready.json',128<<10)!=self._panel_ready_raw:
                raise ValueError('original target ready image changed')
            ready = json.loads(self._panel_ready_raw,object_pairs_hook=_panel_unique_object)
            if any(projection.get(k)!=v for k,v in self._panel_target_projection(ready['image']).items()):
                raise ValueError('original target object replaced or policy changed')
        return projection

    @contextlib.contextmanager
    def _panel_native_window(self):
        # Acquire SH BEFORE the object gate. A reconciler holding the original
        # EX can subsequently enter the gate without a queued writer owning it.
        descriptor = self._panel_open_lease()
        try:
            fcntl.flock(descriptor,fcntl.LOCK_SH)
            self._panel_lease_check(descriptor)
            with self._panel_native_gate:
                yield
        finally:
            fcntl.flock(descriptor,fcntl.LOCK_UN)
            os.close(descriptor)

    def ban(self, aInfo, cmd='<actionban>'):
        # CommandAction.reban in both qualified ABIs delegates with this second
        # argument. Preserve it while refusing any caller-selected command.
        if cmd not in ('<actionban>', '<actionreban>'):
            raise ValueError('nonfixed native ban operation')
        with self._panel_native_window():
            self._panel_owner_before(create=True)
            self._panel_owner_failed = True
            result = super().ban(aInfo, cmd)
            _,image,projection = self._panel_target_image()
            origin = json.loads(self._panel_origin_raw,object_pairs_hook=_panel_unique_object)
            if projection is None or projection['table'] != self._panel_target_projection(origin['image'])['table']:
                raise ValueError('native ban changed original target table')
            if self._panel_ready_raw is None:
                ready = {'format':1,'id':_PANEL['id'],'attempt':_PANEL['attempt'],'guard_sha256':_PANEL['guard_sha256'],'module_sha256':self._panel_source_sha,'origin_sha256':hashlib.sha256(self._panel_origin_raw).hexdigest(),'image':image,'image_sha256':hashlib.sha256(image.encode()).hexdigest()}
                self._panel_ready_raw = self._panel_owner_write('target-ready.json',ready)
            self._panel_owner_failed = False
            return result

    def unban(self, aInfo):
        with self._panel_native_window():
            if self._panel_owner_before() is None:return None
            self._panel_owner_failed = True
            result = super().unban(aInfo)
            self._panel_owner_failed = False
            return result

    def flush(self):
        with self._panel_native_window():
            if self._panel_owner_before() is None:return True
            self._panel_owner_failed = True
            result = super().flush()
            self._panel_owner_failed = False
            return result

    def start(self):
        # On-demand stock ban starts the already exclusively created table.
        with self._panel_native_window():
            self._panel_owner_before()
            return True

    def consistencyCheck(self, beforeRepair=None):
        # Inspection only. Never let a stale object's stock repair recreate a
        # replaced same-name table. Full kernel policy is checked by Root too.
        with self._panel_native_window():
            self._panel_owner_before()
            return True

    def stop(self):
        with self._panel_native_window():
            if self._panel_stopped:return True
            if self._panel_owner_before() is None:return True
            self._panel_owner_failed = True
            result = super().stop()
            _,image,_ = self._panel_target_image()
            if image is not None:raise ValueError('original target stop did not remove its complete table')
            self._panel_stopped = True
            self._panel_owner_failed = False
            return result

    def _panel_lease_check(self, descriptor):
        if self._panel_read_file("binding.json", 8192) != self._panel_binding_raw:
            raise ValueError("original dispatch binding replaced")
        p = self._panel_directory / "dispatch.lock"
        for s in (p.lstat(), os.fstat(descriptor)):
            if not stat.S_ISREG(s.st_mode) or stat.S_IMODE(s.st_mode) != 0o600 or s.st_size != 0 or s.st_uid != 0 or s.st_gid != 0 or s.st_nlink != 1 or (s.st_dev, s.st_ino) != self._panel_lease_identity:
                raise ValueError("original dispatch lease inode replaced")

    def _panel_open_lease(self):
        # Opening never creates/repairs a lock. Its original inode is sealed
        # before this module can be registered, not selected by a later caller.
        self._panel_read_file("binding.json", 8192)
        p = self._panel_directory / "dispatch.lock"
        s = p.lstat()
        if not stat.S_ISREG(s.st_mode):
            raise ValueError("dispatch lease is not the original regular file")
        descriptor = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        try:
            self._panel_lease_check(descriptor)
        except BaseException:
            os.close(descriptor)
            raise
        return descriptor

    def _panel_live(self, dispatch=True):
        if os.geteuid() != 0 or str(os.getpid()) != _PANEL["pid"] or pathlib.Path("/proc/sys/kernel/random/boot_id").read_text() != _PANEL["boot"] + "\n":
            raise ValueError("original daemon/boot changed")
        raw = pathlib.Path("/proc/self/stat").read_text()
        if raw.rsplit(") ", 1)[1].split()[19] != _PANEL["start"]:
            raise ValueError("original process lifetime changed")
        if hashlib.sha256(self._panel_read_file("guard.json", 2 << 20)).hexdigest() != _PANEL["guard_sha256"]:
            raise ValueError("original complete guard changed")
        if dispatch and hashlib.sha256(self._panel_read_file("intrusion.pending.json", 2 << 20)).hexdigest() != _PANEL["guard_sha256"]:
            raise ValueError("original pending guard closed or changed")
        if self._panel_read_file("arm.json", 3 << 20) != self._panel_arm_raw:
            raise ValueError("original independent arm changed")
        if hasattr(self, "_panel_source") and self._panel_read_file("ticket-action.py", 256 << 10) != self._panel_source:
            raise ValueError("original compiled module changed")
        if dispatch and hasattr(self, "_panel_held_lease"):
            self._panel_lease_check(self._panel_held_lease)
        if dispatch:
            self._panel_dispatch_fence()

    def _panel_dispatch_fence(self):
        # This check is also repeated after the durable per-ticket intent.
        # The SH lease, not a check alone, prevents writes after EX drain.
        for p in (self._panel_recovery.parent, self._panel_recovery):
            s = p.lstat()
            if not stat.S_ISDIR(s.st_mode) or s.st_uid != 0 or stat.S_IMODE(s.st_mode) != 0o700:
                raise ValueError("unsafe independent recovery evidence")
        if any(os.path.lexists(self._panel_recovery / leaf) for leaf in ("fence.json", "observation.json")):
            raise ValueError("independent observer already fenced dispatch")

    def _panel_actions(self):
        actions = self._jail.actions
        if type(actions) is not Actions or list(actions) != ["iptables-multiport", "nftables"] or actions["nftables"] is not self:
            raise ValueError("current complete action inventory changed")
        old = actions["iptables-multiport"]
        if type(old) is not CommandAction:
            raise ValueError("original legacy action replaced")
        for action, values, properties in ((old, _PANEL["legacy"]["values"], _PANEL["legacy"]["properties"]),
                                          (self, _PANEL["target"], sorted((*_PANEL["target"], "ESCAPE_CRE", "ESCAPE_VN_CRE")))):
            keys = sorted(k for k in dir(action) if not k.startswith("_") and not callable(getattr(action, k)))
            if keys != properties or any(str(getattr(action, k)) != v for k, v in values.items()):
                raise ValueError("current complete action recipe changed")
        return actions

    def _panel_detach(self):
        return self._panel_detach_exchange(False)

    def _panel_resume_detach(self):
        return self._panel_detach_exchange(True)

    def _panel_continue_detach(self, control):
        return self._panel_detach_exchange(True, control)

    def _panel_resume_names(self):
        allowed = ('target-detach.resume.json', *('target-detach.resume-%02d.json'%i for i in range(2,17)))
        names = []
        count = 0
        with os.scandir(self._panel_directory) as entries:
            for entry in entries:
                count += 1
                if count > 64:
                    raise ValueError('original action directory exceeds fixed inventory capacity')
                if entry.name.startswith('target-detach.resume'):
                    if entry.name not in allowed:
                        raise ValueError('unknown reserved resume record name')
                    names.append(entry.name)
        return tuple(sorted(names))

    def _panel_resume_chain(self, raw, decision):
        names = self._panel_resume_names()
        allowed = ('target-detach.resume.json', *('target-detach.resume-%02d.json'%i for i in range(2,17)))
        if set(names) != set(allowed[:len(names)]):
            raise ValueError('original resume chain has a gap')
        def canonical_time(value):
            if type(value) is not str or re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z',value) is None:
                raise ValueError('noncanonical resume time')
            datetime.datetime.fromisoformat(value[:-1]+'+00:00')
            fraction = value[20:-1] if value[19:20]=='.' else ''
            if fraction.endswith('0'):
                raise ValueError('noncanonical resume fraction')
            return value[:19],fraction.ljust(9,'0')
        nodes = []
        seen = set()
        prior_time = canonical_time(decision['at'])
        for sequence,leaf in enumerate(allowed[:len(names)],1):
            data = self._panel_read_file(leaf,8192)
            value = json.loads(data,object_pairs_hook=_panel_unique_object)
            fields = {'format','id','attempt','control_id','decision_sha256','current_phase_sha256','netns','at'}
            if sequence > 1:
                fields |= {'sequence','previous_control_id','previous_sha256'}
            if type(value) is not dict or set(value) != fields or type(value['format']) is not int or value['format'] != (1 if sequence==1 else 2) or any(value[k] != _PANEL[k] for k in ('id','attempt')) or type(value['control_id']) is not str or re.fullmatch('[0-9a-f]{32}',value['control_id']) is None or value['control_id'] in (_PANEL['id'],_PANEL['attempt']) or value['control_id'] in seen or value['decision_sha256'] != hashlib.sha256(raw).hexdigest() or type(value['current_phase_sha256']) is not str or re.fullmatch('[0-9a-f]{64}',value['current_phase_sha256']) is None or type(value['netns']) is not int or value['netns'] != decision['netns']:
                raise ValueError('resume chain not bound to this original decision')
            if sequence > 1 and (type(value['sequence']) is not int or value['sequence'] != sequence or value['previous_control_id'] != nodes[-1]['intent']['control_id'] or value['previous_sha256'] != nodes[-1]['sha256']):
                raise ValueError('original resume predecessor binding changed')
            current_time = canonical_time(value['at'])
            if current_time < prior_time:
                raise ValueError('resume chain time moved backwards')
            prior_time = current_time
            seen.add(value['control_id'])
            nodes.append({'leaf':leaf,'raw':data,'intent':value,'sha256':hashlib.sha256(data).hexdigest()})
        if self._panel_resume_names() != names:
            raise ValueError('original resume chain inventory changed')
        return nodes

    def _panel_detach_exchange(self, resuming, control=None):
        """Detach only this original object after Root's durable decision.

        Never call delaction/stop/flush or mutate the live OrderedDict: an
        Actions worker may already own its iterator. The old mapping remains
        intact, and its old self references remain cleanup-quarantined. No
        BanManager lock is acquired: an in-flight ticket can be between its
        legacy action and its quarantined target callback.
        """
        if type(resuming) is not bool or not resuming and control is not None:
            raise ValueError('nonfixed detach operation')
        if not self._panel_gate.acquire(False):
            raise ValueError('original handoff still in progress')
        descriptor = None
        try:
            if getattr(self, '_panel_detach_latched', False):
                raise ValueError('original detach already attempted; observe only')
            descriptor = self._panel_open_lease()
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            self._panel_lease_check(descriptor)
            with self._panel_native_gate:
                self._panel_live(dispatch=False)
                raw = self._panel_read_file('target-detach.intent.json', 8192)
                decision = json.loads(raw, object_pairs_hook=_panel_unique_object)
                fields = {'format','id','attempt','guard_sha256','module_sha256','arm_sha256','fence_sha256','observation_sha256','cleanup_intent_sha256','cleanup_receipt_sha256','cleanup_receipt_state','historical_cleanup_confirmed','continuation_basis','current_phase_sha256','netns','at'}
                if type(decision) is not dict or set(decision) != fields or type(decision['format']) is not int or decision['format'] != 1 or any(decision[k] != _PANEL[k] for k in ('id','attempt','guard_sha256')) or decision['module_sha256'] != self._panel_source_sha or type(decision['netns']) is not int or decision['netns'] != os.stat('/proc/self/ns/net').st_ino:
                    raise ValueError('detach decision not bound to this original object')
                digest = lambda b: hashlib.sha256(b).hexdigest()
                resume_raw = None
                resume = None
                chain = []
                if resuming:
                    chain = self._panel_resume_chain(raw,decision)
                    if not chain:
                        raise ValueError('missing original resume chain')
                    if control is None:
                        if len(chain) != 1:
                            raise ValueError('original resume superseded by explicit continuation; observe only')
                    elif type(control) is not str or re.fullmatch('[0-9a-f]{32}',control) is None or len(chain) < 2 or chain[-1]['intent']['control_id'] != control:
                        raise ValueError('resume control superseded or not the explicit latest control')
                    resume_raw = chain[-1]['raw']
                    resume = chain[-1]['intent']
                elif self._panel_resume_names():
                    # Root published this fence while holding the same EX.
                    # A queued original RPC can never overtake explicit resume.
                    raise ValueError('original detach superseded by explicit resume; observe only')
                for key, leaf, limit in (('arm_sha256','arm.json',3<<20),('fence_sha256','fence.json',8192),('observation_sha256','observation.json',8192),('cleanup_intent_sha256','target-cleanup.intent.json',8192)):
                    if decision[key] != digest(self._panel_read_file(leaf, limit)):
                        raise ValueError('original detach decision evidence changed')
                state = decision['cleanup_receipt_state']
                confirmed = decision['historical_cleanup_confirmed']
                basis = 'original_receipt_and_current_legacy_coverage' if confirmed else 'current_absence_and_legacy_coverage_not_commit_history'
                if type(confirmed) is not bool or state not in ('confirmed','partial_unknown','missing') or confirmed != (state == 'confirmed') or decision['continuation_basis'] != basis:
                    raise ValueError('unknown cleanup history cannot become confirmed')
                if state == 'missing':
                    if decision['cleanup_receipt_sha256'] != '' or os.path.lexists(self._panel_directory/'target-cleanup.receipt.json'):
                        raise ValueError('original missing cleanup receipt changed')
                elif decision['cleanup_receipt_sha256'] != digest(self._panel_read_file('target-cleanup.receipt.json',8192)):
                    raise ValueError('original cleanup receipt changed')
                actions = self._panel_actions()
                original = actions._actions
                if type(original) is not OrderedDict or list(original) != ['iptables-multiport','nftables'] or original['nftables'] is not self or hasattr(actions, '_reload_actions'):
                    raise ValueError('original action registry changed or reload active')
                legacy = original['iptables-multiport']
                manager = actions.banManager
                if type(manager) is not BanManager:
                    raise ValueError('original BanManager ABI changed')
                replacement = OrderedDict((('iptables-multiport', legacy),))
                # Both observations are read-only. Root also checks complete
                # legacy/kernel/config/timing before and after the RPC.
                if self._panel_target_image()[1] is not None:
                    raise ValueError('target reappeared before action detachment')
                self._panel_actions()
                if self._panel_read_file('target-detach.intent.json',8192) != raw or actions._actions is not original or actions.banManager is not manager:
                    raise ValueError('original detach boundary changed')
                if resuming:
                    if self._panel_resume_chain(raw,decision) != chain:
                        raise ValueError('original resume control changed')
                elif self._panel_resume_names():
                    raise ValueError('original detach superseded by explicit resume; observe only')
                if os.path.lexists(self._panel_directory/'target-detach.result.json'):
                    raise ValueError('original detach result already exists; observe only')
                self._panel_detach_latched = True
                # Single reference exchange; do not clear the old mapping or
                # touch any ticket/epoch/started flag/native command.
                actions._actions = replacement
                if actions._actions is not replacement or list(original) != ['iptables-multiport','nftables'] or original['iptables-multiport'] is not legacy or original['nftables'] is not self:
                    raise ValueError('detach registry exchange conflicted')
                result = {'format':1,'id':_PANEL['id'],'attempt':_PANEL['attempt'],
                          'decision_sha256':digest(raw),'module_sha256':self._panel_source_sha,
                          'pid':_PANEL['pid'],'start':_PANEL['start'],'netns':decision['netns'],
                          'state':'exact_original_target_action_detached_legacy_retained',
                          'before_mapping':id(original),'after_mapping':id(replacement),
                          'legacy_object':id(legacy),'old_mapping_unchanged':True,
                          'native_called':False,'tickets_mutated':False}
                if resuming:
                    result['format'] = 2
                    result['resume'] = {'control_id':resume['control_id'],'intent_sha256':digest(resume_raw)}
                encoded = (json.dumps(result,sort_keys=True,separators=(',',':'))+'\n').encode()
                fd = os.open(self._panel_directory/'target-detach.result.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o600)
                with os.fdopen(fd,'wb') as f:
                    f.write(encoded);f.flush();os.fsync(f.fileno())
                fd = os.open(self._panel_directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
                try:os.fsync(fd)
                finally:os.close(fd)
                return result
        finally:
            if descriptor is not None:
                fcntl.flock(descriptor,fcntl.LOCK_UN)
                os.close(descriptor)
            self._panel_gate.release()

    def _panel_snapshot(self, manager):
        # Caller holds the actual non-reentrant BanManager lock. Do not call
        # getTicketByID: despite its name that method POPS the original ticket.
        live = manager._BanManager__banList
        if type(live) is not dict or len(live) > 512:
            raise ValueError("complete current-ticket capacity/ABI")
        rows = []
        default = manager.getBanTime()
        for key, ticket in live.items():
            if type(ticket) is not BanTicket or ticket.getID() != key or not ticket.banned:
                raise ValueError("current map does not contain an actual banned ticket")
            ip = str(ticket.getID())
            addr = ipaddress.ip_address(ip)
            if str(addr) != ip or addr.version == 6 and addr.ipv4_mapped is not None:
                raise ValueError("noncanonical actual ticket address")
            start, duration, end = ticket.getTime(), ticket.getBanTime(default), ticket.getEndOfBanTime(default)
            if type(start) not in (int, float) or not math.isfinite(start) or type(duration) is not int or duration == 0 or duration < -1 or duration > (1 << 53) - 1 or type(end) not in (int, float) or not math.isfinite(end):
                raise ValueError("unknown actual ticket lifetime")
            row = {"ip": ip, "object": id(ticket), "start": start, "duration": duration, "end": end,
                   "bancount": ticket.getBanCount(), "epoch": ticket.banEpoch, "banned": ticket.banned, "restored": ticket.restored}
            label = "%s \t%s + %d = %s" % (ip, MyTime.time2str(start), duration, MyTime.time2str(end))
            rows.append((key, ticket, row, label))
        return sorted(rows, key=lambda row: (ipaddress.ip_address(row[2]["ip"]).version, int(ipaddress.ip_address(row[2]["ip"]))))

    def _panel_save(self, record):
        # Latch every persistence/validation error, including a changed receipt
        # detected before open. None can trigger a second save in the catch.
        self._panel_storage_failed = True
        raw = (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode()
        if len(raw) > 256 << 10:
            raise ValueError("fixed current-ticket receipt capacity")
        final = self._panel_directory / "ticket-handoff.json"
        if self._panel_result_raw is None:
            name = final
        else:
            if self._panel_read_file("ticket-handoff.json", 256 << 10) != self._panel_result_raw:
                raise ValueError("original current-ticket receipt changed")
            name = self._panel_directory / (".ticket-handoff-%03d" % self._panel_serial)
        self._panel_serial += 1
        # A failed write/sync/rename has an ambiguous durable outcome. Do not
        # catch it as an action error and attempt another save in this attempt.
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        if name != final:
            os.replace(name, final)
        fd = os.open(self._panel_directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        self._panel_result_raw = raw
        self._panel_result = copy.deepcopy(record)
        self._panel_storage_failed = False

    def _panel_read(self):
        # Original result only. No sampling, updates or native action on read.
        self._panel_live(dispatch=False)
        if self._panel_result_raw is None or self._panel_read_file("ticket-handoff.json", 256 << 10) != self._panel_result_raw:
            raise ValueError("original current-ticket result unavailable")
        return copy.deepcopy(self._panel_result)

    def _panel_handoff(self):
        with self._panel_gate:
            if self._panel_latched:
                return self._panel_read()
            self._panel_latched = True
            descriptor = self._panel_open_lease()
            try:
                fcntl.flock(descriptor, fcntl.LOCK_SH)
                self._panel_held_lease = descriptor
                self._panel_lease_check(descriptor)
                return self._panel_transfer_once()
            finally:
                if hasattr(self, "_panel_held_lease"):
                    del self._panel_held_lease
                fcntl.flock(descriptor, fcntl.LOCK_UN)
                os.close(descriptor)

    def _panel_transfer_once(self):
        self._panel_live()
        intent = json.loads(self._panel_read_file("02-transfer.intent.json", 2 << 20), object_pairs_hook=_panel_unique_object)
        if set(intent) != {"format", "id", "attempt", "guard_sha256", "step", "at"} or any(intent.get(k) != _PANEL[k] for k in ("format", "id", "attempt", "guard_sha256")) or intent["step"] != "transfer":
            raise ValueError("original transfer intent missing or changed")
        actions = self._panel_actions()
        manager = actions.banManager
        if type(manager) is not BanManager:
            raise ValueError("actual BanManager replaced")
        record = {"format": 1, "id": _PANEL["id"], "attempt": _PANEL["attempt"], "guard_sha256": _PANEL["guard_sha256"],
                  "module_sha256": self._panel_source_sha, "state": "applying", "tickets": [], "completed": [], "dispatching": None}
        with manager._BanManager__lock:
            rows = self._panel_snapshot(manager)
            if sorted(row[3] for row in rows) != sorted(_PANEL["bans"]):
                raise ValueError("current tickets differ from the original dispatch observation")
            record["tickets"] = [row[2] for row in rows]
            self._panel_save(record)  # Complete intent before any native command.
            try:
                for key, ticket, before, _ in rows:
                    self._panel_live()
                    self._panel_actions()
                    if manager._BanManager__banList.get(key) is not ticket or ticket.getEndOfBanTime(manager.getBanTime()) < MyTime.time():
                        raise ValueError("actual ticket replaced or naturally expired before dispatch")
                    record["dispatching"] = before["ip"]
                    self._panel_save(record)
                    self._panel_dispatch_fence()
                    # The ActionInfo encloses THIS live BanTicket. In particular
                    # no call to addBanTicket/setBanTime/getTicketByID is made.
                    self.reban(Actions.ActionInfo(ticket, self._jail))
                    if [row[2] for row in self._panel_snapshot(manager)] != record["tickets"]:
                        raise ValueError("actual ticket identity or lifetime changed during dispatch")
                    record["completed"].append(before["ip"])
                    record["dispatching"] = None
                    self._panel_save(record)
                self._panel_live()
                self._panel_actions()
                record["state"] = "transferred"
            except Exception as exc:
                if self._panel_storage_failed:
                    raise
                record["state"] = "needs_attention"
                record["error"] = _panel_exception(exc)
                # Do not erase dispatching: it identifies an unknown outcome.
                self._panel_save(record)
                self._logSys.error("Original current-ticket handoff needs attention: %s", exc, exc_info=True)
                return self._panel_read()
            self._panel_save(record)
        return self._panel_read()
