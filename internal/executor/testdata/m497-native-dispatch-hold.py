"""Private QA: hold ONE original daemon source-read event until its own fence.

Other processes' opens are allowed. No native command, file replacement, timer
restart, artificial SSH event or production fault parameter is introduced.
"""
import ctypes
import fcntl
import hashlib
import json
import os
import pathlib
import re
import select
import stat
import struct
import sys
import time
import traceback


def main():
    base = pathlib.Path('/var/lib/panel-m493-qa/native-ticket-drain-v4')
    module, pid, start = pathlib.Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
    assert len(sys.argv) == 4 and os.geteuid() == 0 and os.uname().nodename == 'lima-panel-backend-m493-debian12'
    assert pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip() == '3ae4fe33-de61-4a02-8021-b042a1a88257'
    for ns in ['net', 'pid', 'mnt']:
        assert os.environ['PANEL_OWNED_M497_HOST_' + ns.upper()] != os.readlink('/proc/self/ns/' + ns)
    assert re.fullmatch('[0-9a-f]{32}-[0-9a-f]{32}', module.parent.name)
    assert module == base/'security/intrusion-backend-ticket-actions'/module.parent.name/'ticket-action.py'
    assert process_start_ticks(pid) == start
    before = module.lstat()
    assert stat.S_ISREG(before.st_mode) and before.st_uid == 0 and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == 0o600
    binding = json.loads((module.parent/'binding.json').read_text())
    assert hashlib.sha256(module.read_bytes()).hexdigest() == binding['module_sha256']
    receipt = module.parent/'ticket-handoff.json'
    recovery = base/'security/intrusion-backend-recovery'/module.parent.name
    fence, observation = recovery/'fence.json', recovery/'observation.json'
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
    libc.fanotify_init.restype = ctypes.c_int
    libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
    libc.fanotify_mark.restype = ctypes.c_int
    group = libc.fanotify_init(0x1 | 0x2 | 0x4, os.O_RDONLY | os.O_CLOEXEC)
    if group < 0:
        raise OSError(ctypes.get_errno(), 'private fanotify_init')
    result = {'passed': False, 'original_pid': pid, 'original_start': start,
              'watched_inode': {'dev': before.st_dev, 'ino': before.st_ino},
              'allowed_events': 0, 'held_events': 0, 'no_observation_while_original_SH_held': False}
    held = None
    fence_seen = None
    try:
        if libc.fanotify_mark(group, 0x1, 0x10000, -100, os.fsencode(module)) != 0:
            raise OSError(ctypes.get_errno(), 'private exact original module inode mark')
        (base/'hold-ready.json').open('x').write(json.dumps({'PID': os.getpid(), 'start': process_start_ticks(os.getpid())})+'\n')
        until = time.monotonic()+65
        done = False
        while time.monotonic() < until and not done:
            assert process_start_ticks(pid) == start
            if held is not None and fence.exists():
                data = fence.read_bytes()
                value = json.loads(data)
                assert value['state'] == 'fenced' and value['id'] == binding['id'] and value['attempt'] == binding['attempt'] and value['guard_sha256'] == binding['guard_sha256']
                assert not observation.exists(), 'classified while original dispatch still held'
                # Actual independent process must not acquire EX while the
                # daemon has SH. Probe only, never create or change the lease.
                lock = os.open(module.parent/'dispatch.lock', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
                try:
                    try:
                        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        pass
                    else:
                        raise AssertionError('original in-flight daemon did not hold SH')
                finally:
                    os.close(lock)
                if fence_seen is None:
                    fence_seen = time.monotonic()
                    result['original_fence_SHA256'] = hashlib.sha256(data).hexdigest()
                if time.monotonic()-fence_seen >= .35:
                    result['no_observation_while_original_SH_held'] = True
                    assert os.write(group, struct.pack('=iI', held, 1)) == 8
                    os.close(held)
                    held = None
                    done = True
                    continue
            if not select.select([group], [], [], .03)[0]:
                continue
            data = os.read(group, 8192)
            offset = 0
            while offset < len(data):
                length, version, reserved, metadata, mask, eventfd, actor = struct.unpack_from('=IBBHQii', data, offset)
                assert version == 3 and metadata == 24 and length >= 24 and offset+length <= len(data)
                offset += length
                assert eventfd >= 0 and mask & 0x10000
                info = os.fstat(eventfd)
                assert (info.st_dev, info.st_ino) == (before.st_dev, before.st_ino)
                value = json.loads(receipt.read_text()) if receipt.exists() else None
                hold = actor == pid and held is None and result['held_events'] == 0 and value is not None and value['state'] == 'applying' and value['completed'] == ['127.0.0.3'] and value['dispatching'] is None
                if hold:
                    held = eventfd
                    result['held_events'] += 1
                    result['boundary_receipt'] = value
                    result['held_at_monotonic'] = time.monotonic()
                    (base/'dispatch-held.json').open('x').write(json.dumps({'PID': os.getpid(), 'daemon_PID': pid, 'daemon_start': start, 'original_receipt': value})+'\n')
                else:
                    assert os.write(group, struct.pack('=iI', eventfd, 1)) == 8
                    os.close(eventfd)
                    result['allowed_events'] += 1
        assert done and result['held_events'] == 1
        result['passed'] = True
    except BaseException:
        result['error'] = traceback.format_exc()
        raise
    finally:
        if held is not None:
            os.write(group, struct.pack('=iI', held, 1))
            os.close(held)
        os.close(group)
        result['group_closed'] = True
        (base/'dispatch-hold-result.json').open('x').write(json.dumps(result, indent=2)+'\n')


if __name__ == '__main__':
    main()
