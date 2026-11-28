"""Owned QA only: one real FAN_OPEN_PERM denial after the first native ban.

No resident fault switch, modified action command, fake SSH event or signal is
used. The mark is on this original private guard inode only, never a mount.
"""
import ctypes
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
    base = pathlib.Path('/var/lib/panel-m493-qa/native-ticket-failure-v1')
    guard, receipt, pid, start, expected = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2]), int(sys.argv[3]), sys.argv[4], sys.argv[5]
    assert len(sys.argv) == 6 and os.geteuid() == 0 and os.uname().nodename == 'lima-panel-backend-m493-debian12'
    assert pathlib.Path('/proc/sys/kernel/random/boot_id').read_text().strip() == '3ae4fe33-de61-4a02-8021-b042a1a88257'
    for ns in ['net', 'pid', 'mnt']:
        old = os.environ['PANEL_OWNED_M495_HOST_' + ns.upper()]
        assert old != os.readlink('/proc/self/ns/' + ns)
    assert guard == base/'security/intrusion-backend-operations'/guard.parent.name/'guard.json'
    assert receipt == base/'security/intrusion-backend-ticket-actions'/guard.parent.name/'ticket-handoff.json'
    assert re.fullmatch(r'[0-9a-f]{32}-[0-9a-f]{32}', guard.parent.name) and re.fullmatch(r'[0-9a-f]{64}', expected)
    assert process_start_ticks(pid) == start
    before = guard.lstat()
    assert stat.S_ISREG(before.st_mode) and before.st_uid == 0 and before.st_nlink == 1 and stat.S_IMODE(before.st_mode) == 0o600
    assert hashlib.sha256(guard.read_bytes()).hexdigest() == expected
    libc = ctypes.CDLL(None, use_errno=True)
    libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
    libc.fanotify_init.restype = ctypes.c_int
    libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64, ctypes.c_int, ctypes.c_char_p]
    libc.fanotify_mark.restype = ctypes.c_int
    fd = libc.fanotify_init(0x00000001 | 0x00000002 | 0x00000004, os.O_RDONLY | os.O_CLOEXEC)
    if fd < 0:
        raise OSError(ctypes.get_errno(), 'private fanotify_init')
    result = {'passed': False, 'original_pid': pid, 'original_start': start, 'guard_SHA256': expected,
              'watched_inode': {'dev': before.st_dev, 'ino': before.st_ino}, 'allowed_events': 0, 'denied_events': 0}
    try:
        if libc.fanotify_mark(fd, 0x00000001, 0x00010000, -100, os.fsencode(guard)) != 0:
            raise OSError(ctypes.get_errno(), 'private exact-inode fanotify_mark')
        ready = {'ready': True, 'PID': os.getpid(), 'original_start': process_start_ticks(os.getpid()), 'mark': 'exact original guard inode, no mount mark'}
        (base/'open-permission-ready.json').open('x').write(json.dumps(ready) + '\n')
        until = time.monotonic() + 25
        done = False
        while time.monotonic() < until and not done:
            if not select.select([fd], [], [], min(0.2, until - time.monotonic()))[0]:
                continue
            data = os.read(fd, 8192)
            offset = 0
            while offset < len(data):
                length, version, reserved, metadata, mask, eventfd, actor = struct.unpack_from('=IBBHQii', data, offset)
                assert version == 3 and metadata == 24 and length >= 24 and offset + length <= len(data)
                offset += length
                assert eventfd >= 0 and mask & 0x00010000
                deny = False
                try:
                    assert process_start_ticks(pid) == start
                    info = os.fstat(eventfd)
                    assert (info.st_dev, info.st_ino) == (before.st_dev, before.st_ino)
                    if actor == pid and receipt.exists():
                        value = json.loads(receipt.read_text())
                        deny = value['state'] == 'applying' and value['completed'] == ['127.0.0.3'] and value['dispatching'] is None
                        if deny:
                            result['boundary_receipt'] = value
                            result['denied_actor'] = actor
                            result['guard_inode_unchanged'] = True
                    response = 2 if deny else 1
                    assert os.write(fd, struct.pack('=iI', eventfd, response)) == 8
                    result['denied_events' if deny else 'allowed_events'] += 1
                    if deny:
                        done = True
                finally:
                    os.close(eventfd)
        assert done and result['denied_events'] == 1
        result['passed'] = True
    except BaseException:
        result['error'] = traceback.format_exc()
        raise
    finally:
        # Closing this owned group removes the mark; no persistent host policy.
        os.close(fd)
        result['group_closed'] = True
        (base/'open-permission-result.json').open('x').write(json.dumps(result, indent=2) + '\n')


if __name__ == '__main__':
    main()
