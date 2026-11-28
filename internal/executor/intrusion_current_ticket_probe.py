"""Qualified read-only current-ticket metadata, independent of startup leases.

Module only: not installed by the current launcher. This query never runs an
action, changes a ticket, extends a lease, loads a file chosen by a caller, or
asserts that an address is actually protected in the kernel.
"""

import hashlib
import ipaddress
import json
import math
import os
import pathlib
import re
import stat
import threading
import time

_CURRENT_TICKET_POLICY = "current-ticket-metadata-v1"
_CURRENT_TICKET_SOURCES = {
    "jail.py": "1bdfe8b5177e30beb1b15a6a50699f9e8ef6018a9fd45baddb606c6e4021aff9",
    "ticket.py": "deeadf4e73539b52fd33721daf8865f96b89b4333b74f3a3ff93d6b8608c6cb7",
    "actions.py": "8bc7022f5bbeb9a52aaa5e2ac56d5c2d58dbe19b95fd640c16ac71854159964b",
    "banmanager.py": "48f8dc152458a78778ace8b8fabc12a30b26e84a028e57c2f70d3a047f01c48d",
    "transmitter.py": "1263ce3edc924f82d3457fba5ce8bfbeddd36b8f17f3495f656c12b46a062bbf",
}


def _current_ticket_qualified_sources():
    from fail2ban import version
    from fail2ban.server import actions, banmanager, jail, ticket, transmitter

    root = pathlib.Path("/usr/lib/python3/dist-packages/fail2ban/server")
    if version.version != "1.0.2":
        raise ValueError("current ticket observer requires the qualified version")
    for parent in (root, *root.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o7022:
            raise ValueError("current ticket observer upstream parent is unsafe")
    for module, leaf in ((jail, "jail.py"), (ticket, "ticket.py"), (actions, "actions.py"),
                         (banmanager, "banmanager.py"), (transmitter, "transmitter.py")):
        path = root / leaf
        if pathlib.Path(module.__file__) != path:
            raise ValueError("current ticket observer module origin differs")
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
            before = os.fstat(source.fileno())
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_gid != 0
                    or before.st_nlink != 1 or before.st_mode & 0o7022 or not 0 < before.st_size <= 262144):
                raise ValueError("current ticket observer upstream source is unsafe")
            raw = source.read(262145)
            after = os.fstat(source.fileno())
        identity = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink,
                              s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        if (identity(before) != identity(after) or identity(before) != identity(path.lstat())
                or len(raw) != before.st_size or hashlib.sha256(raw).hexdigest() != _CURRENT_TICKET_SOURCES[leaf]):
            raise ValueError("current ticket observer upstream source changed")


def _current_ticket_rows_locked(manager):
    from fail2ban.server import banmanager, ticket

    if type(manager) is not banmanager.BanManager:
        raise ValueError("current ticket observer manager differs")
    entries = manager._BanManager__banList
    if type(entries) is not dict or len(entries) > 512:
        raise ValueError("current ticket observer membership exceeds capacity")
    default = manager.getBanTime()
    rows = []
    for key, item in entries.items():
        if type(item) is not ticket.BanTicket or item.getID() != key:
            raise ValueError("current ticket observer ticket type differs")
        address = ipaddress.ip_address(str(key))
        if (str(address) != str(key) or getattr(address, "scope_id", None) is not None
                or getattr(address, "ipv4_mapped", None) is not None):
            raise ValueError("current ticket observer address is not canonical")
        start, duration = item.getTime(), item.getBanTime(default)
        end, count = item.getEndOfBanTime(default), item.getBanCount()
        if (not 0 < id(item) < (1 << 53)
                or type(start) not in (int, float) or not math.isfinite(start) or not 0 < start < (1 << 53)
                or type(duration) is not int or duration == 0 or not -1 <= duration < (1 << 53)
                or type(count) is not int or not 1 <= count < (1 << 63)
                or type(end) not in (int, float) or not math.isfinite(end)
                or (duration == -1 and end != ticket.Ticket.MAX_TIME)
                or (duration != -1 and end != start + duration)
                or type(item.banned) is not int or item.banned not in (0, 8)
                or type(item.restored) is not int or item.restored not in (0, 1)):
            raise ValueError("current ticket observer has unknown timing, count or flags")
        rows.append(dict(ip=str(address), object_id=id(item), start=start, end=end, duration=duration,
                         bancount=count, banned=bool(item.banned), restored=bool(item.restored)))
    rows.sort(key=lambda row: (ipaddress.ip_address(row["ip"]).version, int(ipaddress.ip_address(row["ip"]))))
    return rows


def capture_current_ticket_metadata(manager, nonce):
    """Read a real manager under its own lock; no expiry purge or mutation."""
    from fail2ban.server import banmanager

    if type(nonce) is not str or re.fullmatch("[0-9a-f]{32}", nonce) is None or type(manager) is not banmanager.BanManager:
        raise ValueError("current ticket observer challenge or manager is invalid")
    lock = manager._BanManager__lock
    if not lock.acquire(timeout=0.25):
        raise ValueError("current ticket observer is busy")
    try:
        rows = _current_ticket_rows_locked(manager)
        wall, elapsed = time.time_ns(), time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        if rows != _current_ticket_rows_locked(manager):
            raise ValueError("current ticket observer fields changed during capture")
    finally:
        lock.release()
    raw = pathlib.Path("/proc/self/stat").read_text(encoding="ascii")
    end = raw.rfind(")")
    fields = raw[end + 2:].split()
    if end < 1 or len(fields) < 20 or not fields[19].isdigit():
        raise ValueError("current ticket observer process identity is unavailable")
    reply = dict(format=1, policy=_CURRENT_TICKET_POLICY, nonce=nonce, pid=os.getpid(),
                 start_ticks=int(fields[19]), boot_id=pathlib.Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip(),
                 netns=os.stat("/proc/self/ns/net").st_ino, observed_wall_ns=wall, observed_boottime_ns=elapsed, rows=rows)
    encoded = json.dumps(reply, sort_keys=True, separators=(",", ":"), allow_nan=False)
    if len(encoded.encode("ascii")) > 128 << 10:
        raise ValueError("current ticket observer reply exceeds capacity")
    return encoded


def install_current_ticket_metadata_query():
    """Install only before any server thread or other command wrapper exists."""
    from fail2ban.server import actions, jail, transmitter

    _current_ticket_qualified_sources()
    previous = transmitter.Transmitter.proceed
    if (threading.active_count() != 1 or getattr(previous, "_panel_current_tickets", False)
            or previous.__module__ != "fail2ban.server.transmitter"
            or previous.__qualname__ != "Transmitter.proceed"):
        raise ValueError("current ticket observer requires the untouched fresh command handler")

    def proceed(instance, command):
        if type(command) is not list or command[:3] != ["get", "sshd", "panel-current-tickets"]:
            return previous(instance, command)
        try:
            if type(instance) is not transmitter.Transmitter or len(command) != 4:
                raise ValueError("current ticket observer request shape differs")
            server = instance._Transmitter__server
            registry = server._Server__jails
            if list(registry) != ["sshd"]:
                raise ValueError("current ticket observer requires the single managed jail")
            active = registry["sshd"]
            if (type(active) is not jail.Jail or not active.isAlive() or type(active.actions) is not actions.Actions
                    or not active.actions.is_alive()):
                raise ValueError("current ticket observer jail is not running")
            reply = capture_current_ticket_metadata(active.actions.banManager, command[3])
            if registry["sshd"] is not active or not active.isAlive() or not active.actions.is_alive():
                raise ValueError("current ticket observer jail changed during capture")
            return 0, reply
        except Exception as error:
            return 1, error

    proceed._panel_current_tickets = True
    transmitter.Transmitter.proceed = proceed
