"""Bounded live ticket observation for a claimed replacement process."""

import hashlib
import ipaddress
import os
import pathlib
import re
import time


_REPLACEMENT_TRANSMITTER_SHA = "1263ce3edc924f82d3457fba5ce8bfbeddd36b8f17f3495f656c12b46a062bbf"


def enable_startup_replacement_proof(path, job, attempt, unit):
    from fail2ban.server import actions, banmanager, jail, ticket, transmitter

    root = _qualified_sources()
    source = root / "transmitter.py"
    if (pathlib.Path(transmitter.__file__) != source or source.is_symlink()
            or hashlib.sha256(source.read_bytes()).hexdigest() != _REPLACEMENT_TRANSMITTER_SHA
            or getattr(transmitter.Transmitter.proceed, "_panel_startup_replacement", False)):
        raise ValueError("startup replacement proof requires the qualified command handler")
    handle = _handoff_dir(path)
    try:
        capsule_raw = _handoff_read(handle, "capsule.json", 0o600)
        capsule = _handoff_decode(capsule_raw)
        scope = capsule["scope"]
        _validate_handoff_scope(scope)
        if (job, attempt, unit) != (scope["job"], scope["attempt"], scope["unit"]):
            raise ValueError("startup replacement proof has the wrong original task")
        claim_raw = _handoff_read(handle, "claim.json", 0o600)
        claim = _handoff_decode(claim_raw)
        identity = _handoff_new_process(scope)
        intent = _handoff_read(handle, "restart.intent.json", 0o600)
        if claim != dict(format=1, capsule_sha256=hashlib.sha256(capsule_raw).hexdigest(),
                         restart_intent_sha256=hashlib.sha256(intent).hexdigest(), **identity):
            raise ValueError("startup replacement proof has no original claim")
    finally:
        os.close(handle)

    claim_sha = hashlib.sha256(claim_raw).hexdigest()
    old_proceed = transmitter.Transmitter.proceed
    handoff_start = jail.Jail.start
    if not getattr(handoff_start, "_panel_exact_ticket_handoff", False):
        raise ValueError("startup replacement proof requires the original startup handler")
    active = None

    def start_and_bind(instance):
        nonlocal active
        result = handoff_start(instance)
        if instance.name == "sshd":
            if active is not None or type(instance.actions) is not actions.Actions:
                raise ValueError("startup replacement proof observed a different jail")
            active = instance
        return result

    def snapshot(manager):
        entries = manager._BanManager__banList
        if type(entries) is not dict or len(entries) > 512:
            raise ValueError("startup replacement proof has unknown membership")
        rows = []
        default = manager.getBanTime()
        for key, item in entries.items():
            if type(item) is not ticket.BanTicket or item.getID() != key:
                raise ValueError("startup replacement proof has unknown ticket")
            ip = str(key)
            address = ipaddress.ip_address(ip)
            if str(address) != ip or getattr(address, "scope_id", None) or getattr(address, "ipv4_mapped", None):
                raise ValueError("startup replacement proof has invalid address")
            if type(item.banned) is not int or item.banned not in (0, 8) or type(item.restored) is not int or item.restored not in (0, 1):
                raise ValueError("startup replacement proof has unknown ticket flags")
            rows.append(dict(ip=ip, start=item.getTime(), duration=item.getBanTime(default),
                             end=item.getEndOfBanTime(default), bancount=item.getBanCount(),
                             banned=bool(item.banned), restored=bool(item.restored)))
        rows.sort(key=lambda row: row["ip"])
        return rows

    def proceed(instance, command):
        if type(command) is not list or command[:3] != ["get", "sshd", "panel-startup-proof"]:
            return old_proceed(instance, command)
        try:
            if (len(command) != 5 or command[3] != claim_sha
                    or type(command[4]) is not str or re.fullmatch("[0-9a-f]{32}", command[4]) is None
                    or _handoff_new_process(scope) != identity or active is None
                    or not active.isAlive() or not active.actions.is_alive()):
                raise ValueError("startup replacement proof is unavailable")
            # Only the original living jail inside this exact server may report.
            server = instance._Transmitter__server
            if server._Server__jails["sshd"] is not active:
                raise ValueError("startup replacement proof jail changed")
            manager = active.actions.banManager
            if type(manager) is not banmanager.BanManager:
                raise ValueError("startup replacement proof manager changed")
            lock = manager._BanManager__lock
            if not lock.acquire(timeout=0.25):
                raise ValueError("startup replacement proof is busy")
            try:
                rows = snapshot(manager)
                wall = time.time_ns()
                elapsed = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
                if rows != snapshot(manager) or elapsed >= scope["deadline_boottime_ns"]:
                    raise ValueError("startup replacement proof changed during capture")
            finally:
                lock.release()
            reply = dict(format=1, claim_sha256=claim_sha, nonce=command[4], rows=rows,
                         observed_wall_ns=wall, observed_boottime_ns=elapsed, **identity)
            return 0, _handoff_encode(reply).decode("ascii").rstrip("\n")
        except Exception as error:
            return 1, error

    proceed._panel_startup_replacement = True
    jail.Jail.start = start_and_bind
    transmitter.Transmitter.proceed = proceed
