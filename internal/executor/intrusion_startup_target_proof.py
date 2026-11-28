"""Format-4 supplemental target credential and one-use load observation.

No action is executed, stopped, replaced or replayed here. A loaded receipt
does not establish native coverage; Root must separately check actual tickets
and the complete kernel before any migration commit or cleanup.
"""

import hashlib
import json
import os
import pathlib
import re
import stat
import time

_TARGET_CREDENTIAL = "panel-target-cutover"
_TARGET_FILE_KEYS = {"changed_ns", "device", "gid", "inode", "mode", "modified_ns", "sha256", "size", "uid"}
_TARGET_DECISION_KEYS = {"format", "kind", "id", "attempt", "guard_sha256", "preparation_sha256",
                         "factory_records_sha256", "factory", "policy_sha256", "recipe_sha256",
                         "boot_id", "netns", "created_boottime_ns", "deadline_boottime_ns"}


def _target_validate_decision(value, spec, scope, now):
    if hashlib.sha256(_handoff_encode(spec["recipe"])).hexdigest() != spec["recipe_sha256"]:
        raise ValueError("sealed target recipe encoding differs")
    if type(value) is not dict or set(value) != _TARGET_DECISION_KEYS or type(value["format"]) is not int or value["format"] != 1:
        raise ValueError("target decision is not complete format 1")
    if (value["kind"] != "load-original-nftables-target-v1"
            or any(value[k] != spec[k] for k in ("id", "attempt", "preparation_sha256", "policy_sha256", "recipe_sha256"))
            or any(value[k] != scope[k] for k in ("guard_sha256", "boot_id", "netns", "deadline_boottime_ns"))
            or type(value["created_boottime_ns"]) is not int
            or not scope["issued_boottime_ns"] <= value["created_boottime_ns"] <= now < value["deadline_boottime_ns"]
            or type(value["factory_records_sha256"]) is not str or re.fullmatch("[0-9a-f]{64}", value["factory_records_sha256"]) is None):
        raise ValueError("target decision is not bound to the original scope")
    f = value["factory"]
    if (type(f) is not dict or set(f) != _TARGET_FILE_KEYS
            or any(type(f[k]) is not int or not 0 <= f[k] < (1 << 64) for k in _TARGET_FILE_KEYS - {"sha256"})
            or not f["device"] or not f["inode"] or not f["changed_ns"] or not f["modified_ns"]
            or any(f[k] != spec["factory_" + k] for k in ("mode", "uid", "gid", "size"))
            or f["sha256"] != spec["factory_sha256"]):
        raise ValueError("target decision has an unknown factory image")
    return f


def _target_file_pin(info, raw):
    return dict(changed_ns=info.st_ctime_ns, device=info.st_dev, gid=info.st_gid, inode=info.st_ino,
                mode=stat.S_IMODE(info.st_mode), modified_ns=info.st_mtime_ns,
                sha256=hashlib.sha256(raw).hexdigest(), size=info.st_size, uid=info.st_uid)


def _target_file_at(directory, expected):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open("panel-sshd.local", flags, dir_fd=directory), "rb") as f:
        before = os.fstat(f.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or not 0 < before.st_size <= 16384
                or before.st_uid != expected["uid"] or before.st_gid != expected["gid"]
                or stat.S_IMODE(before.st_mode) != expected["mode"]):
            raise ValueError("target factory file is not the original fixed image")
        raw = f.read(16385)
        after = os.fstat(f.fileno())
    named = os.stat("panel-sshd.local", dir_fd=directory, follow_symlinks=False)
    if (len(raw) != before.st_size or any(_handoff_identity(x) != _handoff_identity(before) for x in (after, named))
            or _target_file_pin(before, raw) != expected):
        raise ValueError("target factory identity or bytes changed")
    return expected


def _target_factory(expected):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    handle = os.open("/", flags)
    try:
        for name in ("etc", "fail2ban", "jail.d"):
            child = os.open(name, flags, dir_fd=handle)
            os.close(handle)
            handle = child
            info = os.fstat(handle)
            if info.st_uid != 0 or info.st_mode & 0o7022:
                raise ValueError("unsafe target factory ancestor")
        before = os.fstat(handle)
        result = _target_file_at(handle, expected)
        named = os.stat("/etc/fail2ban/jail.d", follow_symlinks=False)
        if not stat.S_ISDIR(named.st_mode) or (named.st_dev, named.st_ino, named.st_mode, named.st_uid, named.st_gid) != (before.st_dev, before.st_ino, before.st_mode, before.st_uid, before.st_gid):
            raise ValueError("target factory directory changed")
        return result
    finally:
        os.close(handle)


def _target_current(handle, directory):
    fresh = _handoff_dir(directory)
    try:
        a, b = os.fstat(handle), os.fstat(fresh)
        if stat.S_IMODE(a.st_mode) != 0o700 or (a.st_dev, a.st_ino, a.st_mode, a.st_uid, a.st_gid) != (b.st_dev, b.st_ino, b.st_mode, b.st_uid, b.st_gid):
            raise ValueError("original target directory changed")
        names = set(os.listdir(handle))
        if "decision.json" not in names or "loaded.json" in names and "accepted.json" not in names or names - {"decision.json", "accepted.json", "loaded.json"}:
            raise ValueError("target directory contains unknown records")
    finally:
        os.close(fresh)


def _target_loaded_once(handle, base, accepted_raw, factory, recipe_sha, deadline):
    expected = dict(base, state="loaded", accepted_sha256=hashlib.sha256(accepted_raw).hexdigest(),
                    factory=factory, recipe_sha256=recipe_sha)
    try:
        raw = _handoff_read(handle, "loaded.json", 0o600)
    except FileNotFoundError:
        value = dict(expected, observed_boottime_ns=time.clock_gettime_ns(time.CLOCK_BOOTTIME), observed_wall_ns=time.time_ns())
        try:
            _handoff_write(handle, "loaded.json", _handoff_encode(value))
        except FileExistsError:
            pass  # Only observe the original winner; never truncate/retry it.
        raw = _handoff_read(handle, "loaded.json", 0o600)
    value = _handoff_decode(raw)
    if (type(value) is not dict or set(value) != set(expected) | {"observed_boottime_ns", "observed_wall_ns"}
            or any(value[k] != v for k, v in expected.items())
            or type(value["observed_boottime_ns"]) is not int
            or not _handoff_decode(accepted_raw)["observed_boottime_ns"] <= value["observed_boottime_ns"] < deadline
            or type(value["observed_wall_ns"]) is not int or value["observed_wall_ns"] <= 0):
        raise ValueError("original target load receipt is partial or changed")
    return raw


def enable_startup_target_proof(handoff_path, spec):
    from fail2ban import version
    from fail2ban.server import action, actions, jail, transmitter
    _qualified_sources()
    if version.version != spec["version"] or getattr(transmitter.Transmitter.proceed, "_panel_startup_target", False):
        raise ValueError("target proof ABI or initialization changed")
    handoff = _handoff_dir(handoff_path)
    directory = str(pathlib.Path(handoff_path).parent / "target")
    handle = None
    try:
        capsule_raw = _handoff_read(handoff, "capsule.json", 0o600)
        capsule = _handoff_decode(capsule_raw)
        scope = capsule["scope"]
        _validate_handoff_scope(scope)
        claim_raw = _handoff_read(handoff, "claim.json", 0o600)
        claim = _handoff_decode(claim_raw)
        restart_raw = _handoff_read(handoff, "restart.intent.json", 0o600)
        identity = _handoff_new_process(scope)
        if (spec["id"], spec["attempt"]) != (scope["job"], scope["attempt"]) or claim != dict(format=1, capsule_sha256=hashlib.sha256(capsule_raw).hexdigest(), restart_intent_sha256=hashlib.sha256(restart_raw).hexdigest(), **identity):
            raise ValueError("target credential has no original startup claim")
        if os.environ.get("CREDENTIALS_DIRECTORY") != "/run/credentials/fail2ban.service":
            raise ValueError("target credential directory is not fixed")
        creds = _handoff_dir("/run/credentials/fail2ban.service")
        try:
            decision_raw = _handoff_read(creds, _TARGET_CREDENTIAL, 0o400)
        finally:
            os.close(creds)
        handle = _handoff_dir(directory)
        _target_current(handle, directory)
        if decision_raw != _handoff_read(handle, "decision.json", 0o600):
            raise ValueError("loaded target credential differs from original decision")
        decision = _handoff_decode(decision_raw)
        factory = _target_validate_decision(decision, spec, scope, time.clock_gettime_ns(time.CLOCK_BOOTTIME))
        _target_factory(factory)
        base = dict(format=1, decision_sha256=hashlib.sha256(decision_raw).hexdigest(),
                    claim_sha256=hashlib.sha256(claim_raw).hexdigest(), identity=claim)
        accepted = dict(base, state="accepted", observed_boottime_ns=time.clock_gettime_ns(time.CLOCK_BOOTTIME), observed_wall_ns=time.time_ns())
        accepted_raw = _handoff_encode(accepted)
        _handoff_write(handle, "accepted.json", accepted_raw)  # Exactly once at startup.
    except BaseException:
        if handle is not None:
            os.close(handle)
        raise
    finally:
        os.close(handoff)

    previous_start, previous_proceed = jail.Jail.start, transmitter.Transmitter.proceed
    if not getattr(previous_proceed, "_panel_startup_replacement", False):
        os.close(handle)
        raise ValueError("target load requires original exact ticket proof")
    active = None

    def start_and_bind(instance):
        nonlocal active
        result = previous_start(instance)
        if instance.name == "sshd":
            if active is not None:
                raise ValueError("target jail was started twice")
            active = instance
        return result

    def registry(server):
        if (active is None or type(active) is not jail.Jail or not active.isAlive()
                or type(active.actions) is not actions.Actions or not active.actions.is_alive()
                or list(server._Server__jails) != ["sshd"] or server._Server__jails["sshd"] is not active
                or list(active.actions) != ["nftables"]):
            raise ValueError("target action has not actually loaded")
        target = active.actions["nftables"]
        if type(target) is not action.CommandAction:
            raise ValueError("target action is not the original stock implementation")
        properties = sorted(k for k in dir(target) if not k.startswith("_") and not callable(getattr(target, k)))
        if properties != sorted((*spec["recipe"], "ESCAPE_CRE", "ESCAPE_VN_CRE")) or any(str(getattr(target, k)) != v for k, v in spec["recipe"].items()):
            raise ValueError("loaded target recipe differs from sealed decision")
        return target

    def proceed(instance, command):
        if type(command) is not list or command[:3] != ["get", "sshd", "panel-target-loaded"]:
            return previous_proceed(instance, command)
        try:
            if (len(command) != 6 or command[3] != base["claim_sha256"] or command[4] != base["decision_sha256"]
                    or type(command[5]) is not str or re.fullmatch("[0-9a-f]{32}", command[5]) is None
                    or _handoff_new_process(scope) != identity):
                raise ValueError("target load request is not bound to this startup")
            _target_current(handle, directory)
            if _handoff_read(handle, "decision.json", 0o600) != decision_raw or _handoff_read(handle, "accepted.json", 0o600) != accepted_raw:
                raise ValueError("original target decision or acceptance changed")
            server = instance._Transmitter__server
            original = registry(server)
            _target_factory(factory)
            if registry(server) is not original:
                raise ValueError("target action changed during load observation")
            loaded_raw = _target_loaded_once(handle, base, accepted_raw, factory, spec["recipe_sha256"], scope["deadline_boottime_ns"])
            reply = dict(format=1, nonce=command[5], claim_sha256=base["claim_sha256"], decision_sha256=base["decision_sha256"],
                         accepted_sha256=hashlib.sha256(accepted_raw).hexdigest(), loaded_sha256=hashlib.sha256(loaded_raw).hexdigest())
            return 0, _handoff_encode(reply).decode("ascii").rstrip("\n")
        except Exception as error:
            return 1, error

    proceed._panel_startup_target = True
    jail.Jail.start, transmitter.Transmitter.proceed = start_and_bind, proceed
