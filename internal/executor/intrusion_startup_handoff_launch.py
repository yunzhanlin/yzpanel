"""One-use startup data passed by systemd to the replacement process."""

import hashlib
import json
import os
import re
import stat
import time


_HANDOFF_CREDENTIAL = "panel-ticket-handoff"
_HANDOFF_LIMIT = 128 << 10
_HANDOFF_SCOPE_KEYS = {
    "job", "attempt", "control", "guard_sha256", "model_sha256", "origin_sha256",
    "boot_id", "netns", "unit", "cgroup", "old_pid", "old_start_ticks",
    "old_invocation_id", "issued_boottime_ns", "deadline_boottime_ns",
}


def _handoff_id(value, pattern):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def _validate_handoff_scope(scope):
    if type(scope) is not dict or set(scope) != _HANDOFF_SCOPE_KEYS:
        raise ValueError("startup handoff scope has unexpected fields")
    identities = [scope[key] for key in ("job", "attempt", "control", "old_invocation_id")]
    if (not all(_handoff_id(value, "[0-9a-f]{32}") for value in identities)
            or len(set(identities)) != len(identities) or any(int(x, 16) == 0 for x in identities)
            or not all(_handoff_id(scope[k], "[0-9a-f]{64}") for k in ("guard_sha256", "model_sha256", "origin_sha256"))
            or not _handoff_id(scope["boot_id"], "[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")):
        raise ValueError("startup handoff original identity is invalid")
    if (not _handoff_id(scope["unit"], "[a-z0-9][a-z0-9_-]{0,62}\\.service")
            or scope["cgroup"] != "/system.slice/" + scope["unit"]):
        raise ValueError("startup handoff service scope is invalid")
    for key in ("netns", "old_pid", "old_start_ticks", "issued_boottime_ns", "deadline_boottime_ns"):
        if type(scope[key]) is not int or not 0 < scope[key] < (1 << 63):
            raise ValueError("startup handoff process or clock identity is invalid")
    if scope["old_pid"] > (1 << 22) or not 0 < scope["deadline_boottime_ns"] - scope["issued_boottime_ns"] <= 90_000_000_000:
        raise ValueError("startup handoff window is invalid")


def _handoff_encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False) + "\n").encode("ascii")


def _handoff_decode(raw):
    parsed = json.loads(raw)
    if raw != _handoff_encode(parsed):
        raise ValueError("startup handoff record is not canonical")
    return parsed


def _handoff_dir(path):
    if (type(path) is not str or not path.startswith("/") or len(path) > 1024
            or any(part in ("", ".", "..") for part in path[1:].split("/"))):
        raise ValueError("startup handoff directory path is invalid")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    handle = os.open("/", flags)
    try:
        for leaf in path[1:].split("/"):
            child = os.open(leaf, flags, dir_fd=handle)
            os.close(handle)
            handle = child
            info = os.fstat(handle)
            if info.st_uid != 0 or info.st_gid != 0 or stat.S_IMODE(info.st_mode) & 0o7022:
                raise ValueError("startup handoff directory is not trusted")
        return handle
    except BaseException:
        os.close(handle)
        raise


def _handoff_identity(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _handoff_read(directory, leaf, mode):
    flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(leaf, flags, dir_fd=directory), "rb") as f:
        info = os.fstat(f.fileno())
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != mode
                or info.st_uid != 0 or info.st_gid != 0 or info.st_nlink != 1
                or not 0 < info.st_size <= _HANDOFF_LIMIT):
            raise ValueError("startup handoff file is not trusted")
        raw = f.read(_HANDOFF_LIMIT + 1)
        if (len(raw) != info.st_size or _handoff_identity(os.fstat(f.fileno())) != _handoff_identity(info)
                or _handoff_identity(os.stat(leaf, dir_fd=directory, follow_symlinks=False)) != _handoff_identity(info)):
            raise ValueError("startup handoff file changed while reading")
    return raw


def _handoff_write(directory, leaf, raw):
    if not 0 < len(raw) <= _HANDOFF_LIMIT:
        raise ValueError("startup handoff write exceeds its fixed limit")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC | os.O_NOFOLLOW
    # A partial write is still a retained intent or claim. Do not unlink it.
    with os.fdopen(os.open(leaf, flags, 0o600, dir_fd=directory), "wb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    os.fsync(directory)


def _handoff_record_directory(path, scope):
    if not path.endswith("/" + scope["job"] + "-" + scope["attempt"] + "/definition/handoff"):
        raise ValueError("startup handoff path differs from its original attempt")
    handle = _handoff_dir(path)
    if stat.S_IMODE(os.fstat(handle).st_mode) != 0o700:
        os.close(handle)
        raise ValueError("startup handoff record directory is not private")
    return handle


def publish_startup_ticket_handoff(path, scope, rows, captured_at):
    """Publish the bound capsule in the already created original attempt."""
    _validate_handoff_scope(scope)
    _original_rows(rows, captured_at)
    capsule = _handoff_encode(dict(format=1, scope=scope, captured_at=captured_at, rows=rows))
    digest = hashlib.sha256(capsule).hexdigest()
    intent = _handoff_encode(dict(format=1, scope=scope, capsule_sha256=digest))
    handle = _handoff_record_directory(path, scope)
    try:
        if os.listdir(handle):
            raise ValueError("startup handoff already exists")
        # Reserve the attempt before exposing a complete capsule. Either a
        # partial intent or a partial capsule prevents re-publication.
        _handoff_write(handle, "intent.json", intent)
        _handoff_write(handle, "capsule.json", capsule)
        if _handoff_read(handle, "intent.json", 0o600) != intent or _handoff_read(handle, "capsule.json", 0o600) != capsule:
            raise ValueError("startup handoff publication changed")
        return digest
    finally:
        os.close(handle)


def _handoff_start_ticks(pid):
    with open("/proc/" + str(pid) + "/stat", "rb") as f:
        value = f.read(4097)
    _, separator, tail = value.rpartition(b") ")
    fields = tail.split()
    if not 0 < len(value) <= 4096 or not separator or len(fields) < 20 or not fields[19].isdigit():
        raise ValueError("startup handoff process start is not readable")
    return int(fields[19])


def arm_startup_ticket_handoff(path, scope, digest, manager_owner):
    """Reserve the original attempt immediately before the fixed restart."""
    _validate_handoff_scope(scope)
    if not _handoff_id(digest, "[0-9a-f]{64}") or not _handoff_id(manager_owner, ":[0-9]{1,10}\\.[0-9]{1,10}"):
        raise ValueError("startup handoff restart identity is invalid")
    handle = _handoff_record_directory(path, scope)
    try:
        if set(os.listdir(handle)) != {"intent.json", "capsule.json"}:
            raise ValueError("startup handoff restart already reserved or has unknown evidence")
        expected = _handoff_encode(dict(format=1, scope=scope, capsule_sha256=digest))
        if (_handoff_read(handle, "intent.json", 0o600) != expected
                or hashlib.sha256(_handoff_read(handle, "capsule.json", 0o600)).hexdigest() != digest):
            raise ValueError("startup handoff restart differs from the published capsule")
        old = scope["old_pid"]
        with open("/proc/sys/kernel/random/boot_id", "rt", encoding="ascii") as f:
            boot = f.read(64).strip()
        with open("/proc/" + str(old) + "/cgroup", "rt", encoding="ascii") as f:
            cgroup = f.read(1024)
        now = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        if (boot != scope["boot_id"] or _handoff_start_ticks(old) != scope["old_start_ticks"]
                or cgroup != "0::" + scope["cgroup"] + "\n"
                or os.stat("/proc/" + str(old) + "/ns/net").st_ino != scope["netns"]
                or _handoff_start_ticks(old) != scope["old_start_ticks"]
                or not scope["issued_boottime_ns"] <= now < scope["deadline_boottime_ns"]):
            raise ValueError("startup handoff original process or restart window changed")
        raw = _handoff_encode(dict(format=1, capsule_sha256=digest, manager_owner=manager_owner, armed_boottime_ns=now))
        _handoff_write(handle, "restart.intent.json", raw)
        return hashlib.sha256(raw).hexdigest()
    finally:
        os.close(handle)


def _handoff_new_process(scope):
    with open("/proc/sys/kernel/random/boot_id", "rt", encoding="ascii") as f:
        boot = f.read(64).strip()
    with open("/proc/self/cgroup", "rt", encoding="ascii") as f:
        cgroup = f.read(1024)
    invocation = os.environ.get("INVOCATION_ID")
    now = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
    pid = os.getpid()
    start = _handoff_start_ticks(pid)
    if (os.geteuid() != 0 or os.getppid() != 1 or boot != scope["boot_id"]
            or os.stat("/proc/self/ns/net").st_ino != scope["netns"] or cgroup != "0::" + scope["cgroup"] + "\n"
            or not _handoff_id(invocation, "[0-9a-f]{32}") or invocation == "0" * 32
            or invocation == scope["old_invocation_id"] or start <= scope["old_start_ticks"]
            or not scope["issued_boottime_ns"] <= now < scope["deadline_boottime_ns"]):
        raise ValueError("startup handoff replacement identity or window is invalid")
    try:
        if _handoff_start_ticks(scope["old_pid"]) == scope["old_start_ticks"]:
            raise ValueError("startup handoff original process still runs")
    except FileNotFoundError:
        pass
    return dict(pid=pid, start_ticks=start, invocation_id=invocation, boot_id=boot, netns=scope["netns"])


def claim_startup_ticket_handoff(path, job, attempt, unit):
    """Consume the exact systemd credential at most once before starting sshd."""
    if not _handoff_id(job, "[0-9a-f]{32}") or not _handoff_id(attempt, "[0-9a-f]{32}") or not _handoff_id(unit, "[a-z0-9][a-z0-9_-]{0,62}\\.service"):
        raise ValueError("startup handoff launcher identity is invalid")
    directory = "/run/credentials/" + unit
    if os.environ.get("CREDENTIALS_DIRECTORY") != directory:
        raise ValueError("startup handoff lacks its systemd credential directory")
    creds = _handoff_dir(directory)
    try:
        raw = _handoff_read(creds, _HANDOFF_CREDENTIAL, 0o400)
    finally:
        os.close(creds)
    capsule = _handoff_decode(raw)
    if type(capsule) is not dict or set(capsule) != {"format", "scope", "captured_at", "rows"} or type(capsule["format"]) is not int or capsule["format"] != 1:
        raise ValueError("startup handoff capsule format is invalid")
    scope = capsule["scope"]
    _validate_handoff_scope(scope)
    if (job, attempt, unit) != (scope["job"], scope["attempt"], scope["unit"]):
        raise ValueError("startup handoff credential belongs to another attempt")
    _original_rows(capsule["rows"], capsule["captured_at"])
    handle = _handoff_record_directory(path, scope)
    try:
        digest = hashlib.sha256(raw).hexdigest()
        expected = _handoff_encode(dict(format=1, scope=scope, capsule_sha256=digest))
        if (_handoff_read(handle, "intent.json", 0o600) != expected
                or _handoff_read(handle, "capsule.json", 0o600) != raw):
            raise ValueError("startup handoff credential differs from the published capsule")
        if set(os.listdir(handle)) != {"intent.json", "capsule.json", "restart.intent.json"}:
            raise ValueError("startup handoff already claimed or has unknown evidence")
        raw_intent = _handoff_read(handle, "restart.intent.json", 0o600)
        intent = _handoff_decode(raw_intent)
        if (type(intent) is not dict or set(intent) != {"format", "capsule_sha256", "manager_owner", "armed_boottime_ns"}
                or type(intent["format"]) is not int or intent["format"] != 1 or intent["capsule_sha256"] != digest
                or not _handoff_id(intent["manager_owner"], ":[0-9]{1,10}\\.[0-9]{1,10}")
                or type(intent["armed_boottime_ns"]) is not int
                or not scope["issued_boottime_ns"] <= intent["armed_boottime_ns"] <= time.clock_gettime_ns(time.CLOCK_BOOTTIME)):
            raise ValueError("startup handoff restart is not reserved for this capsule")
        replacement = _handoff_new_process(scope)
        _handoff_write(handle, "claim.json", _handoff_encode(dict(
            format=1, capsule_sha256=digest, restart_intent_sha256=hashlib.sha256(raw_intent).hexdigest(), **replacement
        )))
    finally:
        os.close(handle)
    return capsule["rows"], capsule["captured_at"]
