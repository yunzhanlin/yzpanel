"""Managed sshd journal timestamps, without changing the distro installation.

Installed by the fixed server launcher before any Jail/thread is created. Only
the qualified systemd backend and sshd Jail are affected. File backends and
other Jails retain their upstream methods. No log is generated, clock changed,
ticket rebuilt, database edited or native firewall operation performed here.
"""
import hashlib
import math
import os
import pathlib
import stat
import threading
import weakref


_EXPECTED = {
    "filter.py": "7c12c63f3b13f628febd84a2ae7edb97e664f955b0185e4e10e553cc0926df71",
    "filtersystemd.py": "9a0ac5c256c2c1196c7d509a0b3e959de856d402d2f26d24e62559c92959a4aa",
}
_POLICY = "original-journal-timestamp-v1"
_states = weakref.WeakKeyDictionary()
_states_lock = threading.RLock()
_installed = None


def _qualified_sources():
    root = pathlib.Path("/usr/lib/python3/dist-packages/fail2ban/server")
    for parent in (root, *root.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o7022:
            raise ValueError("journal policy upstream parent is not trusted")
    for leaf, expected in _EXPECTED.items():
        path = root / leaf
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_nlink != 1 or before.st_mode & 0o7022 or not 0 < before.st_size <= 262144:
            raise ValueError("journal policy upstream source is not trusted")
        with path.open("rb") as handle:
            opened = os.fstat(handle.fileno())
            raw = handle.read(262145)
            after = os.fstat(handle.fileno())
        visible = path.lstat()
        identity = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        if identity(before) != identity(opened) or identity(before) != identity(after) or identity(before) != identity(visible) or hashlib.sha256(raw).hexdigest() != expected:
            raise ValueError("journal policy upstream source changed or is unqualified")
    return root


def _state(instance):
    with _states_lock:
        value = _states.get(instance)
        if value is None:
            value = {"lock": threading.RLock(), "accepted": 0, "stale": 0, "future": 0, "invalid": 0}
            _states[instance] = value
        return value


def journal_time_policy_status(instance):
    if _installed is None or instance.__class__ is not _installed[0] or instance.jailName != "sshd":
        raise ValueError("journal policy status is not a qualified managed filter")
    state = _state(instance)
    with state["lock"]:
        return {"format": 1, "policy": _POLICY, "upstream_version": "1.0.2", "jail": "sshd", **{key: state[key] for key in ("accepted", "stale", "future", "invalid")}, "healthy": state["future"] == state["invalid"] == 0}


def install_journal_time_policy():
    global _installed
    if _installed is not None or threading.active_count() != 1:
        raise ValueError("journal policy must be installed once before server threads")
    root = _qualified_sources()
    from fail2ban.version import version
    from fail2ban.server.filter import Filter
    from fail2ban.server.filtersystemd import FilterSystemd
    from fail2ban.server.mytime import MyTime
    if version != "1.0.2" or pathlib.Path(__import__(Filter.__module__, fromlist=["__file__"]).__file__) != root / "filter.py" or pathlib.Path(__import__(FilterSystemd.__module__, fromlist=["__file__"]).__file__) != root / "filtersystemd.py" or FilterSystemd.processLine is not Filter.processLine:
        raise ValueError("journal policy upstream implementation is not qualified")
    original = Filter.processLine

    def process_original_journal_time(instance, line, date=None):
        if instance.jailName != "sshd":
            return original(instance, line, date)
        state = _state(instance)
        with state["lock"]:
            # Journal timestamps are supplied by FilterSystemd, never inferred
            # from an SSH message, reused from a preceding line or set to now.
            now = MyTime.time()
            window = instance.getFindTime()
            if type(date) not in (int, float) or not math.isfinite(date) or date <= 0 or type(now) not in (int, float) or not math.isfinite(now) or now <= 0 or type(window) not in (int, float) or not math.isfinite(window) or not 1 <= window <= 604800 or type(line) is not tuple or len(line) != 3 or any(type(v) is not str for v in line) or sum(map(len, line)) > 262144 or instance.checkFindTime is not True or type(instance.inOperation) is not bool:
                state["invalid"] += 1
                raise ValueError("managed journal timestamp or filter state is invalid")
            if date > now:
                state["future"] += 1
                raise ValueError("managed journal timestamp is in the future; not retimed")
            if date < now - window:
                state["stale"] += 1
                return []
            mode = instance.inOperation
            # Upstream's restore-phase policy preserves authoritative time.
            # Apply that policy for this call only; keep findtime enabled and
            # restore the real run-loop mode even if matching raises.
            instance.inOperation = False
            try:
                result = original(instance, line, date)
                if any(type(row) not in (tuple, list) or len(row) != 4 or row[2] != date for row in result):
                    state["invalid"] += 1
                    raise ValueError("upstream matcher changed the journal event time")
                state["accepted"] += 1
                return result
            finally:
                instance.inOperation = mode

    FilterSystemd.processLine = process_original_journal_time
    _installed = (FilterSystemd, original, process_original_journal_time)
    return {"format": 1, "policy": _POLICY, "upstream_version": version, "jail": "sshd", "source_sha256": dict(_EXPECTED)}


def start_managed_server():
    import sys
    if len(sys.argv) != 1:
        raise ValueError("managed journal launcher accepts no caller options")
    install_journal_time_policy()
    from fail2ban.client.fail2banserver import exec_command_line
    return exec_command_line(["/usr/bin/fail2ban-server", "-f", "start"])


if __name__ == "__main__":
    start_managed_server()
