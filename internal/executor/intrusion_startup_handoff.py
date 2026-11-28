"""Restore the original in-memory ticket times during one qualified start."""

import hashlib
import ipaddress
import math
import os
import pathlib
import re
import sqlite3
import stat
import threading


_SOURCE_SHA256 = {
    "jail.py": "1bdfe8b5177e30beb1b15a6a50699f9e8ef6018a9fd45baddb606c6e4021aff9",
    "database.py": "79102e3d42d0792ba50e27e8d19719f062e59fab6aae0725e73e518547df0d3e",
    "ticket.py": "deeadf4e73539b52fd33721daf8865f96b89b4333b74f3a3ff93d6b8608c6cb7",
    "actions.py": "8bc7022f5bbeb9a52aaa5e2ac56d5c2d58dbe19b95fd640c16ac71854159964b",
    "banmanager.py": "48f8dc152458a78778ace8b8fabc12a30b26e84a028e57c2f70d3a047f01c48d",
}
_MAX_TICKETS = 512
_MAX_DATA_BYTES = 65536
_MAX_RECORD_AGE = 90
_TICKET_FIELDS = {"ip", "start", "end", "duration", "bancount"}


def _qualified_sources():
    root = pathlib.Path("/usr/lib/python3/dist-packages/fail2ban/server")
    for parent in (root, *root.parents):
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o7022:
            raise ValueError("ticket handoff upstream parent is not trusted")
    for leaf, expected in _SOURCE_SHA256.items():
        path = root / leaf
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
            before = os.fstat(source.fileno())
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_nlink != 1
                    or before.st_mode & 0o7022 or not 0 < before.st_size <= 262144):
                raise ValueError("ticket handoff upstream source is not trusted")
            data = source.read(262145)
            after = os.fstat(source.fileno())
        identity = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_gid, s.st_nlink,
                              s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        if (identity(before) != identity(after) or identity(before) != identity(path.lstat())
                or len(data) != before.st_size or hashlib.sha256(data).hexdigest() != expected):
            raise ValueError("ticket handoff upstream source changed")
    return root


def _finite_time(value):
    return type(value) in (int, float) and 0 < value < (1 << 53) and math.isfinite(value)


def _original_rows(rows, captured_at, bound=True):
    if not _finite_time(captured_at) or type(rows) is not list or len(rows) > _MAX_TICKETS:
        raise ValueError("ticket handoff capture is not bounded")
    fields = _TICKET_FIELDS | {"data_sha256"} if bound else _TICKET_FIELDS
    validated = {}
    for row in rows:
        if type(row) is not dict or set(row) != fields:
            raise ValueError("ticket handoff row has unexpected fields")
        if type(row["ip"]) is not str or len(row["ip"]) > 45:
            raise ValueError("ticket handoff address is not canonical")
        address = ipaddress.ip_address(row["ip"])
        if (str(address) != row["ip"] or getattr(address, "scope_id", None) is not None
                or getattr(address, "ipv4_mapped", None) is not None or row["ip"] in validated):
            raise ValueError("ticket handoff address is duplicated or noncanonical")
        start, end, duration, count = (row[k] for k in ("start", "end", "duration", "bancount"))
        if (not _finite_time(start) or start > captured_at or type(duration) is not int
                or not -1 <= duration < (1 << 53) or duration == 0
                or type(count) is not int or not 1 <= count < (1 << 63)):
            raise ValueError("ticket handoff timing or persisted identity is invalid")
        if bound and (type(row["data_sha256"]) is not str
                      or re.fullmatch("[0-9a-f]{64}", row["data_sha256"]) is None):
            raise ValueError("ticket handoff persisted digest is invalid")
        if duration == -1:
            from fail2ban.server.ticket import Ticket
            if type(end) not in (int, float) or end != Ticket.MAX_TIME:
                raise ValueError("ticket handoff permanent deadline is invalid")
        elif not _finite_time(end) or end <= captured_at or end != start + duration:
            raise ValueError("ticket handoff deadline differs from the original")
        validated[row["ip"]] = dict(row)
    return validated


def _persisted_rows(connection, rows, now):
    ip_filter = ",".join("?" for _ in rows) or "NULL"
    # Include every original row (even one expiring at this boundary) and
    # reject any other persisted ban that stock startup would treat as live.
    query = (
        "SELECT ip,timeofban,bantime,bancount,substr(CAST(data AS BLOB),1,?) "
        "FROM bips WHERE jail=? AND (ip IN (" + ip_filter + ") "
        "OR typeof(timeofban)!='integer' OR typeof(bantime)!='integer' "
        "OR bantime<0 OR timeofban+bantime>?) LIMIT ?"
    )
    return connection.execute(query, (_MAX_DATA_BYTES + 1, "sshd", *rows, now, _MAX_TICKETS + 1)).fetchall()


def _match_persisted_row(persisted, original):
    _, start, duration, count, data = persisted
    if (type(start) is not int or start != round(original["start"])
            or type(duration) is not int or duration != original["duration"]
            or type(count) is not int or count != original["bancount"]
            or type(data) is not bytes or not 0 < len(data) <= _MAX_DATA_BYTES):
        raise ValueError("ticket handoff persisted ban differs from its capture")
    digest = hashlib.sha256(data).hexdigest()
    if "data_sha256" in original and original["data_sha256"] != digest:
        raise ValueError("ticket handoff persisted ban differs from its capture")
    return digest


def bind_exact_ticket_handoff(connection, original_rows, captured_at):
    """Bind authenticated live ticket fields to the current read-only SQL image."""
    rows = _original_rows(original_rows, captured_at, bound=False)
    if (type(connection) is not sqlite3.Connection or connection.in_transaction
            or connection.execute("PRAGMA query_only").fetchone() != (1,)):
        raise ValueError("ticket handoff binding requires a read-only database")
    bound = {}
    for persisted in _persisted_rows(connection, rows, captured_at):
        address = persisted[0]
        if address not in rows or address in bound:
            raise ValueError("ticket handoff found an unaccounted persisted ban")
        bound[address] = dict(rows[address], data_sha256=_match_persisted_row(persisted, rows[address]))
    if bound.keys() != rows.keys():
        raise ValueError("ticket handoff is missing a live original ban")
    return [bound[address] for address in rows]


def _load_original_tickets(jail, rows, now):
    from fail2ban.server.database import Fail2BanDb
    from fail2ban.server.ticket import FailTicket

    database = jail.database
    if jail.name != "sshd" or type(database) is not Fail2BanDb or type(database._db) is not sqlite3.Connection:
        raise ValueError("ticket handoff lacks the qualified Fail2ban database")
    database_connection = database._db
    staged = []
    with database._lock:
        if database_connection.in_transaction:
            raise ValueError("ticket handoff requires its own read snapshot")
        database_connection.execute("BEGIN")
        try:
            seen = set()
            for persisted in _persisted_rows(database_connection, rows, now):
                address, start, duration, count, _ = persisted
                original = rows.get(address)
                if original is None or address in seen:
                    raise ValueError("ticket handoff found an unaccounted persisted ban")
                _match_persisted_row(persisted, original)
                seen.add(address)
                if duration != -1 and original["end"] <= now:
                    continue
                # Ask the qualified stock decoder for this exact row, without
                # allowing the rounded integer cutoff to omit a live ticket.
                ticket = database.getCurrentBans(
                    jail=jail, ip=address, fromtime=start - 1, correctBanTime=False,
                    maxmatches=jail.filter.failManager.maxMatches,
                )
                if (type(ticket) is not FailTicket or str(ticket.getID()) != address
                        or ticket.getTime() != start or ticket.getBanTime() != duration
                        or ticket.getBanCount() != count or jail.filter.inIgnoreIPList(ticket.getID(), log_ignore=True)):
                    raise ValueError("ticket handoff could not reconstruct the captured ban")
                ticket.setTime(original["start"])
                ticket.restored = True
                # The qualified BanManager increments on insertion, including
                # restored tickets. Offset that one insertion on this private
                # queued ticket so the live count agrees with the capture.
                ticket.setBanCount(count - 1, always=True)
                if ticket.getEndOfBanTime() != original["end"]:
                    raise ValueError("ticket handoff changed the original deadline")
                staged.append(ticket)
            if any(row["ip"] not in seen and (row["duration"] == -1 or row["end"] > now)
                   for row in rows.values()):
                raise ValueError("ticket handoff is missing a live original ban")
        finally:
            database_connection.rollback()
    return staged


def install_exact_ticket_handoff(rows, captured_at, *, database_path=None):
    """Install once before server threads. The caller supplies the sealed handoff."""
    root = _qualified_sources()
    from fail2ban import version
    from fail2ban.server import actions, banmanager, database, jail, ticket
    from fail2ban.server.mytime import MyTime

    if (version.version != "1.0.2" or threading.active_count() != 1
            or any(pathlib.Path(module.__file__) != root / leaf for module, leaf in
                   ((actions, "actions.py"), (banmanager, "banmanager.py"), (database, "database.py"),
                    (jail, "jail.py"), (ticket, "ticket.py")))
            or getattr(jail.Jail.start, "_panel_exact_ticket_handoff", False)):
        raise ValueError("ticket handoff requires a fresh qualified server")
    originals = _original_rows(rows, captured_at)
    original_start = jail.Jail.start
    attempted = False

    def start_with_original_tickets(instance):
        nonlocal attempted
        if instance.name != "sshd":
            return original_start(instance)
        if attempted or type(instance) is not jail.Jail or instance.isAlive():
            raise ValueError("ticket handoff already attempted or jail is not fresh")
        attempted = True
        if database_path is not None:
            database_instance = instance.database
            if (type(database_instance) is not database.Fail2BanDb
                    or database_instance._db.execute("PRAGMA database_list").fetchall() != [(0, "main", database_path)]):
                raise ValueError("ticket handoff database differs from the bound stock database")
        now = MyTime.time()
        if not _finite_time(now) or not captured_at <= now <= captured_at + _MAX_RECORD_AGE:
            raise ValueError("ticket handoff capture is outside its start window")
        staged = _load_original_tickets(instance, originals, now)
        queued_at = MyTime.time()
        if not _finite_time(queued_at) or not now <= queued_at <= captured_at + _MAX_RECORD_AGE:
            raise ValueError("ticket handoff start window expired while reading")
        # Queue all validated originals before either of the stock threads
        # can enqueue fresh events. A restored ticket never writes a new ban.
        for pending in staged:
            if pending.getBanTime() == -1 or pending.getEndOfBanTime() > queued_at:
                instance.putFailTicket(pending)
        instance.filter.start()
        instance.actions.start()
        jail.logSys.info("Jail %r started with original ticket deadlines", instance.name)
        # Restore ordinary behavior only after this startup completed. A
        # failed or partial attempt stays fenced for this process.
        jail.Jail.start = original_start

    start_with_original_tickets._panel_exact_ticket_handoff = True
    jail.Jail.start = start_with_original_tickets
