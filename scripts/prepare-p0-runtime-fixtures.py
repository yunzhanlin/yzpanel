#!/usr/bin/env python3
"""Prepare the PHP probe and private credentials for explicitly selected P0 QA sites."""

import argparse
import hashlib
import json
import os
import pathlib
import pwd
import re
import runpy
import secrets
import sqlite3
import stat
import sys
from contextlib import ExitStack, closing

from p0_soak_candidate import SHA256, installed_identity

HERE = pathlib.Path(__file__).resolve().parent
SITES = pathlib.Path("/srv/panel/sites")
DB = "file:/var/lib/panel/panel.db?mode=ro"
RUNTIMES = runpy.run_path(str(HERE / "check-p0-runtime-matrix.py"))
PROBE = runpy.run_path(str(HERE / "test-p0-runtime-target.py"))
Panel = runpy.run_path(str(HERE / "start-p0-soak.py"))["Panel"]
MAX = 65536


def describe(sites, databases, accounts):
    found_sites, mysql = {}, []
    with closing(sqlite3.connect(DB, uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        for release, identifier in sites.items():
            row = db.execute(
                """SELECT s.id,s.domain,s.status,s.php_version_id,i.installation_id,i.family
                   FROM sites s JOIN runtime_instances i ON i.id=s.runtime_instance_id WHERE s.id=?""",
                (identifier,),
            ).fetchone()
            if row is None or tuple(row)[2:] != ("running", release, release, "php"):
                raise ValueError("selected site does not use its expected PHP release")
            found_sites[release] = dict(row)
        for release in sorted(databases):
            row = db.execute(
                """SELECT d.id AS database_id,d.name AS database_name,d.status AS database_status,
                          s.id AS server_id,s.release_id,s.port,
                          a.id AS account_id,a.username,a.status AS account_status,a.enabled,
                          a.role,a.database_ids,a.revision
                   FROM mysql_databases d JOIN mysql_servers s ON d.server_id=s.id
                   JOIN mysql_accounts a ON a.server_id=s.id WHERE d.id=? AND a.id=?""",
                (databases[release], accounts[release]),
            ).fetchone()
            if row is None or tuple(row[key] for key in ("release_id", "database_status", "account_status", "enabled", "role")) != (
                release, "ready", "ready", 1, "readonly",
            ):
                raise ValueError("selected account and database do not match the required readonly role and release")
            if json.loads(row["database_ids"]) != [row["database_id"]] or row["username"] != "app_" + row["account_id"][:20]:
                raise ValueError("selected account is not scoped to the exact probe database")
            if not re.fullmatch(r"[a-zA-Z0-9_]+", row["database_name"]) or not 1 <= row["port"] <= 65535:
                raise ValueError("invalid database or port for the PDO probe")
            mysql.append(dict(row))
    return found_sites, mysql


def read_owned(directory, name, uid, gid, mode):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (stat.S_ISREG(info.st_mode), info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode), info.st_nlink) != (
            True, uid, gid, mode, 1,
        ):
            raise ValueError("existing fixture has unexpected ownership, mode or links")
        raw = stream.read(MAX + 1)
        if len(raw) > MAX:
            raise ValueError("existing fixture exceeds 64 KiB")
        return raw, info.st_ino


def publish(directory, name, raw, uid, gid, mode):
    temp = ".p0-fixture-" + secrets.token_hex(16)
    fd = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fchown(stream.fileno(), uid, gid)
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
        try:
            os.link(temp, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
        except FileExistsError:
            return False
    finally:
        os.unlink(temp, dir_fd=directory)
    os.fsync(directory)
    return True


def prepare_site(site, credentials, probe):
    owner = pwd.getpwnam("ps" + site["id"][:24])
    uid, gid = owner.pw_uid, owner.pw_gid
    entries = []
    with ExitStack() as stack:
        def directory(path, parent=None):
            fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY, dir_fd=parent)
            stack.callback(os.close, fd)
            return fd

        site_fd = directory(site["id"], directory(SITES))
        private = directory("private", site_fd)
        public = directory("public", site_fd)
        def validate(name, raw):
            if name == PROBE["HITS"]:
                valid = re.fullmatch(rb"(?:[0-9a-f]{32}\n)*", raw) is not None
            elif name == PROBE["CONFIG"]:
                existing = json.loads(raw)
                valid = set(existing) == {"key", "mysql"} and SHA256.fullmatch(existing["key"]) and existing["mysql"] == credentials
            else:
                valid = raw == probe
            if not valid:
                raise ValueError("existing fixture content differs from the selected QA inputs")

        files = (
            (PROBE["HITS"], private, 0o600, b""),
            (PROBE["CONFIG"], private, 0o600,
             json.dumps({"key": secrets.token_hex(32), "mysql": credentials}, separators=(",", ":")).encode() + b"\n"),
            (PROBE["PROBE"], public, 0o644, probe),
        )
        for name, parent, mode, _ in files:
            current = read_owned(parent, name, uid, gid, mode)
            if current is not None:
                validate(name, current[0])
        for name, parent, mode, initial in files:
            current = read_owned(parent, name, uid, gid, mode)
            created = current is None and publish(parent, name, initial, uid, gid, mode)
            current = read_owned(parent, name, uid, gid, mode)
            if current is None:
                raise ValueError("fixture disappeared during preparation")
            raw, inode = current
            validate(name, raw)
            entries.append({"name": name, "mode": format(mode, "04o"), "inode": inode, "created": created})
        for fd, relative in ((private, "private"), (public, "public")):
            visible = SITES / site["id"] / relative
            if visible.resolve(strict=True) != visible or not os.path.samestat(os.fstat(fd), visible.stat()):
                raise ValueError("site directory changed during preparation")
    return {"site": site["id"], "domain": site["domain"], "files": entries}


def account_credentials(panel, mysql):
    result = []
    for row in mysql:
        data = panel.request("/databases/accounts/" + row["account_id"] + "/credentials", {})
        if (data["username"], data["host"], data["port"], data["databases"], data["enabled"], data["revision"]) != (
            row["username"], "127.0.0.1", row["port"], [row["database_name"]], True, row["revision"],
        ) or not isinstance(data["password"], str) or not data["password"]:
            raise ValueError("Executor returned credentials for a different account binding")
        result.append({"user": data["username"], "password": data["password"], "port": data["port"],
                       "database": row["database_name"]})
    return result


def prepare(args, sites, databases, accounts):
    candidate = installed_identity()
    if candidate["release"] != args.release or candidate["programs"] != {
        "panel": args.core_sha256, "panel-executor": args.executor_sha256,
    }:
        raise ValueError("installed candidate does not match the selected release and program digests")
    bindings = describe(sites, databases, accounts)
    known_sites, mysql = bindings
    fd = os.open(args.access_file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if info.st_uid != 0 or not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size > MAX:
            raise ValueError("panel access file must be a private root-owned file no larger than 64 KiB")
        raw = stream.read(MAX + 1)
        if len(raw) > MAX:
            raise ValueError("panel access file exceeds 64 KiB")
        login = json.loads(raw)
    panel = Panel(args.origin, login)
    try:
        credentials = account_credentials(panel, mysql)
    finally:
        panel.close()
    if installed_identity() != candidate or describe(sites, databases, accounts) != bindings:
        raise ValueError("candidate or resource binding changed before fixture publication")
    probe = (HERE / "p0-runtime-matrix-probe.php").read_bytes()
    prepared = {release: prepare_site(site, credentials, probe) for release, site in known_sites.items()}
    if installed_identity() != candidate or describe(sites, databases, accounts) != bindings:
        raise ValueError("candidate or resource binding changed during fixture publication")
    return {
        "candidate": candidate, "probe_sha256": hashlib.sha256(probe).hexdigest(), "site": prepared,
        "mysql": {row["release_id"]: {key: row[key] for key in ("database_id", "server_id", "account_id", "port", "revision")}
                  for row in mysql},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", required=True)
    parser.add_argument("--core-sha256", required=True)
    parser.add_argument("--executor-sha256", required=True)
    parser.add_argument("--origin", default="http://127.0.0.1:27727")
    parser.add_argument("--access-file", type=pathlib.Path, default=pathlib.Path("/etc/panel/first-login.json"))
    for name in ("site", "database", "account"):
        parser.add_argument("--" + name, action="append", default=[], metavar="RELEASE=ID")
    args = parser.parse_args()
    if os.geteuid() != 0 or not all(SHA256.fullmatch(value) for value in (args.core_sha256, args.executor_sha256)):
        parser.error("requires root on the QA candidate and two exact program digests")
    sites, databases, accounts = (RUNTIMES["bindings"](parser, values, RUNTIMES[family]) for values, family in (
        (args.site, "PHP"), (args.database, "MYSQL"), (args.account, "MYSQL"),
    ))
    if not sites or set(databases) != set(RUNTIMES["MYSQL"]) or set(accounts) != set(databases):
        parser.error("provide at least one exact QA site and both MySQL database and account bindings")
    os.umask(0o077)
    try:
        result = prepare(args, sites, databases, accounts)
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error) as error:
        print(str(error) if type(error) is ValueError else type(error).__name__, file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
