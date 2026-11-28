#!/usr/bin/env python3
"""Collect HTTP, restricted CLI and WAF evidence for one prepared P0 Nginx target."""

import argparse
import hashlib
import http.client
import json
import os
import pathlib
import pwd
import re
import sqlite3
import stat
import subprocess
import sys
import uuid
from contextlib import closing

from p0_soak_candidate import ID, SHA256, digest, installed_identity

HERE = pathlib.Path(__file__).resolve().parent
SITES = pathlib.Path("/srv/panel/sites")
APPS = pathlib.Path("/opt/panel/app-modules/nginx-waf/engines")
ENGINE_RECORDS = pathlib.Path("/var/lib/panel-executor/waf-engine-builds")
EXECUTOR = "/opt/panel/current/bin/panel-executor"
PROBE = "panel-p0-matrix.php"
CONFIG = ".p0-runtime-matrix.json"
HITS = ".p0-runtime-matrix-hits"
LIMIT = 65536
BODY_CASES = (
    ("ordinary_JSON", b'{"term":"ordinary"}', "application/json", 200),
    ("XSS_form", b"term=%3Cscript%3Ealert%281%29%3C%2Fscript%3E", "application/x-www-form-urlencoded", 403),
    ("SQLi_JSON", b"""{"term":"1' OR '1'='1' -- "}""", "application/json", 403),
)


def preflight(arguments, nginx):
    command = [sys.executable, "-E", "-s", "-B", str(HERE / "check-p0-runtime-matrix.py"), *arguments]
    run = subprocess.run(command, capture_output=True, check=False, timeout=1200)
    value = json.loads(run.stdout)
    if run.returncode != 0 or value.get("prerequisites_ready") is not True:
        raise ValueError("candidate preflight did not pass")
    if value["active_nginx"] != nginx:
        raise ValueError("requested Nginx target is not active")
    return value


def owned_read(path, uid):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_nlink != 1 or info.st_mode & 0o077:
            raise ValueError("unsafe matrix fixture file")
        data = file.read(LIMIT + 1)
        if len(data) > LIMIT:
            raise ValueError("matrix fixture exceeds 64 KiB")
        return data, (info.st_dev, info.st_ino)


def request(domain, path, agent="Panel P0 Matrix", headers=None, body=None):
    with closing(http.client.HTTPConnection("127.0.0.1", 19101, timeout=35)) as conn:
        conn.request("POST" if body is not None else "GET", path, body=body, headers={
            "Host": domain, "User-Agent": agent, **(headers or {}),
        })
        with closing(conn.getresponse()) as response:
            data = response.read(LIMIT + 1)
            if len(data) > LIMIT:
                raise ValueError("matrix HTTP response exceeds 64 KiB")
            return response.status, data, response.getheader("X-Panel-Config")


def owned_program_file(path, limit, owner=0):
    """Read the same private, ordinary inode; do not trust a maps pathname alone."""
    if path.resolve(strict=True) != path:
        raise ValueError("mapped WAF provenance contains a symbolic link")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != owner
                or before.st_nlink != 1 or before.st_mode & 0o022 or before.st_size > limit):
            raise ValueError("mapped WAF provenance ownership, type, links or size differs")
        raw = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
    keys = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_size", "st_nlink", "st_mtime_ns", "st_ctime_ns")
    identity = lambda value: tuple(getattr(value, key) for key in keys)
    if len(raw) > limit or identity(before) != identity(after) or identity(after) != identity(path.lstat()):
        raise ValueError("mapped WAF provenance changed during inspection")
    return raw, before


def owned_program_parents(path, root, owner=0):
    if path.resolve(strict=True) != path:
        raise ValueError("mapped WAF path contains a symbolic link")
    path.relative_to(root)
    current = path.parent
    while True:
        info = current.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != owner or info.st_mode & 0o022:
            raise ValueError("mapped WAF parent is not protected")
        if current == root:
            return
        current = current.parent


def mapped_library(fields, expected_sha, selected_job, owner=0):
    """An ELF SONAME may reuse an identical library from an earlier owned build.

    The selected connector still has to map its exact new inode. Only the
    library can use an alias: an executable mapping of one protected, original
    build inode with the exact selected library bytes and matching source.
    This does not requalify the earlier build for its now changed Nginx target.
    """
    if len(fields) != 6 or "x" not in fields[1] or not SHA256.fullmatch(expected_sha):
        raise ValueError("WAF library mapping is not executable or bound")
    path = pathlib.Path(fields[5])
    relative = path.relative_to(APPS).parts
    if len(relative) != 3 or not ID.fullmatch(relative[0]) or relative[1:] != ("lib", "libmodsecurity.so.3.0.17"):
        raise ValueError("WAF library mapping is outside a fixed owned build")
    source_job = relative[0]
    if not ID.fullmatch(selected_job):
        raise ValueError("selected WAF library build is invalid")
    records = {}
    for job in {source_job, selected_job}:
        record_path = ENGINE_RECORDS / (job + ".json")
        owned_program_parents(record_path, ENGINE_RECORDS, owner)
        raw, info = owned_program_file(record_path, LIMIT, owner)
        if info.st_mode & 0o077:
            raise ValueError("WAF build record is not private")
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("WAF library build contains duplicate fields")
                result[key] = value
            return result
        record = json.loads(raw, object_pairs_hook=unique)
        if not isinstance(record, dict) or type(record.get("format")) is not int or record.get("module_abi_validated") is not True:
            raise ValueError("WAF library build has invalid typed qualification")
        if (record.get("format"), record.get("job_id"), record.get("state"), record.get("architecture"),
                record.get("prefix"), record.get("engine_version"), record.get("module_abi_validated"),
                record.get("library_sha256")) != (
                1, job, "ready", "amd64", str(APPS / job), "3.0.17-yz2", True, expected_sha):
            raise ValueError("mapped WAF library does not bind an original qualified build")
        records[job] = (record, hashlib.sha256(raw).hexdigest())
    source, selected = records[source_job][0], records[selected_job][0]
    source_sha = source.get("source_sha256", {}).get("modsecurity", "")
    if not SHA256.fullmatch(source_sha) or source_sha != selected.get("source_sha256", {}).get("modsecurity"):
        raise ValueError("mapped WAF library source differs")
    owned_program_parents(path, APPS, owner)
    raw, info = owned_program_file(path, 128 << 20, owner)
    major, minor = (int(number, 16) for number in fields[3].split(":"))
    if (major, minor, int(fields[4])) != (os.major(info.st_dev), os.minor(info.st_dev), info.st_ino):
        raise ValueError("mapped WAF library device or inode differs")
    if hashlib.sha256(raw).hexdigest() != expected_sha:
        raise ValueError("mapped WAF library program digest differs")
    return {"path": str(path), "source_job": source_job, "record_sha256": records[source_job][1],
            "sha256": expected_sha, "device": [major, minor], "inode": info.st_ino}


def mappings(ready, target):
    current = ready["active_ingress"]
    engine = ready["waf_engine"][target]
    if not ID.fullmatch(engine["job"]):
        raise ValueError("unbound WAF job")
    base = APPS / engine["job"]
    wanted = (
        (base / "nginx/ngx_http_modsecurity_module.so", engine["module_sha256"]),
        (base / "lib/libmodsecurity.so.3.0.17", engine["library_sha256"]),
    )
    pid = str(current["pid"])
    master = pathlib.Path("/proc") / pid
    worker_ids = (master / "task" / pid / "children").read_text().split()
    if not worker_ids or not all(number.isdecimal() for number in worker_ids):
        raise ValueError("no Nginx worker available")
    libraries = {}
    for path, sha in wanted:
        info = path.stat()
        if not SHA256.fullmatch(sha) or digest(path) != sha:
            raise ValueError("loaded WAF program digest differs")
        for process in [master, *(pathlib.Path("/proc") / worker for worker in worker_ids)]:
            exe = process / "exe"
            if str(exe.resolve(strict=True)) != current["program"]["path"]:
                raise ValueError("Nginx process program differs")
            mapped = [line.split(maxsplit=5) for line in (process / "maps").read_text().splitlines()]
            if path.parent.name == "lib":
                # Reject ambiguous or different library copies, including an
                # unmanaged/system library with the same basename.
                candidates = [fields for fields in mapped if len(fields) == 6 and "x" in fields[1]
                              and pathlib.Path(fields[5]).name.startswith("libmodsecurity.so")]
                if len(candidates) != 1:
                    raise ValueError("Nginx does not map one original WAF library")
                libraries[int(process.name)] = mapped_library(candidates[0], sha, engine["job"])
                continue
            for fields in mapped:
                if len(fields) == 6 and fields[5] == str(path):
                    major, minor = (int(number, 16) for number in fields[3].split(":"))
                    if (major, minor, int(fields[4])) == (os.major(info.st_dev), os.minor(info.st_dev), info.st_ino):
                        break
            else:
                raise ValueError("Nginx process does not map the original WAF module or library")
    return {"master": int(pid), "workers": sorted(map(int, worker_ids)), "engine_job": engine["job"],
            "mapping_format": 2, "library_mappings": libraries}


def server_bindings(mysql):
    with closing(sqlite3.connect("file:/var/lib/panel/panel.db?mode=ro", uri=True)) as db:
        return [
            db.execute("SELECT port FROM mysql_servers WHERE id=?", (item["server"],)).fetchone()[0]
            for item in mysql
        ]


def fixture(site, mysql, ports):
    identifier = site["site"]
    if not ID.fullmatch(identifier):
        raise ValueError("invalid site identifier")
    uid = pwd.getpwnam("ps" + identifier[:24]).pw_uid
    root = SITES / identifier
    public, private = root / "public", root / "private"
    if any(path.resolve(strict=True) != path for path in (public, private)):
        raise ValueError("unmanaged matrix site directory")
    path = public / PROBE
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > LIMIT or digest(path) != digest(HERE / "p0-runtime-matrix-probe.php"):
        raise ValueError("site probe source does not match")
    config_path, hits_path = private / CONFIG, private / HITS
    raw, config_inode = owned_read(config_path, uid)
    config = json.loads(raw)
    if not SHA256.fullmatch(config["key"]) or len(config["mysql"]) != len(mysql):
        raise ValueError("matrix fixture requires an access key and two accounts")
    for actual, expected, port in zip(config["mysql"], mysql, ports):
        if (actual["user"], actual["database"], actual["port"]) != (
            "app_" + expected["account"][:20], expected["name"], port,
        ) or not re.fullmatch(r"[a-zA-Z0-9_]+", actual["database"]):
            raise ValueError("matrix fixture credentials do not bind to the preflight database")
        if not isinstance(actual["password"], str) or not actual["password"]:
            raise ValueError("matrix fixture password is missing")
    hits, hits_inode = owned_read(hits_path, uid)
    if re.fullmatch(rb"(?:[0-9a-f]{32}\n)*", hits) is None:
        raise ValueError("matrix hit log has unexpected content")
    return uid, config_path, raw, config_inode, hits_path, hits_inode, config


def expected_output(raw, php, mysql, rows, uid, trace, sapi):
    value = json.loads(raw)
    if value != {
        "php": php.removeprefix("php-"), "sapi": sapi, "uid": uid, "trace": trace,
        "mysql": mysql.removeprefix("mysql-"), "rows": rows, "system_denied": True, "write_denied": True,
    } or value.get("system_denied") is not True or value.get("write_denied") is not True:
        raise ValueError("probe version, identity, readonly checks or exact rows differ")
    return {"rows_sha256": hashlib.sha256(json.dumps(rows, ensure_ascii=False, separators=(",", ":")).encode()).hexdigest(),
            "php": value["php"], "mysql": value["mysql"], "uid": uid, "sapi": sapi}


def site_probes(ready, release, site, mysql, ports, expected, emit):
    uid, config_path, raw, config_inode, hits_path, hits_inode, config = fixture(site, mysql, ports)
    domain, identifier = site["domain"], site["site"]
    foreign = next(other["site"] for other in ready["site"].values() if other["site"] != identifier)
    own_path = "/__panel_health_" + identifier

    def hits():
        data, inode = owned_read(hits_path, uid)
        if inode != hits_inode:
            raise ValueError("matrix hit log was replaced")
        return data

    for case, url, agent, wanted in (
        ("own", own_path, "sqlmap", 200),
        ("foreign", "/__panel_health_" + foreign, "sqlmap", 403),
        ("query", own_path + "?q=union%20select", "Browser", 403),
    ):
        before = hits()
        status, body, signature = request(domain, url, agent)
        unchanged = hits() == before
        emit("health", site=identifier, case=case, status=status, php_not_reached=unchanged)
        if status != wanted or not unchanged:
            raise ValueError("health route did not respect its site binding")
        if case == "own" and (not re.fullmatch(b"panel:" + identifier.encode() + rb":[0-9a-f]{64}", body)
                              or signature != hashlib.sha256(body).hexdigest()):
            raise ValueError("health response belongs to another site or configuration")

    for index, (db_release, rows) in enumerate(expected):
        uri = "/" + PROBE + "?server=" + str(index)
        database = mysql[index]["database"]

        def http_probe(payload=None, content_type=None):
            trace = uuid.uuid4().hex
            before = hits()
            headers = {"X-Panel-P0-Key": config["key"], "X-Panel-P0-Trace": trace}
            if content_type:
                headers["Content-Type"] = content_type
            status, body, _ = request(domain, uri, headers=headers, body=payload)
            return status, body, trace, before, hits()

        status, body, trace, before, after = http_probe()
        if status != 200 or after != before + (trace + "\n").encode():
            raise ValueError("PHP HTTP probe did not reach the bound application once")
        result = expected_output(body, release, db_release, rows, uid, trace, "fpm-fcgi")
        trace = uuid.uuid4().hex
        before = hits()
        cli = subprocess.run(
            [EXECUTOR, "--site-cli", identifier, "--", PROBE, str(index), trace],
            capture_output=True, check=False, timeout=45,
        )
        if cli.returncode != 0 or len(cli.stdout) > LIMIT or hits() != before + (trace + "\n").encode():
            raise ValueError("restricted site CLI did not reach the bound application once")
        cli_result = expected_output(cli.stdout, release, db_release, rows, uid, trace, "cli")
        emit("combination", site=identifier, php=release, mysql=db_release, database=database,
             status=status, http=result, cli=cli_result)
        for case, payload, media, wanted in BODY_CASES:
            status, body, trace, before, after = http_probe(payload, media)
            reached = after == before + (trace + "\n").encode()
            emit("request_body", site=identifier, mysql=db_release, case=case, status=status,
                 php_reached=reached, hit_log_unchanged=(before == after),
                 response_sha256=hashlib.sha256(body).hexdigest())
            if status != wanted or (not reached if wanted == 200 else after != before):
                raise ValueError("WAF request-body case produced an unexpected result")
            if wanted == 200:
                expected_output(body, release, db_release, rows, uid, trace, "fpm-fcgi")
    for url in ("/private/" + CONFIG, "/..%2Fprivate/" + CONFIG):
        status, body, _ = request(domain, url)
        if status not in (400, 403, 404) or any(item["password"].encode() in body for item in config["mysql"]):
            raise ValueError("private matrix credentials are visible over HTTP")
    if owned_read(config_path, uid) != (raw, config_inode):
        raise ValueError("matrix credential fixture changed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--nginx", required=True)
    parser.add_argument("--expected", type=pathlib.Path, required=True, help="JSON mapping of MySQL releases to expected probe rows")
    parser.add_argument("--receipt", type=pathlib.Path, required=True, help="new private JSONL output")
    parser.add_argument("preflight", nargs=argparse.REMAINDER, help="arguments to check-p0-runtime-matrix.py after --")
    args = parser.parse_args()
    if os.geteuid() != 0 or args.preflight[:1] != ["--"]:
        parser.error("requires root on the prepared QA machine and preflight arguments after --")
    os.umask(0o077)
    with args.receipt.open("x") as file:
        def emit(kind, **fields):
            file.write(json.dumps({"kind": kind, **fields}, ensure_ascii=False) + "\n")
            file.flush()
            os.fsync(file.fileno())
        emit("started", target=args.nginx)
        try:
            before = preflight(args.preflight[1:], args.nginx)
            active = mappings(before, args.nginx)
            emit("bound", identity=before["identity"], nginx=before["active_ingress"], **active)
            expected = json.loads(args.expected.read_bytes())
            ordered = sorted(before["mysql"])
            if set(expected) != set(ordered) or any(
                not isinstance(rows, list) or not rows or any(
                    not isinstance(row, dict) or set(row) != {"id", "note"} or type(row["id"]) is not int
                    or not isinstance(row["note"], str) for row in rows
                ) for rows in expected.values()
            ):
                raise ValueError("expected SQL probe rows do not match the selected databases")
            mysql = [before["mysql"][version] for version in ordered]
            ports = server_bindings(mysql)
            for release, site in before["site"].items():
                site_probes(before, release, site, mysql, ports, [(version, expected[version]) for version in ordered], emit)
            after = preflight(args.preflight[1:], args.nginx)
            if installed_identity() != before["identity"] or mappings(after, args.nginx) != active or any(
                before[key] != after[key] for key in ("identity", "site", "mysql", "waf_engine", "runtime", "active_ingress")
            ):
                raise ValueError("candidate, runtime process or WAF binding changed during the checks")
            if (len(before["site"]), len(mysql)) != (8, 2):
                raise ValueError("runtime target does not cover eight PHP versions and both databases")
            emit("target_passed", combinations=16, body_checks=48, health_checks=24)
            return 0
        except (KeyError, TypeError, ValueError, OSError, sqlite3.Error, http.client.HTTPException, subprocess.SubprocessError) as error:
            # Structured events retain test results without serializing response bodies
            # or exception details that could contain private fixture data.
            emit("failed", error_type=type(error).__name__)
            print(str(error) if type(error) is ValueError else type(error).__name__, file=sys.stderr)
            return 1


if __name__ == "__main__":
    raise SystemExit(main())
