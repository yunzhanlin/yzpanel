#!/usr/bin/env python3
"""Independently check completed Debian 12 runtime acceptance without rerunning it."""

import argparse
import json
import os
import pathlib
import pwd
import re
import runpy
import sqlite3
import stat
import subprocess
from contextlib import closing

from p0_soak_candidate import ID, SHA256, digest, installed_identity

HERE = pathlib.Path(__file__).resolve().parent
ACCEPTANCE = runpy.run_path(str(HERE / "run-p0-runtime-acceptance.py"))
MATRIX = ACCEPTANCE["MATRIX"]
SITES = ACCEPTANCE["SITES"]
NGINX, PHP, MYSQL = (MATRIX[name] for name in ("NGINX", "PHP", "MYSQL"))
read_private, sha, fixed_json = (MATRIX[name] for name in ("read_private", "sha", "fixed_json"))
COUNTS = {"combinations": 80, "body_checks": 240, "health_checks": 120}
DB = ACCEPTANCE["DB"]
APPS = pathlib.Path("/opt/panel/app-modules/nginx-waf/engines")
ENGINE_RECORDS = pathlib.Path("/var/lib/panel-executor/waf-engine-builds")


def private_directory(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("acceptance directory must be private and root-owned")


def verify_sources(producer, names, recorded):
    if set(names) != set(recorded):
        raise ValueError("producer source inventory differs")
    for name in names:
        source = producer / name
        info = source.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("producer source must be an ordinary root-owned file")
        if digest(source) != recorded[name]:
            raise ValueError(f"original producer source changed: {name}")


def expected_row_digests(raw):
    rows = json.loads(raw)
    if not isinstance(rows, dict) or set(rows) != set(MYSQL):
        raise ValueError("expected rows must bind both MySQL releases")
    out = {}
    for release, values in rows.items():
        if not isinstance(values, list) or not values or any(
            not isinstance(row, dict) or set(row) != {"id", "note"}
            or type(row["id"]) is not int or not isinstance(row["note"], str)
            for row in values
        ):
            raise ValueError("invalid expected MySQL rows")
        # Match the bytes hashed by the original HTTP and CLI probe.
        out[release] = sha(json.dumps(values, ensure_ascii=False, separators=(",", ":")).encode())
    return out


def verify_library_evidence(bound, engine):
    """Check new inode-bound evidence; original pre-format2 receipts stay historical."""
    if "mapping_format" not in bound:
        if "library_mappings" in bound:
            raise ValueError("unversioned WAF library mapping evidence")
        return
    if type(bound["mapping_format"]) is not int or bound["mapping_format"] != 2:
        raise ValueError("unsupported WAF library mapping evidence")
    processes = {str(bound["master"]), *(str(pid) for pid in bound["workers"])}
    mappings = bound.get("library_mappings")
    if not isinstance(mappings, dict) or set(mappings) != processes:
        raise ValueError("WAF library evidence lacks a managed process")
    selected = json.loads(read_private(ENGINE_RECORDS / (engine["job"] + ".json")))
    for row in mappings.values():
        if not isinstance(row, dict) or set(row) != {"path", "source_job", "record_sha256", "sha256", "device", "inode"}:
            raise ValueError("invalid WAF library mapping fields")
        job = row["source_job"]
        if not isinstance(job, str) or not ID.fullmatch(job) or row["sha256"] != engine["library_sha256"]:
            raise ValueError("mapped WAF library does not bind selected program bytes")
        path = APPS / job / "lib/libmodsecurity.so.3.0.17"
        if row["path"] != str(path) or path.resolve(strict=True) != path:
            raise ValueError("mapped WAF library path differs")
        current = path.parent
        while True:
            info = current.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                raise ValueError("mapped WAF library parent is not protected")
            if current == APPS:
                break
            current = current.parent
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o022
                or type(row["inode"]) is not int or row["inode"] != info.st_ino
                or not isinstance(row["device"], list) or len(row["device"]) != 2
                or any(type(value) is not int for value in row["device"])
                or row["device"] != [os.major(info.st_dev), os.minor(info.st_dev)]
                or digest(path) != engine["library_sha256"]):
            raise ValueError("original mapped WAF library inode, ownership or digest changed")
        raw = read_private(ENGINE_RECORDS / (job + ".json"))
        if sha(raw) != row["record_sha256"]:
            raise ValueError("original mapped WAF library record changed")
        record = json.loads(raw)
        if (type(record.get("format")) is not int or record.get("format") != 1
                or record.get("job_id") != job or record.get("state") != "ready"
                or record.get("prefix") != str(APPS / job) or record.get("architecture") != "amd64"
                or record.get("module_abi_validated") is not True or record.get("engine_version") != "3.0.17-yz2"
                or record.get("library_sha256") != engine["library_sha256"]
                or not SHA256.fullmatch(record.get("source_sha256", {}).get("modsecurity", ""))
                or record["source_sha256"]["modsecurity"] != selected.get("source_sha256", {}).get("modsecurity")):
            raise ValueError("original library evidence does not bind its qualified source")


def verify_probe(folder, label, target, record, baseline, rows, site_uids):
    name = record["completed"]
    pattern = re.escape(label) + r"-[0-9a-f]{32}\.jsonl"
    attempts = record["attempts"]
    if not isinstance(attempts, list) or not attempts or attempts[-1] != name or (
        len(set(attempts)) != len(attempts) or not all(re.fullmatch(pattern, value) for value in attempts)
    ) or "failed" in record:
        raise ValueError("invalid original probe file binding")
    path = folder / name
    raw = read_private(path)
    if sha(raw) != record["sha256"] or MATRIX["target_receipt"](path, target, baseline) != record["sha256"]:
        raise ValueError("original probe receipt digest differs")
    events = [json.loads(line) for line in raw.splitlines()]
    bound = events[1]
    processes = [bound["master"], *bound["workers"]]
    if len(processes) != len(set(processes)) or any(type(pid) is not int or pid <= 1 for pid in processes):
        raise ValueError("invalid recorded Nginx process identity")
    verify_library_evidence(bound, baseline["waf_engine"][target])
    for event in events[2:-1]:
        if event["kind"] == "combination":
            common = {
                "php": event["php"].removeprefix("php-"),
                "mysql": event["mysql"].removeprefix("mysql-"),
                "uid": site_uids[event["site"]],
                "rows_sha256": rows[event["mysql"]],
            }
            if event["http"] != {**common, "sapi": "fpm-fcgi"} or event["cli"] != {**common, "sapi": "cli"}:
                raise ValueError("recorded PHP/CLI/PDO identity or expected rows differ")
        elif event["kind"] == "request_body" and not SHA256.fullmatch(event["response_sha256"]):
            raise ValueError("invalid WAF response digest")
    return record["sha256"]


def verify_switches(matrix, order):
    origin = matrix["origin"]
    sequence = list(zip(order[1:], order, order[1:])) + [("restore", order[-1], origin)]
    if set(matrix["switches"]) != {label for label, _, _ in sequence}:
        raise ValueError("matrix lacks the complete switch and return sequence")
    jobs, keys = set(), set()
    for label, old, new in sequence:
        record = matrix["switches"][label]
        job, key = record["job"], record["key"]
        if not ID.fullmatch(job) or not ID.fullmatch(key) or job in jobs or key in keys or (
            record["from"], record["to"], record["phase"], record["job_state"], record.get("reply_job", job)
        ) != (old, new, "committed", "succeeded", job):
            raise ValueError("invalid original Nginx switch identity")
        jobs.add(job)
        keys.add(key)
        if MATRIX["original_job"](key) != (job, new, "switch_nginx", "succeeded") or (
            MATRIX["guard_sha"](job, old, new, matrix["baseline"]["waf_engine"]) != record["guard_sha256"]
        ):
            raise ValueError("original Nginx switch or WAF guard changed")
    return len(jobs)


def verify_mysql(acceptance, baseline, plan):
    original = acceptance["original_mysql"]
    actual = ACCEPTANCE["mysql_inventory"](plan)
    if set(original) != set(MYSQL) or set(actual) != set(MYSQL):
        raise ValueError("original MySQL lifecycle inventory is incomplete")
    for item in actual.values():
        item["native"] = ACCEPTANCE["native_instance"](item)
    if actual != original:
        raise ValueError("MySQL instances did not retain the original lifecycle state")
    operations = acceptance["mysql_operations"]
    expected = {release + ":" + action for release, instance in original.items()
                if instance["status"] == "stopped" for action in ("start", "stop")}
    if set(operations) != expected:
        raise ValueError("original MySQL start and stop receipts differ")
    jobs, keys = set(), set()
    with closing(sqlite3.connect(DB, uri=True)) as db:
        db.execute("BEGIN")
        for release, item in original.items():
            binding = item["binding"]
            running = baseline[release]
            server = binding["server_id"]
            if (running["server"], running["database"], running["account"]) != (
                server, plan["databases"][release], plan["accounts"][release]
            ):
                raise ValueError("original MySQL matrix target differs")
            native = {name: running[name] for name in ("unit", "pid", "invocation", "program")}
            if item["status"] == "running":
                if native != item["native"]:
                    raise ValueError("original running MySQL process differs")
                continue
            for action, wanted in (("start", native), ("stop", item["native"])):
                op = operations[release + ":" + action]
                job, key = op["job"], op["key"]
                if not ID.fullmatch(job) or not ID.fullmatch(key) or job in jobs or key in keys or (
                    op["server"], op["action"], op["state"], op.get("reply_job", job), op["native"]
                ) != (server, action, "succeeded", job, wanted):
                    raise ValueError("invalid original MySQL task identity")
                jobs.add(job)
                keys.add(key)
                row = db.execute(
                    "SELECT id,target_id,kind,state FROM mysql_jobs WHERE idempotency_key=?", (key,),
                ).fetchone()
                if row != (job, server, action + "_instance", "succeeded"):
                    raise ValueError("original MySQL lifecycle task changed")
    return len(jobs)


def verify(args):
    private_directory(args.run_dir)
    acceptance_file = args.run_dir / "acceptance.json"
    acceptance_raw = read_private(acceptance_file)
    acceptance = json.loads(acceptance_raw)
    if acceptance["phase"] != "passed" or acceptance["outcome"] != "matrix_passed":
        raise ValueError("runtime acceptance has not reached the passed terminal state")
    matrix_dir = args.run_dir / "matrix"
    private_directory(matrix_dir)
    matrix_file = matrix_dir / "matrix.json"
    matrix_raw = read_private(matrix_file)
    if sha(matrix_raw) != acceptance["matrix_sha256"]:
        raise ValueError("acceptance does not bind the original matrix")
    matrix = json.loads(matrix_raw)
    origin = matrix["origin"]
    if matrix["format"] != 1 or matrix["phase"] != "matrix_passed" or matrix["counts"] != COUNTS or (
        origin not in NGINX or matrix["active"] != origin or acceptance["original_nginx"] != origin
    ):
        raise ValueError("matrix did not complete the original five targets and return")
    baseline = matrix["baseline"]
    identity = installed_identity()
    parent_input, matrix_input = acceptance["binding"], matrix["input"]
    if baseline["identity"] != identity or parent_input["candidate"] != identity:
        raise ValueError("matrix belongs to a different installed candidate")
    plan_raw = read_private(args.site_plan, 65536)
    plan = SITES["checked_plan"](plan_raw)
    expected = read_private(args.expected, 65536)
    waf_raw = read_private(args.waf_state)
    waf = json.loads(waf_raw)
    if (plan["release"], plan["programs"]) != (identity["release"], identity["programs"]) or (
        parent_input["plan_sha256"], parent_input["expected_sha256"], acceptance["waf_ready_sha256"]
    ) != (sha(plan_raw), sha(expected), sha(waf_raw)) or waf["phase"] != "waf_ready" or (
        waf["binding"]["candidate"], waf["binding"]["plan_sha256"], waf["target"]["active"]
    ) != (identity, sha(plan_raw), origin):
        raise ValueError("original plan, expected SQL or WAF readiness differs")
    ACCEPTANCE["check_matrix_arguments"](waf["target"], plan)
    arguments = acceptance["matrix_arguments"]
    if arguments != waf["target"]["matrix_arguments"] or (
        matrix_input["arguments_sha256"], matrix_input["expected_sha256"], matrix_input["origin"], matrix_input["access_file"]
    ) != (sha(fixed_json(arguments)), sha(expected), parent_input["origin"], parent_input["access_file"]):
        raise ValueError("parent and child input bindings differ")
    verify_sources(args.producer_dir, (*SITES["SOURCES"], "prepare-p0-runtime-waf.py",
                                      "run-p0-runtime-acceptance.py"), parent_input["source_sha256"])
    verify_sources(args.producer_dir, [path.name for path in MATRIX["INPUT_FILES"]], matrix_input["sources"])
    for group, releases in (("site", PHP), ("mysql", MYSQL), ("waf_engine", NGINX), ("runtime", (*NGINX, *PHP, *MYSQL))):
        if set(baseline[group]) != set(releases):
            raise ValueError("matrix baseline inventory differs")
    arguments_by_flag = {}
    for flag, value in zip(arguments[::2], arguments[1::2]):
        arguments_by_flag.setdefault(flag, set()).add(value)
    for flag, group, field, releases in (
        ("--site", "site", "site", PHP), ("--database", "mysql", "database", MYSQL),
        ("--account", "mysql", "account", MYSQL), ("--engine-job", "waf_engine", "job", NGINX),
        ("--install-job", "runtime", "job", (*NGINX[1:], *PHP, *MYSQL)),
    ):
        if arguments_by_flag[flag] != {release + "=" + baseline[group][release][field] for release in releases}:
            raise ValueError(f"matrix baseline differs from the original {flag} binding")
    if MATRIX["selection"]() != origin or MATRIX["policy"](origin, baseline["waf_engine"]) != matrix["policy_sha256"]:
        raise ValueError("original Nginx or WAF policy differs")
    site_uids = {}
    modes = {entry["site_id"]: entry["policy"]["mode"] for entry in waf["final_settings"]["body"]["sites"]}
    with closing(sqlite3.connect(DB, uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        for release, site in baseline["site"].items():
            identifier = site["site"]
            current = ACCEPTANCE["PRECHECK"]["inspect_site"](db, release, identifier, baseline["runtime"][release], modes)
            if current != site:
                raise ValueError("original PHP-FPM site binding or process changed")
            uid = pwd.getpwnam("ps" + identifier[:24]).pw_uid
            if type(uid) is not int or uid <= 0 or uid in site_uids.values():
                raise ValueError("original site account identity differs")
            site_uids[identifier] = uid
    order = [origin, *(target for target in NGINX if target != origin)]
    targets = {**{target: target for target in order}, "original_return": origin}
    if set(matrix["probes"]) != set(targets):
        raise ValueError("matrix does not include every target and the return probe")
    rows = expected_row_digests(expected)
    probes = {label: verify_probe(matrix_dir, label, target, matrix["probes"][label], baseline, rows, site_uids)
              for label, target in targets.items()}
    switches = verify_switches(matrix, order)
    lifecycle = verify_mysql(acceptance, baseline["mysql"], plan)
    if installed_identity() != identity or MATRIX["selection"]() != origin or (
        read_private(acceptance_file) != acceptance_raw or read_private(matrix_file) != matrix_raw
    ):
        raise ValueError("candidate or acceptance changed while checking")
    return {"passed": True, "identity": identity, "counts": COUNTS, "switches": switches,
            "mysql_lifecycle_tasks": lifecycle, "matrix_sha256": sha(matrix_raw), "probe_sha256": probes}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("run-dir", "expected", "site-plan", "waf-state"):
        parser.add_argument("--" + flag, type=pathlib.Path, required=True)
    parser.add_argument("--producer-dir", type=pathlib.Path, default=HERE)
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("requires root on the original acceptance candidate")
    try:
        print(json.dumps(verify(args), ensure_ascii=False, sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, subprocess.SubprocessError) as error:
        detail = str(error) if type(error) is ValueError else type(error).__name__
        print(json.dumps({"passed": False, "detail": detail}, ensure_ascii=False))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
