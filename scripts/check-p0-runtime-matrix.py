#!/usr/bin/env python3
"""Inspect the installed Debian 12 candidate before the real P0 runtime matrix."""

import argparse
import datetime
import json
import os
import pathlib
import platform
import re
import sqlite3
import subprocess
from contextlib import closing

from p0_soak_candidate import ID, SHA256, digest, installed_identity


NGINX = ("nginx-system", "nginx-1.30.4", "nginx-1.30.6", "nginx-1.31.5", "nginx-1.31.8")
PHP = tuple("php-" + version for version in (
    "8.2.33", "8.2.35", "8.3.33", "8.3.36", "8.4.25", "8.4.27", "8.5.10", "8.5.12",
))
MYSQL = ("mysql-8.0.46", "mysql-8.4.11")
RUNTIMES = NGINX + PHP + MYSQL
ENGINE_RECORDS = pathlib.Path("/var/lib/panel-executor/waf-engine-builds")
RUNTIME_ROOT = pathlib.Path("/opt/panel/runtimes")


def bindings(parser, values, allowed):
    out = {}
    for value in values:
        release, _, identifier = value.partition("=")
        if release not in allowed or release in out or not ID.fullmatch(identifier) or identifier in out.values():
            parser.error(f"invalid or duplicate binding for {release!r}")
        out[release] = identifier
    return out


def executor_get(route):
    # The Core runtime GET also reconciles its inventory in SQLite. The fixed
    # local Executor GET routes inspect native state without that write.
    command = [
        "/usr/bin/curl", "--disable", "--noproxy", "*", "--fail", "--silent",
        "--unix-socket", "/run/panel-executor/control.sock",
        "--max-time", "90", "http://executor/v1" + route,
    ]
    return json.loads(subprocess.check_output(command, timeout=95))


def program_path(release, relative):
    family, version = release.split("-", 1)
    return RUNTIME_ROOT / family / version / relative


def program(path):
    if path.resolve(strict=True) != path or not path.is_file():
        raise ValueError(f"unmanaged executable: {path}")
    return {"path": str(path), "sha256": digest(path)}


def unit_program(unit, expected):
    def read():
        command = [
            "/usr/bin/systemctl", "show", unit,
            "-p", "ActiveState", "-p", "MainPID", "-p", "InvocationID",
        ]
        result = subprocess.check_output(command, text=True, timeout=10)
        return dict(line.split("=", 1) for line in result.splitlines())

    before = read()
    pid = int(before["MainPID"])
    if before["ActiveState"] != "active" or pid <= 1 or not ID.fullmatch(before["InvocationID"]):
        raise ValueError(f"service not running: {unit}")
    exe = pathlib.Path("/proc") / str(pid) / "exe"
    if str(exe.resolve(strict=True)) != expected["path"] or digest(exe) != expected["sha256"] or read() != before:
        raise ValueError(f"service program or identity changed: {unit}")
    return {"unit": unit, "pid": pid, "invocation": before["InvocationID"], "program": expected}


def inspect_install(db, release, job, native):
    family, version = release.split("-", 1)
    if release == "nginx-system":
        if native["status"] != "verified_base" or native["binary"] != "/usr/sbin/nginx":
            raise ValueError("system Nginx verification missing")
        return {"program": program(pathlib.Path(native["binary"])), "version": native["version"]}
    row = db.execute(
        "SELECT target_id,kind,state,json_extract(payload,'$.native_attempt') FROM runtime_jobs WHERE id=?",
        (job,),
    ).fetchone()
    if row is None or tuple(row)[:2] != (release, "install_runtime"):
        raise ValueError("original install job binding missing")
    if row["state"] != "succeeded":
        raise ValueError(f"original install {job} is {row['state']}")
    if not ID.fullmatch(row[3] or ""):
        raise ValueError("original install attempt missing")
    receipt = executor_get("/runtimes/jobs/" + job)
    if tuple(receipt[key] for key in ("job_id", "release_id", "attempt_id", "state", "architecture")) != (
        job, release, row[3], "succeeded", "amd64",
    ):
        raise ValueError("native install result differs from the original job")
    relative = {"nginx": "sbin/nginx", "php": "bin/php", "mysql": "bin/mysql"}[family]
    cli = program_path(release, relative)
    if tuple(native.get(key) for key in ("status", "version", "binary")) != ("installed", version, str(cli)):
        raise ValueError("native inventory does not verify the exact installed release")
    result = {"job": job, "attempt": row[3], "version": version, "program": program(cli)}
    if family == "php":
        fpm = program_path(release, "sbin/php-fpm")
        if native.get("fpm_binary") != str(fpm):
            raise ValueError("PHP-FPM does not match the selected release")
        result["fpm"] = program(fpm)
    if family == "mysql":
        result["mysqld"] = program(program_path(release, "bin/mysqld"))
    return result


def inspect_engine(db, release, job, nginx):
    row = db.execute(
        "SELECT target_id,kind,state,json_extract(payload,'$.nginx_release_id') FROM runtime_jobs WHERE id=?",
        (job,),
    ).fetchone()
    if row is None or tuple(row) != ("nginx-waf", "waf_engine_build", "succeeded", release):
        raise ValueError("original WAF build is missing, unfinished or for a different target")
    native = executor_get("/software/nginx-waf/engine/jobs/" + job)
    if (native["job_id"], native["nginx_release_id"], native["state"], native["architecture"]) != (
        job, release, "ready", "amd64",
    ) or any(native.get(key) is not True for key in ("integrity_verified", "module_abi_validated", "build_only")):
        raise ValueError("native WAF build is not verified for this Nginx")
    path = ENGINE_RECORDS / (job + ".json")
    with path.open("rb") as stream:
        raw = stream.read(65537)
    if len(raw) > 65536:
        raise ValueError("WAF build record is too large")
    record = json.loads(raw)
    if (record["job_id"], record["nginx_release_id"], record["nginx_binary"], record["nginx_sha256"]) != (
        job, release, nginx["path"], nginx["sha256"],
    ):
        raise ValueError("WAF engine is bound to a different Nginx program")
    digests = {key: record[key] for key in ("module_sha256", "library_sha256", "tree_sha256")}
    if not all(SHA256.fullmatch(value) for value in digests.values()):
        raise ValueError("native WAF digests are missing")
    return {"job": job, "nginx_sha256": nginx["sha256"], **digests}


def inspect_site(db, release, identifier, php, modes):
    row = db.execute(
        """SELECT s.domain,s.status,s.php_version_id,i.id,i.service_name,i.installation_id,i.family
           FROM sites s JOIN runtime_instances i ON i.id=s.runtime_instance_id WHERE s.id=?""",
        (identifier,),
    ).fetchone()
    if row is None or (row[1], row[2], row[5], row[6]) != ("running", release, release, "php"):
        raise ValueError("site is not running with the selected PHP release")
    instance = row["id"]
    service = "panel-php@" + instance + ".service"
    expected = re.escape(identifier + "-" + release) + r"(?:-cfg-[0-9a-f]{24})?"
    if not re.fullmatch(expected, instance) or row["service_name"] != service:
        raise ValueError("site PHP-FPM service binding differs")
    if modes.get(identifier) != "block":
        raise ValueError("site does not have WAF request-body blocking configured")
    return {"site": identifier, "domain": row["domain"], **unit_program(service, php["fpm"])}


def inspect_database(db, release, identifier, account_id, mysql):
    row = db.execute(
        """SELECT d.name,d.status,s.id,s.status,s.release_id
           FROM mysql_databases d JOIN mysql_servers s ON s.id=d.server_id WHERE d.id=?""",
        (identifier,),
    ).fetchone()
    if row is None or (row[1], row[3], row[4]) != ("ready", "running", release) or not ID.fullmatch(row[2]):
        raise ValueError("database is not ready on a running server of the selected release")
    account = db.execute(
        "SELECT server_id,role,database_ids,enabled,status FROM mysql_accounts WHERE id=?",
        (account_id,),
    ).fetchone()
    if account is None or tuple(account)[:2] != (row[2], "readonly") or tuple(account)[3:] != (1, "ready"):
        raise ValueError("database probe account is not ready with the readonly role")
    if json.loads(account["database_ids"]) != [identifier]:
        raise ValueError("database probe account must be scoped to this database")
    return {"database": identifier, "name": row[0], "server": row[2], "account": account_id,
            **unit_program("panel-mysql@" + row[2] + ".service", mysql["mysqld"])}


def inspect(args, installs, engine_jobs, sites, databases, accounts):
    identity = installed_identity()
    if identity["release"] != args.release or identity["programs"] != {
        "panel": args.core_sha256, "panel-executor": args.executor_sha256,
    }:
        raise ValueError("running release or program SHA-256 differs from the candidate")
    os_release = platform.freedesktop_os_release()
    if (os_release["ID"], os_release["VERSION_ID"], platform.machine()) != ("debian", "12", "x86_64"):
        raise ValueError("this matrix requires Debian 12 x86_64")
    inventory = executor_get("/runtimes")
    listed = {row["id"]: row for row in inventory["installed"]}
    if len(listed) != len(inventory["installed"]):
        raise ValueError("duplicate runtime inventory entries")
    blockers = {}
    results = {"runtime": {}, "waf_engine": {}, "site": {}, "mysql": {}}

    def collect(group, release, check, *parameters):
        try:
            results[group][release] = check(*parameters)
        except (KeyError, ValueError, OSError, subprocess.SubprocessError) as error:
            blockers.setdefault(group, {})[release] = str(error)

    waf = executor_get("/software/nginx-waf/config")
    body = waf["settings"].get("body") or {}
    waf_status = waf["status"]
    if any(waf_status.get(key) is not True for key in ("installed", "enabled", "healthy")):
        blockers["waf_status"] = "Nginx WAF is not installed, enabled and healthy"
    modes = {entry["site_id"]: entry["policy"]["mode"] for entry in body.get("sites", [])}
    with closing(sqlite3.connect("file:/var/lib/panel/panel.db?mode=ro", uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN")
        for release in RUNTIMES:
            if release != "nginx-system" and release not in installs:
                blockers.setdefault("runtime", {})[release] = "original install job ID required"
                continue
            collect("runtime", release, inspect_install, db, release, installs.get(release), listed.get(release, {}))
        for group, releases, selected, check in (
            ("waf_engine", NGINX, engine_jobs, inspect_engine),
            ("site", PHP, sites, inspect_site),
            ("mysql", MYSQL, databases, inspect_database),
        ):
            for release in releases:
                if release not in selected:
                    blockers.setdefault(group, {})[release] = "explicit resource ID required"
                elif group == "mysql" and release not in accounts:
                    blockers.setdefault(group, {})[release] = "explicit readonly account ID required"
                elif release not in results["runtime"]:
                    blockers.setdefault(group, {})[release] = "exact runtime not verified"
                else:
                    runtime = results["runtime"][release]
                    extra = {"waf_engine": (runtime["program"],), "site": (runtime, modes), "mysql": (accounts.get(release), runtime)}
                    collect(group, release, check, db, release, selected[release], *extra[group])
        schema = db.execute("SELECT max(version) FROM schema_migrations").fetchone()[0]
    active = inventory.get("active_nginx")
    if inventory["nginx_selection_state"] != "committed" or active not in results["waf_engine"]:
        blockers["active_ingress"] = "selected Nginx and matching native WAF are not both verified"
    elif body.get("engine_job_id") != results["waf_engine"][active]["job"]:
        blockers["active_ingress"] = "active WAF configuration selects a different native engine"
    else:
        try:
            results["active_ingress"] = unit_program("nginx.service", results["runtime"][active]["program"])
        except (ValueError, OSError, subprocess.SubprocessError) as error:
            blockers["active_ingress"] = str(error)
    if installed_identity() != identity:
        raise ValueError("candidate changed during inspection")
    return {
        "observed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "identity": identity, "schema": schema, "active_nginx": active,
        "prerequisites_ready": not blockers, "matrix_executed": False, "blockers": blockers, **results,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", required=True)
    parser.add_argument("--core-sha256", required=True)
    parser.add_argument("--executor-sha256", required=True)
    for name in ("install-job", "engine-job", "site", "database", "account"):
        parser.add_argument("--" + name, action="append", default=[], metavar="RELEASE=ID")
    args = parser.parse_args()
    if os.geteuid() != 0 or not all(SHA256.fullmatch(value) for value in (args.core_sha256, args.executor_sha256)):
        parser.error("requires root on the QA candidate and two exact SHA-256 digests")
    selected = [bindings(parser, values, allowed) for values, allowed in (
        (args.install_job, RUNTIMES[1:]), (args.engine_job, NGINX), (args.site, PHP), (args.database, MYSQL), (args.account, MYSQL),
    )]
    try:
        result = inspect(args, *selected)
    except (KeyError, ValueError, OSError, sqlite3.Error, subprocess.SubprocessError) as error:
        print(json.dumps({"prerequisites_ready": False, "matrix_executed": False, "error": str(error)}))
        return 1
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if result["prerequisites_ready"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
