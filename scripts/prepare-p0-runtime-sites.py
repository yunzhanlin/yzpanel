#!/usr/bin/env python3
"""Prepare matrix sites as their original PHP installation jobs finish."""

import argparse
import fcntl
import hashlib
import json
import os
import pathlib
import re
import runpy
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import closing
from types import SimpleNamespace

from p0_soak_candidate import ID, SHA256, digest, installed_identity

HERE = pathlib.Path(__file__).resolve().parent
MATRIX = runpy.run_path(str(HERE / "run-p0-runtime-matrix.py"))
PRECHECK = MATRIX["INVENTORY"]
FIXTURES = runpy.run_path(str(HERE / "prepare-p0-runtime-fixtures.py"))
PROBE = FIXTURES["PROBE"]
PHP = PRECHECK["PHP"]
MYSQL = PRECHECK["MYSQL"]
read_private = MATRIX["read_private"]
DB = "file:/var/lib/panel/panel.db?mode=ro"
SOURCES = (
    "prepare-p0-runtime-sites.py", "prepare-p0-runtime-fixtures.py", "run-p0-runtime-matrix.py",
    "check-p0-runtime-matrix.py", "test-p0-runtime-target.py", "p0-runtime-matrix-probe.php",
    "start-p0-soak.py", "p0_soak_candidate.py",
)


def write_state(path, state):
    fd, draft = tempfile.mkstemp(prefix=".sites-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(state, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        pathlib.Path(draft).replace(path)
        fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        pathlib.Path(draft).unlink(missing_ok=True)


def checked_plan(raw):
    plan = json.loads(raw)
    if not isinstance(plan, dict) or set(plan) != {
        "release", "programs", "install_jobs", "existing", "databases", "accounts", "slug_prefix",
    }:
        raise ValueError("invalid P0 site plan")
    if set(plan["programs"]) != {"panel", "panel-executor"} or not all(
        SHA256.fullmatch(value) for value in plan["programs"].values()
    ):
        raise ValueError("plan must bind both installed programs")
    if not re.fullmatch(r"[a-z][a-z0-9-]{2,15}", plan["slug_prefix"]):
        raise ValueError("invalid test-site slug prefix")
    for field, allowed, complete in (
        ("install_jobs", PHP, True), ("existing", PHP, False), ("databases", MYSQL, True), ("accounts", MYSQL, True),
    ):
        values = plan[field]
        if (complete and set(values) != set(allowed)) or not set(values) <= set(allowed) or not all(
            ID.fullmatch(value) for value in values.values()
        ) or len(set(values.values())) != len(values):
            raise ValueError(f"invalid or duplicate {field} binding")
    return plan


def native_install_states(plan):
    result = []
    with closing(sqlite3.connect(DB, uri=True)) as db:
        for release, job in plan["install_jobs"].items():
            row = db.execute("SELECT target_id,kind,state FROM runtime_jobs WHERE id=?", (job,)).fetchone()
            if row is None or row[:2] != (release, "install_runtime"):
                raise ValueError("original PHP install job binding is missing")
            result.append((release, row[2]))
    return result


def verify_site(release, site, runtime):
    with closing(sqlite3.connect(DB, uri=True)) as db:
        row = db.execute(
            """SELECT s.domain,s.status,s.php_version_id,i.id,i.service_name,i.installation_id,i.family
               FROM sites s JOIN runtime_instances i ON i.id=s.runtime_instance_id WHERE s.id=?""",
            (site,),
        ).fetchone()
    if row is None or (row[1], row[2], row[5], row[6]) != ("running", release, release, "php"):
        raise ValueError("original site is not running with the expected PHP")
    unit = "panel-php@" + row[3] + ".service"
    if row[4] != unit or not re.fullmatch(re.escape(site + "-" + release) + r"(?:-cfg-[0-9a-f]{24})?", row[3]):
        raise ValueError("site PHP runtime binding differs")
    service = PRECHECK["unit_program"](unit, runtime["fpm"])
    status, body, marker = PROBE["request"](row[0], "/__panel_health_" + site)
    if status != 200 or marker != hashlib.sha256(body).hexdigest() or not re.fullmatch(
        b"panel:" + site.encode() + rb":[0-9a-f]{64}", body,
    ):
        raise ValueError("site health route did not prove the original binding")
    result = subprocess.check_output(
        [PROBE["EXECUTOR"], "--site-cli", site, "--", "-r",
         'echo json_encode([PHP_VERSION, extension_loaded("pdo_mysql"), extension_loaded("fileinfo")]);'],
        timeout=30,
    )
    if json.loads(result) != [release.removeprefix("php-"), True, True]:
        raise ValueError("site CLI does not expose the expected PHP and extensions")
    return {"domain": row[0], "health_status": status, "site_cli_verified": True, **service}


class Sites:
    def __init__(self, args):
        self.args = args
        self.path = args.run_dir / "sites.json"
        raw = read_private(args.plan, 65536)
        self.plan = checked_plan(raw)
        identity = installed_identity()
        if (identity["release"], identity["programs"]) != (self.plan["release"], self.plan["programs"]):
            raise ValueError("installed release differs from the site plan")
        binding = {"identity": identity, "plan_sha256": hashlib.sha256(raw).hexdigest(),
                   "origin": args.origin, "access_file": str(args.access_file.absolute()),
                   "sources": {name: digest(HERE / name) for name in SOURCES}}
        FIXTURES["describe"]({}, self.plan["databases"], self.plan["accounts"])
        if os.path.lexists(self.path):
            self.state = json.loads(read_private(self.path))
            if self.state["binding"] != binding or self.state.get("format") != 1:
                raise ValueError("original site controller input or identity differs")
        else:
            self.state = {"format": 1, "binding": binding, "phase": "working", "sites": {}}
            self.save()

    def save(self):
        write_state(self.path, self.state)

    def identity(self):
        if installed_identity() != self.state["binding"]["identity"]:
            raise ValueError("installed candidate changed during site preparation")

    def create_or_observe(self, release, record):
        if release in self.plan["existing"]:
            return self.plan["existing"][release]
        slug = self.plan["slug_prefix"] + "-" + release.replace(".", "-")
        body = {"name": "P0 " + release, "slug": slug, "domain": slug + ".example.test", "php_version_id": release}
        if "intent" not in record:
            with closing(sqlite3.connect(DB, uri=True)) as db:
                if db.execute(
                    """SELECT 1 FROM sites WHERE slug=? OR domain=? UNION ALL
                       SELECT 1 FROM site_domains WHERE domain=? LIMIT 1""",
                    (slug, body["domain"], body["domain"]),
                ).fetchone():
                    raise ValueError("test-site domain or slug is already owned by another operation")
            panel = FIXTURES["Panel"](self.args.origin, json.loads(read_private(self.args.access_file, 65536)))
            try:
                key = uuid.uuid4().hex
                record["intent"] = {"body": body, "key": key, "submitted_at": time.time()}
                self.save()
                try:
                    response = panel.request("/sites", body, status=202, idempotency_key=key)
                    if not isinstance(response, dict) or not ID.fullmatch(response.get("job_id", "")):
                        raise ValueError("site creation response has no original job ID")
                    record["intent"]["reply_job"] = response["job_id"]
                except (OSError, ValueError, TypeError) as error:
                    record["intent"]["reply_error_type"] = type(error).__name__
                self.save()
            finally:
                panel.close()
        intent = record["intent"]
        if intent["body"] != body:
            raise ValueError("original site creation request changed")
        with closing(sqlite3.connect(DB, uri=True)) as db:
            row = db.execute(
                """SELECT j.id,j.site_id,j.kind,j.state,s.name,s.slug,s.domain,json_extract(j.payload,'$.release_id')
                   FROM jobs j JOIN sites s ON s.id=j.site_id WHERE j.idempotency_key=?""",
                (intent["key"],),
            ).fetchone()
        if row is None:
            if time.time() - intent["submitted_at"] > 660:
                raise TimeoutError("original site request remains unconfirmed")
            return None
        if not ID.fullmatch(row[0]) or not ID.fullmatch(row[1]) or row[2] != "create_site" or row[4:] != (
            body["name"], slug, body["domain"], release,
        ) or intent.get("reply_job", row[0]) != row[0] or intent.get("job", row[0]) != row[0]:
            raise ValueError("original Core job differs from the site creation intent")
        if (intent.get("job"), intent.get("job_state")) != (row[0], row[3]):
            intent.update(job=row[0], job_state=row[3])
            self.save()
        if row[3] == "succeeded":
            return row[1]
        if row[3] not in ("queued", "running"):
            raise ValueError("original Core site job reached an unsuccessful terminal state")
        return None

    def pass_once(self):
        records = self.state["sites"]
        for release, phase in native_install_states(self.plan):
            record = records.setdefault(release, {"install_job": self.plan["install_jobs"][release]})
            if record.get("install_state") != phase:
                record["install_state"] = phase
                self.save()
            if phase not in ("queued", "running", "succeeded"):
                raise ValueError("original PHP installation reached an unsuccessful terminal state")
            if phase != "succeeded" or "fixture" in record:
                continue
            self.identity()
            inventory = PRECHECK["executor_get"]("/runtimes")
            matches = [row for row in inventory["installed"] if row["id"] == release]
            if len(matches) != 1:
                raise ValueError("expected exactly one native PHP installation")
            with closing(sqlite3.connect(DB, uri=True)) as db:
                db.row_factory = sqlite3.Row
                runtime = PRECHECK["inspect_install"](db, release, record["install_job"], matches[0])
            site = self.create_or_observe(release, record)
            if site is None:
                continue
            proof = verify_site(release, site, runtime)
            args = SimpleNamespace(
                release=self.plan["release"], core_sha256=self.plan["programs"]["panel"],
                executor_sha256=self.plan["programs"]["panel-executor"],
                origin=self.args.origin, access_file=self.args.access_file,
            )
            prepared = FIXTURES["prepare"](args, {release: site}, self.plan["databases"], self.plan["accounts"])
            if prepared["candidate"] != self.state["binding"]["identity"]:
                raise ValueError("probe files belong to a different candidate")
            record.update(site=site, proof=proof, install_attempt=runtime["attempt"], fixture=prepared["site"][release])
            self.save()
        return {release: row["site"] for release, row in records.items() if "fixture" in row}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", required=True, type=pathlib.Path)
    parser.add_argument("--run-dir", required=True, type=pathlib.Path)
    parser.add_argument("--origin", default="http://127.0.0.1:27727")
    parser.add_argument("--access-file", type=pathlib.Path, default=pathlib.Path("/etc/panel/first-login.json"))
    parser.add_argument("--wait", action="store_true", help="observe the original installation jobs until all sites are ready")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("requires root on the prepared Debian 12 QA candidate")
    os.umask(0o077)
    try:
        args.run_dir.mkdir(mode=0o700, exist_ok=True)
        info = args.run_dir.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("site run directory must be private and root-owned")
        fd = os.open(args.run_dir / "lock", os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, "wb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            controller = Sites(args)
            while True:
                ready = controller.pass_once()
                if len(ready) == len(PHP):
                    controller.state.update(phase="sites_ready", site_bindings=ready)
                    controller.save()
                    return 0
                if not args.wait:
                    print(json.dumps({"phase": "working", "site_bindings": ready}))
                    return 0
                time.sleep(15)
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, subprocess.SubprocessError) as error:
        print(str(error) if type(error) in (ValueError, TimeoutError) else type(error).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
