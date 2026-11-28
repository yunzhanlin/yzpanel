#!/usr/bin/env python3
"""Enable scoped WAF body checks after the original sites and native builds are ready."""

import argparse
import copy
import fcntl
import hashlib
import json
import os
import pathlib
import runpy
import sqlite3
import stat
import subprocess
import sys
import time
import uuid
from contextlib import closing

from p0_soak_candidate import ID, digest, installed_identity

HERE = pathlib.Path(__file__).resolve().parent
SITES = runpy.run_path(str(HERE / "prepare-p0-runtime-sites.py"))
MATRIX = SITES["MATRIX"]
PRECHECK = SITES["PRECHECK"]
FIXTURES = SITES["FIXTURES"]
NGINX, PHP, MYSQL = PRECHECK["NGINX"], PRECHECK["PHP"], PRECHECK["MYSQL"]
read_private = MATRIX["read_private"]
DB = "file:/var/lib/panel/panel.db?mode=ro"
ROUTE = "/software/nginx-waf"
BODY_POLICY = {
    "mode": "block", "paranoia_level": 1, "inbound_threshold": 5, "body_limit_kib": 1024,
    "non_file_limit_kib": 256, "json_depth": 64, "argument_limit": 256,
}


def read_json(path):
    return json.loads(read_private(path))


def scope_settings(live, sites, engine):
    status = live["status"]
    version = live["implementation_version"]
    if status["installed"] and (
        not status["healthy"] or not status["enabled"] or status["version"] != version
    ):
        raise ValueError("original WAF must be healthy and on the installed implementation version")
    settings = copy.deepcopy(live["settings"])
    if settings["policy"]["mode"] != "block":
        raise ValueError("the original global WAF mode does not allow blocking")
    scoped = {row["site_id"]: row["mode"] for row in settings["policy"]["sites"]}
    if any(scoped.get(site, "inherit") not in ("block", "inherit", "") for site in sites):
        raise ValueError("the original site WAF mode does not allow blocking")
    body = settings.setdefault("body", {"engine_job_id": engine, "sites": []})
    if body["engine_job_id"] not in ("", engine):
        raise ValueError("original WAF uses a different native engine")
    body["engine_job_id"] = engine
    current = {row["site_id"]: row for row in body["sites"]}
    added = set(sites) - current.keys()
    for site in sites:
        if site in current and current[site]["policy"]["mode"] != "block":
            raise ValueError("an original site already has a different body policy")
        current.setdefault(site, {"site_id": site, "policy": dict(BODY_POLICY)})
    if len(current) > 64:
        raise ValueError("the required and original WAF scopes exceed the site limit")
    body["sites"] = [current[key] for key in sorted(current)]
    return settings, added


def validate_preview(preview, settings, added):
    if preview["read_only"] is not True or preview["body_activation_explicit"] is not True or preview["settings"] != settings:
        raise ValueError("server preview does not bind the requested settings")
    if not added <= {row["site_id"] for row in preview["body_rules"]}:
        raise ValueError("server preview lacks one of the required body rules")
    paths = [row["path"] for row in preview["changes"]]
    if not paths or len(paths) != len(set(paths)) or any(row["action"] != "write" for row in preview["changes"]):
        raise ValueError("server preview contains unexpected file changes")
    return preview["changes"]


def matrix_inputs(plan, sites, builds, queue):
    ids = {row["nginx"]: row["job_id"] for row in builds["builds"] if row["terminal"] == "succeeded"}
    if set(ids) != set(NGINX) or len(builds["builds"]) != len(NGINX) or len(set(ids.values())) != len(NGINX):
        raise ValueError("five original native engine receipts are required")
    if not all(ID.fullmatch(value) for value in ids.values()):
        raise ValueError("invalid WAF engine job binding")
    installs = {row["release"]: row["job_id"] for row in queue if row.get("job_id")}
    if set(installs) != set(NGINX[1:] + PHP + MYSQL) or len(set(installs.values())) != len(installs) or any(
        installs[release] != plan["install_jobs"][release] for release in PHP
    ):
        raise ValueError("original runtime queue does not match the matrix plan")
    args = ["--release", plan["release"], "--core-sha256", plan["programs"]["panel"],
            "--executor-sha256", plan["programs"]["panel-executor"]]
    for flag, bindings in (("install-job", installs), ("engine-job", ids), ("site", sites),
                           ("database", plan["databases"]), ("account", plan["accounts"])):
        for release, identifier in sorted(bindings.items()):
            if not ID.fullmatch(identifier):
                raise ValueError("invalid matrix input identifier")
            args.extend(("--" + flag, release + "=" + identifier))
    return installs, ids, args


def verify_sources(plan, identity, sites_state, builds, queue, plan_sha):
    if sites_state.get("phase") != "sites_ready" or builds.get("phase") != "passed":
        return None
    if sites_state["binding"]["identity"] != identity or sites_state["binding"]["plan_sha256"] != plan_sha:
        raise ValueError("site completion belongs to a different candidate or plan")
    if builds["install_release"] != identity["release"] or builds["production_loaded"] is not False:
        raise ValueError("native engines do not belong to the original build-only job")
    sites = sites_state["site_bindings"]
    if set(sites) != set(PHP) or len(set(sites.values())) != len(PHP) or any(
        sites_state["sites"][release]["fixture"]["site"] != site for release, site in sites.items()
    ):
        raise ValueError("eight distinct prepared PHP sites are required")
    installs, engines, args = matrix_inputs(plan, sites, builds, queue)
    FIXTURES["describe"](sites, plan["databases"], plan["accounts"])
    inventory = PRECHECK["executor_get"]("/runtimes")
    active = inventory.get("active_nginx")
    if active not in engines or inventory["nginx_selection_state"] != "committed":
        raise ValueError("original Nginx selection is unsettled")
    available = {row["id"]: row for row in inventory["installed"]}
    if len(available) != len(inventory["installed"]):
        raise ValueError("native runtime inventory contains duplicates")
    expected = {item["nginx"]: item["digests"] for item in builds["builds"]}
    with closing(sqlite3.connect(DB, uri=True)) as db:
        db.row_factory = sqlite3.Row
        for release, job in engines.items():
            runtime = PRECHECK["inspect_install"](db, release, installs.get(release), available[release])
            actual = PRECHECK["inspect_engine"](db, release, job, runtime["program"])
            if {key: value for key, value in actual.items() if key != "job"} != expected[release]:
                raise ValueError("original native WAF program or library digest changed")
    return {"active": active, "engine": engines[active], "sites": sites, "matrix_arguments": args}


class Activation:
    def __init__(self, args):
        self.args = args
        raw = read_private(args.site_plan, 65536)
        self.plan = SITES["checked_plan"](raw)
        self.plan_sha = hashlib.sha256(raw).hexdigest()
        self.identity = installed_identity()
        if (self.identity["release"], self.identity["programs"]) != (self.plan["release"], self.plan["programs"]):
            raise ValueError("installed release differs from the WAF matrix plan")
        self.path = args.run_dir / "waf.json"
        queue = read_private(args.runtime_queue, 1 << 20)
        self.queue = [json.loads(line) for line in queue.splitlines()]
        binding = {
            "candidate": self.identity, "plan_sha256": self.plan_sha,
            "queue_sha256": hashlib.sha256(queue).hexdigest(),
            "source_sha256": {name: digest(HERE / name) for name in (*SITES["SOURCES"], pathlib.Path(__file__).name)},
            "origin": args.origin, "access_file": str(args.access_file.absolute()),
            "site_state": str(args.site_state.absolute()), "engine_state": str(args.engine_state.absolute()),
        }
        self.state = read_json(self.path) if os.path.lexists(self.path) else {"binding": binding, "phase": "waiting"}
        if self.state["binding"] != binding:
            raise ValueError("original WAF activation candidate or inputs changed")
        if not self.path.exists():
            self.save()

    def save(self):
        SITES["write_state"](self.path, self.state)

    def ensure_identity(self):
        if installed_identity() != self.identity:
            raise ValueError("installed candidate changed before WAF activation")

    def action(self, ready):
        self.ensure_identity()
        state = self.state
        if "target" in state and state["target"] != ready:
            raise ValueError("ready site or engine binding changed")
        state["target"] = ready
        if "intent" not in state:
            live = PRECHECK["executor_get"](ROUTE + "/config")
            settings, added = scope_settings(live, ready["sites"].values(), ready["engine"])
            if live["status"]["installed"] and settings == live["settings"]:
                state.update(phase="waf_ready", final_settings=settings)
                self.save()
                return True
            action = "configure" if live["status"]["installed"] else "install"
            panel = FIXTURES["Panel"](self.args.origin, json.loads(read_private(self.args.access_file, 65536)))
            try:
                preview = panel.request(ROUTE + "/preview", {"settings": settings})
                changes = validate_preview(preview, settings, added)
                if PRECHECK["executor_get"](ROUTE + "/config") != live:
                    raise ValueError("original WAF changed while previewing")
                if MATRIX["selection"]() != ready["active"]:
                    raise ValueError("original Nginx selection changed while previewing")
                self.ensure_identity()
                key = uuid.uuid4().hex
                intent = {"action": action, "settings": settings, "key": key, "version": live["implementation_version"],
                          "preview_changes": changes, "submitted_at": time.time()}
                state.update(phase="intent", intent=intent, before_settings=live["settings"])
                self.save()
                try:
                    reply = panel.request(ROUTE + "/" + action, {"settings": settings}, status=202, idempotency_key=key)
                    if not isinstance(reply, dict) or not ID.fullmatch(reply.get("job_id", "")):
                        raise ValueError("WAF response has no original job ID")
                    intent["reply_job"] = reply["job_id"]
                except (OSError, ValueError, TypeError) as error:
                    intent["reply_error_type"] = type(error).__name__
                self.save()
            finally:
                panel.close()
        intent = state["intent"]
        with closing(sqlite3.connect(DB, uri=True)) as db:
            row = db.execute(
                "SELECT id,target_id,kind,state,payload FROM runtime_jobs WHERE idempotency_key=?", (intent["key"],),
            ).fetchone()
        if row is None:
            if time.time() - intent["submitted_at"] > 660:
                raise TimeoutError("original WAF request remains unconfirmed")
            return False
        job, target, kind, phase, payload = row
        if not ID.fullmatch(job) or (target, kind) != ("nginx-waf", "software_" + intent["action"]) or any(
            intent.get(key, job) != job for key in ("job", "reply_job")
        ) or json.loads(payload)["settings"] != intent["settings"]:
            raise ValueError("Core task does not bind to the original WAF intent")
        if (intent.get("job"), intent.get("state")) != (job, phase):
            intent.update(job=job, state=phase)
            self.save()
        if phase in ("queued", "running"):
            return False
        if phase != "succeeded":
            raise ValueError("original WAF activation reached an unsuccessful terminal state")
        expected = copy.deepcopy(intent["settings"])
        expected["policy"]["revision"] += 1
        current = PRECHECK["executor_get"](ROUTE + "/config")
        if current["settings"] != expected or current["status"]["version"] != intent["version"] or any(
            current["status"].get(key) is not True for key in ("installed", "enabled", "healthy")
        ):
            raise ValueError("actual WAF configuration differs from the original committed request")
        self.ensure_identity()
        if MATRIX["selection"]() != ready["active"]:
            raise ValueError("original Nginx selection changed during WAF activation")
        state.update(phase="waf_ready", final_settings=expected)
        self.save()
        return True

    def pass_once(self):
        if "intent" in self.state:
            return self.action(self.state["target"])
        sites, builds = read_json(self.args.site_state), read_json(self.args.engine_state)
        ready = verify_sources(self.plan, self.identity, sites, builds, self.queue, self.plan_sha)
        if ready is None:
            waiting = {"sites": sites["phase"], "engines": builds["phase"]}
            if self.state.get("waiting") != waiting:
                self.state["waiting"] = waiting
                self.save()
            return False
        return self.action(ready)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("site-plan", "site-state", "engine-state", "runtime-queue", "run-dir"):
        parser.add_argument("--" + name, type=pathlib.Path, required=True)
    parser.add_argument("--origin", default="http://127.0.0.1:27727")
    parser.add_argument("--access-file", type=pathlib.Path, default=pathlib.Path("/etc/panel/first-login.json"))
    parser.add_argument("--wait", action="store_true")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("requires root on the prepared Debian 12 QA candidate")
    os.umask(0o077)
    try:
        args.run_dir.mkdir(mode=0o700, exist_ok=True)
        info = args.run_dir.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("WAF run directory must be private and root-owned")
        fd = os.open(args.run_dir / "lock", os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, "wb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            controller = Activation(args)
            while not controller.pass_once():
                if not args.wait:
                    print(json.dumps({"phase": controller.state["phase"], "waiting": controller.state.get("waiting")}))
                    return 0
                time.sleep(20)
        return 0
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, subprocess.SubprocessError) as error:
        print(str(error) if type(error) in (ValueError, TimeoutError) else type(error).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
