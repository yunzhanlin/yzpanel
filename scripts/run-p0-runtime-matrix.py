#!/usr/bin/env python3
"""Run the five P0 targets on a prepared Debian 12 QA candidate."""

import argparse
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
import tempfile
import time
import uuid
from collections import Counter
from contextlib import closing

from p0_soak_candidate import ID, digest, installed_identity

HERE = pathlib.Path(__file__).resolve().parent
PRECHECK = HERE / "check-p0-runtime-matrix.py"
PROBE = HERE / "test-p0-runtime-target.py"
PANEL = HERE / "start-p0-soak.py"
DB = "file:/var/lib/panel/panel.db?mode=ro"
GUARDS = pathlib.Path("/var/lib/panel-executor/nginx-switches")
INVENTORY = runpy.run_path(str(PRECHECK))
NGINX = INVENTORY["NGINX"]
PHP = INVENTORY["PHP"]
MYSQL = INVENTORY["MYSQL"]
executor_get = INVENTORY["executor_get"]
Panel = runpy.run_path(str(PANEL))["Panel"]
INPUT_FILES = (PRECHECK, PROBE, PANEL, HERE / "p0-runtime-matrix-probe.php", HERE / "p0_soak_candidate.py",
               pathlib.Path(__file__).resolve())


def fixed_json(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read_private(path, limit=1 << 20):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or info.st_mode & 0o077:
            raise ValueError("matrix input or receipt must be a private root file")
        raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise ValueError("matrix input or receipt exceeds its size limit")
        return raw


def read_ready(args):
    cmd = [sys.executable, "-E", "-s", "-B", str(PRECHECK), *args]
    result = subprocess.run(cmd, capture_output=True, timeout=1200, check=False)
    ready = json.loads(result.stdout)
    if result.returncode or ready.get("prerequisites_ready") is not True:
        blockers = ready.get("blockers", {})
        groups = sorted(set(blockers) & {"runtime", "waf_engine", "site", "mysql", "waf_status", "active_ingress"})
        raise ValueError("candidate preflight did not pass" + (": " + ", ".join(groups) if groups else ""))
    if (set(ready["site"]), set(ready["mysql"]), set(ready["waf_engine"])) != (set(PHP), set(MYSQL), set(NGINX)):
        raise ValueError("incomplete matrix preflight")
    return ready


def policy(target, engines):
    live = executor_get("/software/nginx-waf/config")
    settings = live["settings"]
    if settings["body"].pop("engine_job_id") != engines[target]["job"]:
        raise ValueError("selected WAF engine differs from the original binding")
    if any(live["status"].get(key) is not True for key in ("installed", "enabled", "healthy")):
        raise ValueError("Nginx WAF is not healthy")
    return sha(fixed_json({"version": live["status"]["version"], "settings": settings}))


def selection():
    inventory = executor_get("/runtimes")
    target = inventory.get("active_nginx")
    if inventory["nginx_selection_state"] != "committed" or target not in NGINX:
        raise ValueError("native Nginx selection is unsettled")
    return target


def original_job(key):
    with closing(sqlite3.connect(DB, uri=True)) as db:
        return db.execute(
            "SELECT id,target_id,kind,state FROM runtime_jobs WHERE idempotency_key=?", (key,),
        ).fetchone()


def require_idle_switch():
    with closing(sqlite3.connect(DB, uri=True)) as db:
        if db.execute(
            "SELECT 1 FROM runtime_jobs WHERE kind='switch_nginx' AND state IN ('queued','running') LIMIT 1"
        ).fetchone():
            raise ValueError("an original Nginx switch is still active")


def guard_sha(job, old, target, engines):
    if not ID.fullmatch(job):
        raise ValueError("invalid switch job ID")
    raw = read_private(GUARDS / (job + ".json"), limit=16 << 20)
    record = json.loads(raw)
    if tuple(record[key] for key in ("job_id", "old_id", "new_id", "state")) != (job, old, target, "committed"):
        raise ValueError("native switch guard does not prove this committed transition")
    for key, release in (("old_engine", old), ("new_engine", target)):
        actual = record["waf"][key]
        expected = engines[release]
        if actual["job_id"] != expected["job"] or any(
            actual[field] != expected[field] for field in ("nginx_sha256", "module_sha256", "library_sha256", "tree_sha256")
        ):
            raise ValueError("native switch guard binds a different WAF engine")
    return sha(raw)


def compare_rows(events, key, expected, label):
    actual = Counter(key(row) for row in events)
    if actual != Counter(expected):
        raise ValueError(f"target receipt does not contain each {label} exactly once")


def target_receipt(path, target, baseline):
    raw = read_private(path)
    rows = [json.loads(line) for line in raw.splitlines()]
    if len(rows) != 91 or rows[0] != {"kind": "started", "target": target} or rows[-1] != {
        "kind": "target_passed", "combinations": 16, "body_checks": 48, "health_checks": 24,
    }:
        raise ValueError("target receipt is incomplete")
    bound = rows[1]
    engine = baseline["waf_engine"][target]
    if (bound["kind"], bound["identity"], bound["engine_job"], bound["nginx"]["program"]) != (
        "bound", baseline["identity"], engine["job"], baseline["runtime"][target]["program"],
    ) or bound["master"] != bound["nginx"]["pid"] or not bound["workers"]:
        raise ValueError("target receipt does not bind the installed Nginx and WAF")
    sites = {release: baseline["site"][release]["site"] for release in PHP}
    databases = {release: baseline["mysql"][release]["database"] for release in MYSQL}
    middle = rows[2:-1]
    compare_rows(
        (row for row in middle if row["kind"] == "combination"),
        lambda row: (row["php"], row["site"], row["mysql"], row["database"], row["status"],
                     row["http"]["sapi"], row["cli"]["sapi"],
                     row["http"]["rows_sha256"] == row["cli"]["rows_sha256"]),
        ((php, site, mysql, db, 200, "fpm-fcgi", "cli", True)
         for php, site in sites.items() for mysql, db in databases.items()), "HTTP/CLI/PDO group",
    )
    compare_rows(
        (row for row in middle if row["kind"] == "request_body"),
        lambda row: (row["site"], row["mysql"], row["case"], row["status"],
                     row["php_reached"], row["hit_log_unchanged"]),
        ((site, mysql, case, status, status == 200, status == 403)
         for site in sites.values() for mysql in MYSQL
         for case, status in (("ordinary_JSON", 200), ("XSS_form", 403), ("SQLi_JSON", 403))), "request body",
    )
    compare_rows(
        (row for row in middle if row["kind"] == "health"),
        lambda row: (row["site"], row["case"], row["status"], row["php_not_reached"]),
        ((site, case, status, True) for site in sites.values()
         for case, status in (("own", 200), ("foreign", 403), ("query", 403))), "health binding",
    )
    return sha(raw)


class Matrix:
    def __init__(self, args, lock):
        self.args = args
        self.lock = lock
        self.path = args.run_dir / "matrix.json"
        self.preflight_args = args.preflight[1:]
        self.binding = {
            "arguments_sha256": sha(fixed_json(self.preflight_args)),
            "origin": args.origin, "access_file": str(args.access_file.absolute()),
            "expected_sha256": sha(read_private(args.expected)),
            "sources": {path.name: digest(path) for path in INPUT_FILES},
        }
        if os.path.lexists(self.path):
            self.state = json.loads(read_private(self.path))
            if self.state.get("format") != 1 or self.state["input"] != self.binding:
                raise ValueError("matrix input or source changed since the original run")
            self.require_identity()
            return

        ready = read_ready(self.preflight_args)
        require_idle_switch()
        origin = ready["active_nginx"]
        baseline = {key: ready[key] for key in ("identity", "site", "mysql", "waf_engine", "runtime")}
        self.state = {
            "format": 1, "input": self.binding, "baseline": baseline, "origin": origin, "active": origin,
            "policy_sha256": policy(origin, baseline["waf_engine"]),
            "phase": "targets", "switches": {}, "probes": {},
        }
        self.save()

    def save(self):
        fd, temp = tempfile.mkstemp(prefix=".matrix-", dir=self.path.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(fixed_json(self.state) + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
            pathlib.Path(temp).replace(self.path)
            parent = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
        finally:
            pathlib.Path(temp).unlink(missing_ok=True)

    def require_identity(self):
        if installed_identity() != self.state["baseline"]["identity"]:
            raise ValueError("installed candidate changed during the original run")

    def verify_current(self, target):
        self.require_identity()
        if selection() != target or policy(target, self.state["baseline"]["waf_engine"]) != self.state["policy_sha256"]:
            raise ValueError("selected Nginx or original WAF policy changed")

    def switch(self, name, target):
        state = self.state
        original = state["switches"].get(name)
        if original is None:
            if state["active"] == target:
                return
            self.verify_current(state["active"])
            require_idle_switch()
            panel = Panel(self.args.origin, json.loads(read_private(self.args.access_file)))
            try:
                original = {"from": state["active"], "to": target, "key": uuid.uuid4().hex, "phase": "intent"}
                state["switches"][name] = original
                self.save()
                try:
                    result = panel.request("/runtimes/nginx/switch", {"release_id": target},
                                           status=202, idempotency_key=original["key"])
                    if not isinstance(result, dict) or not ID.fullmatch(result.get("job_id", "")):
                        raise ValueError("switch response lacks a job ID")
                    original["reply_job"] = result["job_id"]
                except (OSError, ValueError, TypeError) as error:
                    original["reply_error_type"] = type(error).__name__
                self.save()
            finally:
                panel.close()

        if original["to"] != target:
            raise ValueError("original switch target differs")
        if original["phase"] == "committed":
            return
        if original["from"] != state["active"]:
            raise ValueError("original switch source differs")

        deadline = time.monotonic() + 660
        while time.monotonic() < deadline:
            row = original_job(original["key"])
            if row:
                job, actual, kind, phase = row
                if not ID.fullmatch(job) or actual != target or kind != "switch_nginx":
                    raise ValueError("Core job does not bind to the original switch")
                if any(original.get(key, job) != job for key in ("reply_job", "job")):
                    raise ValueError("Core job does not match the original recorded ID")
                if (original.get("job"), original.get("job_state")) != (job, phase):
                    original.update(job=job, job_state=phase)
                    self.save()
                if phase == "succeeded":
                    original["guard_sha256"] = guard_sha(job, original["from"], target, state["baseline"]["waf_engine"])
                    self.verify_current(target)
                    state["active"] = target
                    original["phase"] = "committed"
                    self.save()
                    return
                if phase not in ("queued", "running"):
                    raise ValueError("original Nginx switch reached an unsuccessful terminal state")
            time.sleep(2)
        raise TimeoutError("original switch still needs observation")

    def probe(self, target, label=None):
        baseline = self.state["baseline"]
        label = label or target
        record = self.state["probes"].setdefault(label, {"attempts": []})
        if record.get("completed"):
            path = self.args.run_dir / record["completed"]
            if target_receipt(path, target, baseline) != record["sha256"]:
                raise ValueError("original successful target receipt changed")
            return True
        if record.get("failed"):
            return False
        self.verify_current(target)
        if record["attempts"]:
            path = self.args.run_dir / record["attempts"][-1]
            prior = self.observe_probe(path, target, record)
            if prior is not None:
                return prior
        name = f"{label}-{uuid.uuid4().hex}.jsonl"
        record["attempts"].append(name)
        self.save()
        path = self.args.run_dir / name
        cmd = [sys.executable, "-E", "-s", "-B", str(PROBE), "--nginx", target,
               "--expected", str(self.args.expected), "--receipt", str(path), "--", *self.preflight_args]
        subprocess.run(cmd, capture_output=True, check=False, pass_fds=(self.lock,))
        outcome = self.observe_probe(path, target, record)
        if outcome is None:
            raise ValueError("probe ended without a terminal receipt; original attempt retained")
        return outcome

    def observe_probe(self, path, target, record):
        try:
            raw = read_private(path)
        except FileNotFoundError:
            return None
        complete, newline, tail = raw.rpartition(b"\n")
        if not newline:
            return None
        rows = [json.loads(line) for line in complete.split(b"\n")]
        if rows[0] != {"kind": "started", "target": target}:
            raise ValueError("probe receipt does not bind the requested target")
        progress = {"bound", "combination", "request_body", "health"}
        if any(not isinstance(row, dict) or row.get("kind") not in progress for row in rows[1:-1]):
            raise ValueError("probe receipt has an invalid event before its final line")
        kind = rows[-1].get("kind") if isinstance(rows[-1], dict) else None
        if kind in {"target_passed", "failed"}:
            if tail:
                raise ValueError("probe receipt contains data after its terminal event")
            if kind == "target_passed":
                record.update(completed=path.name, sha256=target_receipt(path, target, self.state["baseline"]))
            else:
                record.update(failed=path.name, failed_sha256=sha(raw))
            self.save()
            return kind == "target_passed"
        if len(rows) > 1 and kind not in progress:
            raise ValueError("probe receipt has an invalid final event")
        return None

    def run(self):
        state = self.state
        order = [state["origin"], *(name for name in NGINX if name != state["origin"])]
        if state["phase"] == "targets":
            for target in order:
                prior = state["probes"].get(target, {})
                if not prior.get("completed"):
                    self.switch(target, target)
                if not self.probe(target):
                    state["failed_target"] = target
                    break
            state["phase"] = "return"
            self.save()
        if state["phase"] == "return":
            self.switch("restore", state["origin"])
        self.verify_current(state["origin"])
        ready = read_ready(self.preflight_args)
        if ready["active_nginx"] != state["origin"] or any(
            ready[key] != value for key, value in state["baseline"].items()
        ):
            raise ValueError("restored candidate or protected PHP and MySQL processes differ")
        for record in state["switches"].values():
            if (record["phase"] != "committed" or original_job(record["key"]) !=
                (record["job"], record["to"], "switch_nginx", "succeeded") or
                guard_sha(record["job"], record["from"], record["to"], state["baseline"]["waf_engine"])
                != record["guard_sha256"]):
                raise ValueError("original transition receipt changed")
        if state.get("failed_target"):
            state["phase"] = "target_failed_original_restored"
        else:
            if not self.probe(state["origin"], "original_return"):
                state["phase"] = "return_probe_failed"
                self.save()
                return False
            for target in order:
                record = state["probes"][target]
                if target_receipt(self.args.run_dir / record["completed"], target, state["baseline"]) != record["sha256"]:
                    raise ValueError("target receipt changed before final verification")
            if len(state["switches"]) != 5:
                raise ValueError("the full matrix must include five committed transitions")
            state["phase"] = "matrix_passed"
            state["counts"] = {"combinations": 80, "body_checks": 240, "health_checks": 120}
        self.save()
        return state["phase"] == "matrix_passed"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", default="http://127.0.0.1:27727")
    parser.add_argument("--access-file", type=pathlib.Path, default=pathlib.Path("/etc/panel/first-login.json"))
    parser.add_argument("--expected", required=True, type=pathlib.Path)
    parser.add_argument("--run-dir", required=True, type=pathlib.Path)
    parser.add_argument("preflight", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if os.geteuid() != 0 or args.preflight[:1] != ["--"]:
        parser.error("requires root on the QA candidate and preflight arguments after --")
    os.umask(0o077)
    try:
        args.run_dir.mkdir(mode=0o700, exist_ok=True)
        info = args.run_dir.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("matrix run directory must be private and root-owned")
        fd = os.open(args.run_dir / "lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, "wb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            matrix = Matrix(args, lock.fileno())
            passed = matrix.run()
            print(json.dumps({"phase": matrix.state["phase"], "counts": matrix.state.get("counts")}))
            return 0 if passed else 1
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, subprocess.SubprocessError) as error:
        print(str(error) if type(error) in (ValueError, TimeoutError) else type(error).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
