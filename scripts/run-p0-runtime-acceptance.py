#!/usr/bin/env python3
"""Run the prepared matrix with an owned, reversible MySQL lifecycle."""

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
import time
import uuid
from contextlib import closing

from p0_soak_candidate import ID, digest, installed_identity

HERE = pathlib.Path(__file__).resolve().parent
WAF = runpy.run_path(str(HERE / "prepare-p0-runtime-waf.py"))
MATRIX, PRECHECK, FIXTURES, SITES = (WAF[key] for key in ("MATRIX", "PRECHECK", "FIXTURES", "SITES"))
DB = "file:/var/lib/panel/panel.db?mode=ro"
MATRIX_OK = "matrix_passed"
MATRIX_RETURNED = {MATRIX_OK, "target_failed_original_restored", "return_probe_failed"}
read_private = MATRIX["read_private"]


def read_json(path):
    return json.loads(read_private(path))


def mysql_inventory(plan):
    _, rows = FIXTURES["describe"]({}, plan["databases"], plan["accounts"])
    out = {}
    with closing(sqlite3.connect(DB, uri=True)) as db:
        for row in rows:
            server = row["server_id"]
            found = db.execute("SELECT status,release_id,port FROM mysql_servers WHERE id=?", (server,)).fetchone()
            if found is None or found[0] not in ("running", "stopped") or found[1:] != (row["release_id"], row["port"]):
                raise ValueError("the MySQL instance identity or lifecycle state is unsettled")
            out[row["release_id"]] = {"binding": row, "status": found[0]}
    if len(out) != 2 or len({item["binding"]["server_id"] for item in out.values()}) != 2:
        raise ValueError("two distinct prepared MySQL instances are required")
    return out


def native_instance(item):
    release = item["binding"]["release_id"]
    server = item["binding"]["server_id"]
    if not ID.fullmatch(server):
        raise ValueError("invalid MySQL server identifier")
    unit = "panel-mysql@" + server + ".service"
    if item["status"] == "running":
        path = PRECHECK["program_path"](release, "bin/mysqld")
        return PRECHECK["unit_program"](unit, PRECHECK["program"](path))
    text = subprocess.check_output(
        ["/usr/bin/systemctl", "show", unit, "-p", "ActiveState", "-p", "MainPID"], text=True, timeout=10,
    )
    props = dict(line.split("=", 1) for line in text.splitlines())
    if props != {"ActiveState": "inactive", "MainPID": "0"}:
        raise ValueError("stopped MySQL instance still has native work")
    return {"unit": unit, "pid": 0}


def check_matrix_arguments(target, plan):
    args = target["matrix_arguments"]
    expected = {
        "--release": {plan["release"]},
        "--core-sha256": {plan["programs"]["panel"]},
        "--executor-sha256": {plan["programs"]["panel-executor"]},
        **{
            flag: {release + "=" + identifier for release, identifier in bindings.items()}
            for flag, bindings in (("--site", target["sites"]), ("--database", plan["databases"]),
                                   ("--account", plan["accounts"]))
        },
    }
    fields = {}
    if not isinstance(args, list) or len(args) % 2:
        raise ValueError("invalid matrix command arguments")
    for flag, value in zip(args[::2], args[1::2]):
        entries = fields.setdefault(flag, set())
        if not isinstance(value, str) or value in entries:
            raise ValueError("duplicate or invalid matrix command argument")
        entries.add(value)
    for flag, wanted in expected.items():
        if fields.pop(flag, set()) != wanted:
            raise ValueError("matrix command argument differs from the original plan")
    for flag, allowed in (("--install-job", PRECHECK["RUNTIMES"][1:]), ("--engine-job", PRECHECK["NGINX"])):
        pairs = [value.split("=", 1) for value in fields.pop(flag, set())]
        if len(pairs) != len(allowed) or any(len(pair) != 2 or not ID.fullmatch(pair[1]) for pair in pairs) or {
            pair[0] for pair in pairs
        } != set(allowed) or len({pair[1] for pair in pairs}) != len(pairs):
            raise ValueError("matrix command lacks the required original jobs")
        jobs = dict(pairs)
        if flag == "--install-job" and any(jobs[release] != job for release, job in plan["install_jobs"].items()):
            raise ValueError("matrix command changes an original PHP install job")
        if flag == "--engine-job" and jobs.get(target["active"]) != target["engine"]:
            raise ValueError("matrix command changes the active WAF engine")
    if fields:
        raise ValueError("matrix command contains unexpected arguments")


class Acceptance:
    def __init__(self, args, lock):
        self.args, self.lock = args, lock
        raw = read_private(args.site_plan, 65536)
        self.plan = SITES["checked_plan"](raw)
        self.identity = installed_identity()
        if (self.identity["release"], self.identity["programs"]) != (self.plan["release"], self.plan["programs"]):
            raise ValueError("installed release differs from the runtime acceptance plan")
        expected = read_private(args.expected, 65536)
        rows = json.loads(expected)
        if not isinstance(rows, dict) or set(rows) != set(PRECHECK["MYSQL"]) or any(
            not isinstance(values, list) or not values or any(
                not isinstance(row, dict) or set(row) != {"id", "note"} or type(row["id"]) is not int
                or not isinstance(row["note"], str) for row in values
            ) for values in rows.values()
        ):
            raise ValueError("expected probe rows must bind both MySQL releases")
        self.path = args.run_dir / "acceptance.json"
        binding = {
            "candidate": self.identity, "plan_sha256": hashlib.sha256(raw).hexdigest(),
            "expected_sha256": hashlib.sha256(expected).hexdigest(), "origin": args.origin,
            "access_file": str(args.access_file.absolute()), "waf_state": str(args.waf_state.absolute()),
            "source_sha256": {name: digest(HERE / name) for name in (*SITES["SOURCES"],
                              "prepare-p0-runtime-waf.py", pathlib.Path(__file__).name)},
        }
        self.state = read_json(self.path) if os.path.lexists(self.path) else {
            "binding": binding, "phase": "waiting_waf", "mysql_operations": {},
        }
        if self.state["binding"] != binding:
            raise ValueError("original acceptance source, candidate or input changed")
        if not self.path.exists():
            self.save()

    def save(self):
        SITES["write_state"](self.path, self.state)

    def current_mysql(self):
        if installed_identity() != self.identity:
            raise ValueError("candidate changed during runtime acceptance")
        live = mysql_inventory(self.plan)
        if "original_mysql" in self.state and any(
            item["binding"] != self.state["original_mysql"][release]["binding"] for release, item in live.items()
        ):
            raise ValueError("original MySQL database or readonly account changed")
        return live

    def start_when_waf_ready(self):
        raw = read_private(self.args.waf_state)
        waf = json.loads(raw)
        if waf["binding"]["candidate"] != self.identity or waf["binding"]["plan_sha256"] != self.state["binding"]["plan_sha256"]:
            raise ValueError("WAF readiness belongs to a different candidate or site plan")
        if waf["phase"] != "waf_ready":
            return False
        target = waf["target"]
        if set(target["sites"]) != set(PRECHECK["PHP"]) or len(set(target["sites"].values())) != len(PRECHECK["PHP"]):
            raise ValueError("WAF does not bind the complete site plan")
        check_matrix_arguments(target, self.plan)
        active = MATRIX["selection"]()
        live = PRECHECK["executor_get"]("/software/nginx-waf/config")
        if active != target["active"] or live["settings"] != waf["final_settings"] or any(
            live["status"].get(key) is not True for key in ("installed", "enabled", "healthy")
        ):
            raise ValueError("actual Nginx or WAF differs from the ready receipt")
        mysql = self.current_mysql()
        for item in mysql.values():
            item["native"] = native_instance(item)
        self.state.update(phase="starting_mysql", original_mysql=mysql, original_nginx=active,
                          waf_ready_sha256=hashlib.sha256(raw).hexdigest(), matrix_arguments=target["matrix_arguments"])
        self.save()
        return True

    def mysql_action(self, release, action, item):
        operations = self.state["mysql_operations"]
        label = release + ":" + action
        server = item["binding"]["server_id"]
        original = operations.get(label)
        if original is None:
            before = "stopped" if action == "start" else "running"
            if item["status"] != before:
                raise ValueError("MySQL operation no longer has its original starting state")
            actual = native_instance(item)
            if action == "stop" and actual != operations[release + ":start"]["native"]:
                raise ValueError("refusing to stop a replaced MySQL process")
            panel = FIXTURES["Panel"](self.args.origin, read_json(self.args.access_file))
            try:
                key = uuid.uuid4().hex
                original = {"key": key, "action": action, "server": server, "submitted_at": time.time()}
                operations[label] = original
                self.save()
                try:
                    response = panel.request("/databases/instances/" + server + "/" + action, {},
                                             status=202, idempotency_key=key)
                    if not isinstance(response, dict) or not ID.fullmatch(response.get("job_id", "")):
                        raise ValueError("MySQL reply lacks the original job ID")
                    original["reply_job"] = response["job_id"]
                except (OSError, ValueError, TypeError) as error:
                    original["reply_error_type"] = type(error).__name__
                self.save()
            finally:
                panel.close()
        with closing(sqlite3.connect(DB, uri=True)) as db:
            row = db.execute(
                "SELECT id,target_id,kind,state FROM mysql_jobs WHERE idempotency_key=?", (original["key"],),
            ).fetchone()
        if row is None:
            if time.time() - original["submitted_at"] > 660:
                raise TimeoutError("original MySQL operation remains unconfirmed")
            return False
        job, target, kind, phase = row
        if not ID.fullmatch(job) or (target, kind) != (server, action + "_instance") or any(
            original.get(key, job) != job for key in ("job", "reply_job")
        ):
            raise ValueError("Core task does not match the original MySQL intent")
        if (original.get("job"), original.get("state")) != (job, phase):
            original.update(job=job, state=phase)
            self.save()
        if phase in ("queued", "running"):
            return False
        if phase != "succeeded":
            if action == "start" and self.current_mysql()[release]["status"] == "stopped":
                native_instance(self.current_mysql()[release])
                self.state.update(phase="restoring_mysql", outcome="mysql_start_failed")
                self.save()
                return False
            raise ValueError("original MySQL operation needs inspection")
        current = self.current_mysql()[release]
        if current["status"] != ("running" if action == "start" else "stopped"):
            raise ValueError("native MySQL status differs from original successful task")
        native = native_instance(current)
        if original.get("native", native) != native:
            raise ValueError("MySQL service process changed after the original operation")
        if "native" not in original:
            original["native"] = native
            self.save()
        return True

    def start_mysql(self):
        for release, baseline in self.state["original_mysql"].items():
            item = self.current_mysql()[release]
            if baseline["status"] == "running":
                if item["status"] != "running" or native_instance(item) != baseline["native"]:
                    raise ValueError("an originally running MySQL process changed")
            elif not self.mysql_action(release, "start", item):
                return False
        self.state["phase"] = "matrix"
        self.save()
        return True

    def run_matrix(self):
        root = self.args.run_dir / "matrix"
        path = root / "matrix.json"
        if path.exists() and read_json(path)["phase"] in MATRIX_RETURNED:
            # A previous runner may have finished after the parent disappeared.
            outcome = read_json(path)
        else:
            prior_state = path.exists()
            command = [
                sys.executable, "-E", "-s", "-B", str(HERE / "run-p0-runtime-matrix.py"),
                "--origin", self.args.origin, "--access-file", str(self.args.access_file),
                "--expected", str(self.args.expected), "--run-dir", str(root), "--", *self.state["matrix_arguments"],
            ]
            result = subprocess.run(command, capture_output=True, check=False, pass_fds=(self.lock,))
            outcome = read_json(path) if path.exists() else {}
            if result.returncode != 0 and not prior_state and not path.exists():
                if MATRIX["selection"]() != self.state["original_nginx"]:
                    raise ValueError("matrix preflight left the Nginx state unsettled")
                diagnostic = result.stderr[:4096].decode("utf-8", errors="replace").strip()
                diagnostic = diagnostic.splitlines()[-1] if diagnostic else ""
                if not re.fullmatch(
                    r"candidate preflight did not pass(?:: (?:runtime|waf_engine|site|mysql|waf_status|active_ingress)"
                    r"(?:, (?:runtime|waf_engine|site|mysql|waf_status|active_ingress))*)?"
                    r"|incomplete matrix preflight|JSONDecodeError|TimeoutExpired|ValueError|OSError|KeyError|TypeError",
                    diagnostic,
                ):
                    diagnostic = "see stderr digest"
                self.state.update(
                    phase="restoring_mysql", outcome="matrix_preflight_failed",
                    matrix_preflight_failure={
                        "returncode": result.returncode,
                        "diagnostic": diagnostic,
                        "stderr_sha256": hashlib.sha256(result.stderr).hexdigest(),
                    },
                )
                self.save()
                return
            if outcome.get("phase") not in MATRIX_RETURNED:
                self.state["last_matrix_returncode"] = result.returncode
                self.save()
                raise ValueError("original matrix still needs observation")
            if (result.returncode == 0) != (outcome["phase"] == MATRIX_OK):
                raise ValueError("matrix process and terminal receipt disagree")
        if (outcome["origin"], outcome["active"], outcome["baseline"]["identity"]) != (
            self.state["original_nginx"], self.state["original_nginx"], self.identity,
        ) or MATRIX["selection"]() != self.state["original_nginx"]:
            raise ValueError("matrix receipt does not prove return to the original Nginx")
        if outcome["phase"] == MATRIX_OK and outcome["counts"] != {"combinations": 80, "body_checks": 240, "health_checks": 120}:
            raise ValueError("matrix receipt does not cover the full scope")
        self.state.update(phase="restoring_mysql", outcome=outcome["phase"],
                          matrix_sha256=hashlib.sha256(read_private(path)).hexdigest())
        self.save()

    def restore_mysql(self):
        operations = self.state["mysql_operations"]
        for release, baseline in reversed(list(self.state["original_mysql"].items())):
            item = self.current_mysql()[release]
            if baseline["status"] == "stopped" and "native" in operations.get(release + ":start", {}):
                if not self.mysql_action(release, "stop", item):
                    return False
            elif item["status"] != baseline["status"] or native_instance(item) != baseline["native"]:
                raise ValueError("original MySQL lifecycle state changed")
        actual = self.current_mysql()
        for release, item in actual.items():
            if item["status"] != self.state["original_mysql"][release]["status"]:
                raise ValueError("MySQL did not return to its original lifecycle state")
            item["native"] = native_instance(item)
        if actual != self.state["original_mysql"]:
            raise ValueError("native MySQL state differs from the original baseline")
        if MATRIX["selection"]() != self.state["original_nginx"]:
            raise ValueError("original Nginx changed after MySQL restoration")
        self.state["phase"] = "passed" if self.state["outcome"] == MATRIX_OK else "failed_restored"
        self.save()
        return True

    def pass_once(self):
        if self.state["phase"] == "waiting_waf" and not self.start_when_waf_ready():
            return False
        if self.state["phase"] == "starting_mysql" and not self.start_mysql():
            return False
        if self.state["phase"] == "matrix":
            self.run_matrix()
        if self.state["phase"] == "restoring_mysql" and not self.restore_mysql():
            return False
        return self.state["phase"] in ("passed", "failed_restored")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("site-plan", "waf-state", "expected", "run-dir"):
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
            raise ValueError("runtime acceptance directory must be private and root-owned")
        fd = os.open(args.run_dir / "lock", os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        with os.fdopen(fd, "wb") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            controller = Acceptance(args, lock.fileno())
            while not controller.pass_once():
                if not args.wait:
                    print(json.dumps({"phase": controller.state["phase"]}))
                    return 0
                time.sleep(15)
            return 0 if controller.state["phase"] == "passed" else 1
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error, subprocess.SubprocessError) as error:
        print(str(error) if type(error) in (ValueError, TimeoutError) else type(error).__name__, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
