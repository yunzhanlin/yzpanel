#!/usr/bin/env python3
"""Register the daily website and two MySQL plans on the final installed candidate."""

import argparse
import datetime as dt
import fcntl
import http.cookiejar
import ipaddress
import json
import os
import pathlib
import re
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from p0_soak_candidate import ID, MYSQL_RELEASE, PROGRAMS, RETENTION, SHA256, ZONE, installed_identity, read_state, ready_plans


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, newurl):
        return None


class Panel:
    def __init__(self, origin, access):
        url = urllib.parse.urlsplit(origin)
        if url.scheme not in ("http", "https") or url.username or url.password or url.path or url.query or url.fragment:
            raise ValueError("origin must be a loopback HTTP(S) origin")
        if not url.hostname or not ipaddress.ip_address(url.hostname).is_loopback or not url.port:
            raise ValueError("origin must specify a numeric loopback address and port")
        if not re.fullmatch(r"[A-Za-z0-9]{8,10}", access.get("entry", "")):
            raise ValueError("access file lacks a panel entry")
        self.origin = origin
        self.base = origin + "/" + access["entry"] + "/api"
        self.csrf = ""
        self.client = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect(), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())
        )
        login = self.request("/login", {"username": access["username"], "password": access["password"]})
        self.csrf = login.get("csrf", "")
        if not self.csrf:
            raise ValueError("panel login returned no CSRF token")

    def request(self, route, body=None, status=200, idempotency_key=None):
        data = None if body is None else json.dumps(body).encode()
        headers = {"Content-Type": "application/json", "Origin": self.origin, "X-CSRF-Token": self.csrf}
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        request = urllib.request.Request(self.base + route, data=data, headers=headers)
        try:
            with self.client.open(request, timeout=25) as response:
                if response.status != status:
                    raise ValueError(f"{route} returned HTTP {response.status}")
                return json.load(response)
        except urllib.error.HTTPError as exc:
            raise ValueError(f"{route} returned HTTP {exc.code}") from None

    def close(self):
        try:
            self.request("/logout", {})
        except (OSError, ValueError):
            pass


def one(rows, key, value, label):
    matches = [row for row in rows if row.get(key) == value]
    if len(matches) != 1:
        raise ValueError(f"expected exactly one {label}")
    return matches[0]


def targets(panel, ids):
    site = one(panel.request("/sites"), "id", ids[0], "website")
    if site.get("status") != "running":
        raise ValueError("website target must be running")
    result = [{"kind": "site_backup", "target_id": site["id"]}]
    view = panel.request("/databases")
    for target in ids[1:]:
        db = one(view["databases"], "id", target, "MySQL database")
        server = one(view["servers"], "id", db["server_id"], "MySQL instance")
        if db.get("status") != "ready" or server.get("status") != "running":
            raise ValueError("both MySQL targets must be ready on running instances")
        release = server.get("release_id", "")
        live = one(view["actual"]["servers"], "id", server["id"], "live MySQL instance")
        if not MYSQL_RELEASE.fullmatch(release) or live.get("service_state") != "active" or live.get("authenticated") is not True or (
            live.get("version"), live.get("release_id"), live.get("port")
        ) != (release.removeprefix("mysql-"), release, server.get("port")):
            raise ValueError("live MySQL version and instance identity do not match")
        result.append({"kind": "database_backup", "target_id": target, "instance": server["id"], "release": release})
    first, second = result[1:]
    if first["instance"] == second["instance"] or first["release"].rsplit(".", 1)[0] == second["release"].rsplit(".", 1)[0]:
        raise ValueError("choose two distinct MySQL instances and version series")
    return result


def save_state(path, state):
    fd, tmp = tempfile.mkstemp(prefix="." + path.name + ".", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as file:
            json.dump(state, file, ensure_ascii=False, indent=2)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
        os.replace(tmp, path)
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        if os.path.lexists(tmp):
            os.unlink(tmp)


def prepared_plans(resources, now):
    tag = secrets.token_hex(10)
    zone = dt.timezone(dt.timedelta(hours=8))
    plans = []
    for index, resource in enumerate(resources):
        date = dt.datetime.fromtimestamp(now + 300 * (index + 1), zone)
        spec = {
            "name": f"P0-{tag}-{index + 1}", "kind": resource["kind"], "target_id": resource["target_id"],
            "schedule_type": "daily", "timezone": ZONE, "hour": date.hour, "minute": date.minute,
            "weekday": 0, "retention_count": RETENTION, "enabled": True,
        }
        if resource["kind"] == "database_backup":
            spec["database_engine"] = "mysql"
        plans.append({**resource, "spec": spec, "phase": "prepared"})
    return plans


def validate_intent(state, identity, resources):
    """Reject the whole saved request before dispatching any of its plans."""
    if not isinstance(state, dict) or type(state.get("format")) is not int or state["format"] != 1:
        raise ValueError("unknown soak state format")
    if set(state) - {"format", "identity", "resources", "plans", "started_at"}:
        raise ValueError("saved soak state has additional settings")
    if state.get("identity") != identity or state.get("resources") != resources:
        raise ValueError("saved state belongs to another installed candidate or set of targets")
    if not isinstance(resources, list) or len(resources) != 3:
        raise ValueError("expected one website and two MySQL targets")
    for index, resource in enumerate(resources):
        keys = {"kind", "target_id"} | ({"instance", "release"} if index else set())
        if not isinstance(resource, dict) or set(resource) != keys or (
            resource.get("kind") != ("database_backup" if index else "site_backup")
        ) or not isinstance(resource.get("target_id"), str) or not ID.fullmatch(resource["target_id"]):
            raise ValueError("invalid saved backup target")
        if index and (not isinstance(resource["instance"], str) or not ID.fullmatch(resource["instance"]) or
                      not isinstance(resource["release"], str) or not MYSQL_RELEASE.fullmatch(resource["release"])):
            raise ValueError("invalid saved MySQL instance")
    if len({item["target_id"] for item in resources}) != 3 or resources[1]["instance"] == resources[2]["instance"] or (
        resources[1]["release"].rsplit(".", 1)[0] == resources[2]["release"].rsplit(".", 1)[0]
    ):
        raise ValueError("backup targets and MySQL version series must be distinct")
    plans = state.get("plans")
    if not isinstance(plans, list) or len(plans) != 3:
        raise ValueError("expected exactly three saved backup plans")
    tag, minutes, ready_ids = None, [], set()
    for index, (plan, resource) in enumerate(zip(plans, resources)):
        if not isinstance(plan, dict) or plan.get("phase") not in ("prepared", "dispatched", "ready"):
            raise ValueError("invalid saved plan phase")
        keys = set(resource) | {"spec", "phase"}
        if plan["phase"] == "ready":
            keys |= {"id", "created_at"}
        if set(plan) != keys or any(plan.get(key) != value for key, value in resource.items()):
            raise ValueError("saved plan does not match its original target or receipt")
        spec = plan["spec"]
        fixed = {"kind": resource["kind"], "target_id": resource["target_id"], "schedule_type": "daily",
                 "timezone": ZONE, "weekday": 0, "retention_count": RETENTION, "enabled": True}
        if index:
            fixed["database_engine"] = "mysql"
        if not isinstance(spec, dict) or set(spec) != set(fixed) | {"name", "hour", "minute"} or any(
            type(spec[key]) is not type(value) or spec[key] != value for key, value in fixed.items()
        ):
            raise ValueError("saved schedule must be enabled daily with ten retained backups and its exact target")
        name = spec["name"]
        match = re.fullmatch(r"P0-([0-9a-f]{20})-([123])", name) if isinstance(name, str) else None
        if not match or int(match[2]) != index + 1 or tag is not None and match[1] != tag:
            raise ValueError("saved schedule names do not belong to one original request")
        tag = match[1]
        if type(spec["hour"]) is not int or not 0 <= spec["hour"] < 24 or (
            type(spec["minute"]) is not int or not 0 <= spec["minute"] < 60
        ):
            raise ValueError("saved schedule time is invalid")
        minutes.append(spec["hour"] * 60 + spec["minute"])
        if plan["phase"] == "ready":
            if not isinstance(plan["id"], str) or not ID.fullmatch(plan["id"]) or plan["id"] in ready_ids:
                raise ValueError("saved schedule receipts must have distinct exact IDs")
            ready_ids.add(plan["id"])
            try:
                stamp = plan["created_at"]
                # Python 3.9 (the macOS build host) predates fromisoformat's Z support.
                created = dt.datetime.fromisoformat(stamp[:-1] + "+00:00" if stamp.endswith("Z") else stamp)
                if created.utcoffset() is None:
                    raise ValueError("creation time must include its timezone")
            except (AttributeError, TypeError, ValueError):
                raise ValueError("saved schedule receipt has no valid creation time") from None
    if any((minutes[index] - minutes[index - 1]) % 1440 != 5 for index in (1, 2)):
        raise ValueError("saved daily schedules lost their original five-minute spacing")
    if "started_at" in state and (type(state["started_at"]) is not int or not 0 < state["started_at"] <= time.time() or
                                  any(plan["phase"] != "ready" for plan in plans)):
        raise ValueError("saved observation window is not bound to three confirmed plans")


def match_schedule(plan, row):
    if not isinstance(row.get("id"), str) or not ID.fullmatch(row["id"]) or any(
        type(row.get(key)) is not type(value) or row[key] != value for key, value in plan["spec"].items()
    ):
        raise ValueError("observed schedule does not match the saved intent")
    if row.get("remote_id") or row.get("script_site_id") or row.get("day_of_month", 0):
        raise ValueError("observed schedule has additional settings")
    if plan["phase"] == "ready" and (row["id"], row.get("created_at")) != (plan["id"], plan["created_at"]):
        raise ValueError("original schedule identity changed")
    if type(row.get("next_run_at")) is not int or row["next_run_at"] <= 0:
        raise ValueError("observed schedule has no next daily run")
    if not isinstance(row.get("created_at"), str):
        raise ValueError("observed schedule has no creation time")


def register(panel, path, identity, resources):
    fd = os.open(path.with_name(path.name + ".lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "rb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            state = read_state(path)
        except FileNotFoundError:
            state = {"format": 1, "identity": identity, "resources": resources, "plans": prepared_plans(resources, time.time())}
            validate_intent(state, identity, resources)
            save_state(path, state)
        validate_intent(state, identity, resources)
        for plan in state["plans"]:
            name = plan["spec"]["name"]
            rows = panel.request("/schedules")["schedules"]
            matches = [row for row in rows if row.get("name") == name]
            phase = plan["phase"]
            if len(matches) > 1 or phase not in ("prepared", "dispatched", "ready"):
                raise ValueError("ambiguous plan state")
            if phase == "prepared":
                if matches:
                    raise ValueError("new plan name already exists")
                # Persist the identity before POST. Lost replies can only be
                # reconciled by observing this exact named plan.
                plan["phase"] = "dispatched"
                save_state(path, state)
                row = panel.request("/schedules", plan["spec"], status=201)
            elif not matches:
                raise ValueError(f"original plan {name} has no visible receipt; no new POST was sent")
            else:
                row = matches[0]
            match_schedule(plan, row)
            if phase != "ready":
                plan.update(phase="ready", id=row["id"], created_at=row["created_at"])
                save_state(path, state)
        validate_intent(state, identity, resources)
        ready_plans(state)
        if targets(panel, [item["target_id"] for item in resources]) != resources or installed_identity() != identity:
            raise ValueError("installed candidate or targets changed before arming the window")
        if "started_at" not in state:
            state["started_at"] = int(time.time())
            save_state(path, state)
        return state


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--access-file", required=True, type=pathlib.Path)
    parser.add_argument("--release", required=True)
    parser.add_argument("--core-sha256", required=True)
    parser.add_argument("--executor-sha256", required=True)
    parser.add_argument("--site", required=True)
    parser.add_argument("--mysql", required=True, nargs=2, metavar=("FIRST", "SECOND"))
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--state", type=pathlib.Path, help="private state path for this installed candidate")
    mode.add_argument("--inspect", action="store_true", help="validate the real candidate and targets without creating plans")
    args = parser.parse_args()
    ids = [args.site, *args.mysql]
    hashes = dict(zip(PROGRAMS, (args.core_sha256, args.executor_sha256)))
    panel = None
    try:
        if len(set(ids)) != 3 or any(not ID.fullmatch(value) for value in ids) or any(
            not SHA256.fullmatch(value) for value in hashes.values()
        ):
            raise ValueError("use exact resource IDs and the two verified release digests")
        identity = installed_identity()
        if (identity["release"], identity["programs"]) != (args.release, hashes):
            raise ValueError("running release or program SHA-256 differs from the candidate")
        panel = Panel(args.origin, json.loads(args.access_file.read_bytes()))
        resources = targets(panel, ids)
        if args.inspect:
            out = {"ok": True, "identity": identity, "resources": resources}
        else:
            state = register(panel, args.state, identity, resources)
            site, first, second = ready_plans(state)
            out = {"ok": True, "state": str(args.state), "started_at": state["started_at"],
                   "schedule_id": site["id"], "mysql_schedule_ids": [first["id"], second["id"]]}
        print(json.dumps(out, ensure_ascii=False))
        return 0
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 1
    finally:
        if panel is not None:
            panel.close()


if __name__ == "__main__":
    sys.exit(main())
