#!/usr/bin/env python3
import json, pathlib, sys, time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from panel_client import PanelClient

p = PanelClient()
stamp = hex(int(time.time() * 1000))[2:]
report = {"checks": []}
instance = database = schedule = remote = None


def wait_run():
    queued = p.api("/schedules/" + schedule["id"] + "/run", {})
    deadline = time.time() + 120
    while time.time() < deadline:
        run = next((x for x in p.api("/schedules/runs?limit=100")["runs"] if x["id"] == queued["id"]), None)
        if run and run["state"] == "failed":
            raise RuntimeError(run)
        if run and run["state"] == "succeeded":
            return run
        time.sleep(.5)
    raise RuntimeError("schedule run timeout")


def wait_copy(artifact_id, state):
    deadline = time.time() + 60
    while time.time() < deadline:
        copy = next((x for x in p.api("/backups/remote-copies")["copies"] if x["remote_id"] == remote["id"] and x["artifact_id"] == artifact_id), None)
        if copy and copy["state"] == state:
            return copy
        time.sleep(.5)
    raise RuntimeError("remote copy did not reach " + state)


try:
    p.vm("sudo", "systemctl", "stop", "panel-test-webdav-failure.service", check=False)
    p.vm("sudo", "rm", "-rf", "/var/lib/panel-webdav-mariadb-failure")
    p.vm("sudo", "systemd-run", "--unit=panel-test-webdav-failure.service", "--property=Restart=on-failure", "/usr/bin/python3", "/workspace/scripts/test-webdav-server.py", "--root", "/var/lib/panel-webdav-mariadb-failure", "--port", "19092", "--username", "panel-test", "--password", "dav-test-secret")
    for _ in range(50):
        if ":19092" in p.vm("sudo", "ss", "-ltn").stdout:
            break
        time.sleep(.1)
    else:
        raise RuntimeError("WebDAV fixture did not listen")

    remote = p.api("/backups/remotes", {"name": "MariaDB故障保留 " + stamp, "base_url": "http://127.0.0.1:19092", "username": "panel-test", "password": "dav-test-secret", "path_prefix": "failure-" + stamp, "enabled": True})
    p.api("/backups/remotes/" + remote["id"] + "/test", {})
    instance = p.api("/mariadb/instances", {"name": "m26-failure-" + stamp, "release_id": "mariadb-11.8.9", "port": 13000, "memory_mb": 128})
    database = p.api("/mariadb/instances/" + instance["id"] + "/databases", {"name": "m26fail_" + stamp[-8:]})
    schedule = p.api("/schedules", {"name": "MariaDB远端失败保护 " + stamp, "kind": "database_backup", "database_engine": "mariadb", "target_id": database["id"], "remote_id": remote["id"], "schedule_type": "daily", "timezone": "Asia/Shanghai", "minute": 19, "hour": 4, "weekday": 1, "retention_count": 1, "enabled": False})

    first = wait_run()
    wait_copy(first["artifact_id"], "succeeded")
    report["checks"].append("baseline remote copy succeeded and was verified")

    p.vm("sudo", "systemctl", "stop", "panel-test-webdav-failure.service")
    second = wait_run()
    wait_copy(second["artifact_id"], "failed")
    third = wait_run()
    wait_copy(third["artifact_id"], "failed")
    report["checks"].append("two local backups completed while WebDAV copies exhausted their bounded retries")

    deadline = time.time() + 30
    while time.time() < deadline:
        items = [x for x in p.api("/backups")["backups"] if x.get("schedule") == schedule["name"]]
        if {x["id"] for x in items} == {second["artifact_id"], third["artifact_id"]}:
            break
        time.sleep(.5)
    assert {x["id"] for x in items} == {second["artifact_id"], third["artifact_id"]}, items
    report["checks"].append("retention removed the verified older copy but preserved both local backups whose remote copies failed")
    p.vm("sudo", "systemd-run", "--unit=panel-test-webdav-failure.service", "--property=Restart=on-failure", "/usr/bin/python3", "/workspace/scripts/test-webdav-server.py", "--root", "/var/lib/panel-webdav-mariadb-failure", "--port", "19092", "--username", "panel-test", "--password", "dav-test-secret")
    for _ in range(50):
        if ":19092" in p.vm("sudo", "ss", "-ltn").stdout:
            break
        time.sleep(.1)
    else:
        raise RuntimeError("WebDAV fixture did not return")
    for artifact_id in (second["artifact_id"], third["artifact_id"]):
        p.api("/backups/mariadb/" + artifact_id + "/remotes/" + remote["id"], {})
    wait_copy(second["artifact_id"], "succeeded")
    wait_copy(third["artifact_id"], "succeeded")
    deadline = time.time() + 30
    while time.time() < deadline:
        items = [x for x in p.api("/backups")["backups"] if x.get("schedule") == schedule["name"]]
        if {x["id"] for x in items} == {third["artifact_id"]}:
            break
        time.sleep(.5)
    assert {x["id"] for x in items} == {third["artifact_id"]}, items
    report["checks"].append("manual retry reused the failed records, verified both remote copies and released the older local artifact")
    report.update({"schedule_id": schedule["id"], "protected_artifacts": [second["artifact_id"], third["artifact_id"]]})
finally:
    try:
        if schedule:
            current = next((x for x in p.api("/schedules")["schedules"] if x["id"] == schedule["id"]), None)
            if current:
                p.api("/schedules/" + schedule["id"], {"revision": current["revision"], "confirm_name": current["name"]}, method="DELETE")
        if database:
            for backup in p.api("/mariadb/backups")["backups"]:
                if backup["database_id"] == database["id"]:
                    try:
                        p.api("/mariadb/backups/" + backup["id"], {"confirm_name": database["name"]}, method="DELETE")
                    except Exception as error:
                        report.setdefault("cleanup_errors", []).append(str(error))
            p.api("/mariadb/databases/" + database["id"], {"confirm_name": database["name"]}, method="DELETE")
        if instance:
            p.api("/mariadb/instances/" + instance["id"], {"confirm_name": instance["name"]}, method="DELETE")
        if remote:
            p.api("/backups/remotes/" + remote["id"], {"name": remote["name"], "base_url": remote["base_url"], "username": remote["username"], "password": "", "path_prefix": remote["path_prefix"], "enabled": False}, method="PUT")
    except Exception as error:
        report.setdefault("cleanup_errors", []).append(str(error))
    p.vm("sudo", "systemctl", "stop", "panel-test-webdav-failure.service", check=False)

pathlib.Path(".local/m26-mariadb-remote-failure-acceptance.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
print(json.dumps({"ok": not report.get("cleanup_errors"), "checks": len(report["checks"]), "cleanup_errors": report.get("cleanup_errors", [])}, ensure_ascii=False))
