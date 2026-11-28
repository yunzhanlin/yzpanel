#!/usr/bin/env python3
"""Real Debian acceptance: existing schedules follow one site's PHP switch."""
import copy
import json
import os
import pathlib
import pwd
import re
import sqlite3
import time
import uuid
from panel_client import PanelClient

if os.environ.get("PANEL_VM_LOCAL") != "1" or os.geteuid() != 0:
    raise SystemExit("Run as root only on an isolated Linux VM")
versions = os.environ.get("PANEL_PHP_SWITCH_VERSIONS", "php-8.4.25,php-8.2.33").split(",")
if len(versions) != 2 or len(set(versions)) != 2 or not all(
    re.fullmatch(r"php-[0-9]+\.[0-9]+\.[0-9]+", release) for release in versions
):
    raise SystemExit("Provide two distinct exact PHP releases")
primary, secondary = versions
os.umask(0o077)
p = PanelClient()
nonce = uuid.uuid4().hex[:8]
sites, schedules = [], []
report = {"checks": [], "runs": [], "jobs": [], "environment": "Debian 12 x86_64 independent QA",
          "versions": [primary, secondary], "test_sites": [], "test_schedules": []}
executor = os.environ.get("PANEL_EXECUTOR", "/opt/panel/current/bin/panel-executor")

def wait_job(response):
    job = response["job_id"]
    report["jobs"].append(job)
    p.wait(job, timeout=180)


def current(site):
    return next(s for s in p.api("/sites") if s["id"] == site["id"])

def cli(site):
    return p.vm(executor, "--site-cli", site["id"], "--", "-r", "echo PHP_VERSION;").stdout.strip()

def run(schedule, site, version):
    queued = p.api("/schedules/" + schedule["id"] + "/run", {})
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        result = next(r for r in p.api("/schedules/runs?limit=100")["runs"] if r["id"] == queued["id"])
        if result["state"] in ("succeeded", "failed"):
            break
        time.sleep(.5)
    assert result["state"] == "succeeded", result
    probe = json.loads(result["log"])
    account = pwd.getpwnam("ps" + site["id"][:24])
    assert probe["php"] == version and probe["uid"] == account.pw_uid, probe
    expected_memory = "256M" if site["id"] == sites[0]["id"] else "128M"
    assert probe["memory"] == expected_memory, probe
    assert probe["cwd"] == "/srv/panel/sites/" + site["id"] + "/public", probe
    assert cli(site) == version
    http_code, body = p.page(site)
    assert http_code == 200 and 'data-php-runtime="' + version + '"' in body
    listed = next(s for s in p.api("/schedules")["schedules"] if s["id"] == schedule["id"])
    assert listed["release_id"] == "php-" + version and listed["script_site_id"] == site["id"]
    report["runs"].append({"id": result["id"], "schedule_id": schedule["id"], "site_id": site["id"], "probe": probe})

def protected_snapshot():
    con = sqlite3.connect("file:/var/lib/panel/panel.db?mode=ro", uri=True)
    rows = con.execute("SELECT id,domain,php_version_id,status,settings_json,settings_revision FROM sites ORDER BY id").fetchall()
    con.close()
    return {row[0]: row[1:] for row in rows}

before = protected_snapshot()
try:
    for index, release in enumerate((primary, secondary)):
        slug = "qa-php-" + str(index) + "-" + nonce
        wait_job(p.api("/sites", {"name": "PHP 切换验收 " + release[4:], "slug": slug,
                                  "domain": slug + ".example.test", "php_version_id": release}))
        site = next(s for s in p.api("/sites") if s["slug"] == slug)
        sites.append(site)
        report["test_sites"].append(site["id"])
        if index == 0:
            settings = copy.deepcopy(site["settings"])
            settings["php"] = {"memory_mb": 256, "max_execution_seconds": 60, "upload_mb": 2, "post_mb": 8, "timezone": "Asia/Shanghai", "display_errors": False, "max_children": 3, "max_requests": 500}
            preview = p.api("/sites/" + site["id"] + "/settings/preview", {"settings": settings})
            wait_job(p.api("/sites/" + site["id"] + "/settings", {"settings": settings, "expected_revision": site["settings_revision"], "expected_config_sha": preview["config_sha"]}))
            site = current(site)
            sites[index] = site
        p.api("/sites/" + site["id"] + "/files/action", {
            "action": "create", "path": "qa-php-cron.php",
            "content": '<?php echo json_encode(["php"=>PHP_VERSION,"uid"=>posix_geteuid(),'
                       '"memory"=>ini_get("memory_limit"),"cwd"=>getcwd()]);',
        })
        schedule = p.api("/schedules", {"name": "PHP 切换验收计划 " + str(index) + " " + nonce, "kind": "admin_script", "target_id": "0" * 32, "script_site_id": site["id"], "script": "qa-php-cron.php", "timeout_seconds": 15, "schedule_type": "daily", "timezone": "Asia/Shanghai", "hour": 4, "minute": 17, "weekday": 1, "retention_count": 1, "enabled": False})
        schedules.append(schedule)
        report["test_schedules"].append(schedule["id"])
    run(schedules[0], sites[0], primary[4:])
    run(schedules[1], sites[1], secondary[4:])
    report["checks"].append("two concurrent sites use separate users, PHP versions and settings through HTTP, CLI and schedules")
    for release in (secondary, primary):
        wait_job(p.api("/sites/" + sites[0]["id"] + "/php", {"release_id": release}))
        run(schedules[0], sites[0], release[4:])
        run(schedules[1], sites[1], secondary[4:])
        assert current(sites[1])["php_version_id"] == secondary
    report["checks"].append("existing PHP schedule follows both switches without editing; other site's HTTP, CLI and schedule stay unchanged")
    after = protected_snapshot()
    assert all(after.get(site_id) == fields for site_id, fields in before.items())
    report["checks"].append("pre-existing site bindings and settings are unchanged")
finally:
    errors = []
    for schedule in schedules:
        try:
            p.api("/schedules/" + schedule["id"], {"revision": schedule["revision"], "confirm_name": schedule["name"]}, method="DELETE")
        except Exception as exc:
            errors.append(str(exc))
    for site in sites:
        try:
            wait_job(p.api("/sites/" + site["id"], {"confirm_domain": site["domain"]}, method="DELETE"))
        except Exception as exc:
            errors.append(str(exc))
    p.close()
    report["cleanup_errors"] = errors
    report["verified_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    pathlib.Path(os.environ.get("PANEL_PHP_SWITCH_REPORT", "/tmp/m113-debian12-php-schedule-switch.json")).write_text(json.dumps(report, ensure_ascii=False, indent=2))
if errors:
    raise SystemExit("cleanup failed: " + "; ".join(errors))
print(json.dumps({"ok": True, "runs": len(report["runs"]), "checks": report["checks"]}, ensure_ascii=False), flush=True)
