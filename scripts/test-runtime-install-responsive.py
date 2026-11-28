#!/usr/bin/env python3
"""Verify a QA observer of an existing build does not block real website jobs."""
import json
import os
import pathlib
import sqlite3
import subprocess
import time
import uuid
from panel_client import PanelClient

if os.environ.get("PANEL_VM_LOCAL") != "1" or os.geteuid() != 0:
    raise SystemExit("Run as root only on an isolated Linux VM")
job_id = os.environ["PANEL_ACTIVE_BUILD_ID"]
if len(job_id) != 32 or any(c not in "0123456789abcdef" for c in job_id):
    raise SystemExit("invalid active build identity")
unit = "panel-install@" + job_id + ".service"

def unit_state():
    lines = subprocess.check_output(["systemctl", "show", unit, "--property=ActiveState,InvocationID"], text=True).splitlines()
    return dict(line.split("=", 1) for line in lines)

def original_sites():
    con = sqlite3.connect("file:/var/lib/panel/panel.db?mode=ro", uri=True)
    rows = con.execute("SELECT id,php_version_id,status,settings_json,settings_revision FROM sites ORDER BY id").fetchall()
    con.close()
    return rows

before = unit_state()
assert before["ActiveState"] in ("active", "activating") and before["InvocationID"], before
bindings_before = original_sites()
p = PanelClient()
site = None
report = {"environment": "isolated Debian 12 x86_64", "build_job_id": job_id, "unit_before": before, "checks": []}

def wait_site(job):
    started = time.monotonic()
    result = p.wait(job, timeout=60)
    elapsed = time.monotonic() - started
    assert p.api("/jobs/" + job_id)["state"] == "running", "build no longer running; cannot prove concurrency"
    assert unit_state() == before, "existing build unit changed or restarted"
    report["checks"].append({"kind": result["kind"], "job_id": job, "elapsed_seconds": round(elapsed, 3), "build_still_running": True})

try:
    deadline = time.monotonic() + 15
    while p.api("/jobs/" + job_id)["state"] != "running":
        assert time.monotonic() < deadline, "QA observer did not adopt original build"
        time.sleep(.5)
    slug = "m113-responsive-" + uuid.uuid4().hex[:8]
    queued = p.api("/sites", {"name": "M113 编译期间网站操作", "slug": slug, "php_version_id": "php-8.4.25"})
    site = next(s for s in p.api("/sites") if s["slug"] == slug)
    wait_site(queued["job_id"])
    for release in ("php-8.2.33", "php-8.4.25"):
        wait_site(p.api("/sites/" + site["id"] + "/php", {"release_id": release})["job_id"])
        code, body = p.page(site)
        assert code == 200 and 'data-php-runtime="' + release[4:] + '"' in body
    assert original_sites() == bindings_before, "original website bindings changed"
    report["original_bindings_unchanged"] = True
finally:
    errors = []
    if site:
        try:
            p.wait(p.api("/sites/" + site["id"] + "/php", {"release_id": ""})["job_id"], timeout=60)
            p.wait(p.api("/sites/" + site["id"], {"confirm_domain": site["domain"]}, method="DELETE")["job_id"], timeout=60)
        except Exception as exc:
            errors.append(str(exc))
    report["unit_after"] = unit_state()
    report["cleanup_errors"] = errors
    report["verified_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    pathlib.Path(os.environ.get("PANEL_RESPONSIVE_REPORT", "/tmp/m113-debian12-install-responsive.json")).write_text(json.dumps(report, ensure_ascii=False, indent=2))
    p.close()
if errors:
    raise SystemExit("cleanup failed: " + "; ".join(errors))
assert report["unit_after"] == before, "original build did not remain active with same invocation"
print(json.dumps({"ok": True, "website_jobs": len(report["checks"]), "same_build_invocation": True}, ensure_ascii=False), flush=True)
