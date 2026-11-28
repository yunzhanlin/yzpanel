#!/usr/bin/env python3
"""Opt-in real systemd/PHP acceptance alongside the isolated PHP matrix."""
import datetime
import json
import os
import pathlib
import subprocess
import time

if os.environ.get("PANEL_VM_LOCAL") != "1" or os.geteuid() != 0:
    raise SystemExit("Run as root only on an isolated installed Linux VM")
matrix = pathlib.Path(os.environ.get("PANEL_PHP_MATRIX_REPORT", "/tmp/m112-debian12-php-matrix.json"))
report_path = pathlib.Path(os.environ.get("PANEL_PHP_SCHEDULE_REPORT", "/tmp/m112-debian12-php-schedules.json"))
binary = os.environ.get("PANEL_PHP_SCHEDULE_TEST", "/workspace/.local/m112-executor.test")
versions = ["php-8.4.25", "php-8.2.33", "php-8.3.33", "php-8.5.10"]
report = {"checks": [], "complete": False, "environment": "isolated Debian 12 x86_64"}
for release in versions:
    deadline = time.monotonic() + 7200
    site = None
    while time.monotonic() < deadline:
        try:
            sites = json.loads(matrix.read_text()).get("sites", [])
            site = next((s for s in sites if s["php_version_id"] == release), None)
        except FileNotFoundError:
            pass
        if site:
            break
        time.sleep(5)
    if not site:
        raise SystemExit("matrix did not publish a verified site for " + release)
    env = os.environ.copy()
    env["PANEL_PHP_SCHEDULE_ACCEPT_SITE"] = site["id"]
    result = subprocess.run([binary, "-test.run", "^TestSitePHPScriptRealSystemd$", "-test.v"], env=env, text=True, capture_output=True, timeout=180)
    print(result.stdout, end="", flush=True)
    if result.returncode:
        print(result.stderr, end="", flush=True)
        report["failure"] = {"release_id": release, "output": result.stdout + result.stderr}
        report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2))
        raise SystemExit(result.returncode)
    report["checks"].append({"release_id": release, "site_id": site["id"], "output": result.stdout, "verified_at": datetime.datetime.now(datetime.timezone.utc).isoformat()})
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2))
report["complete"] = True
report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2))
print("REAL PHP SCHEDULE MATRIX PASSED", flush=True)
