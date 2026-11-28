#!/usr/bin/env python3
"""Inject bounded disk/dependency failures into one unbound Nginx install."""
from panel_client import PanelClient, ROOT
import json, os, pathlib

p = PanelClient()
release = "nginx-1.31.5"
prefix = "/opt/panel/runtimes/nginx/1.31.5"
cache = "/var/cache/panel-build"
fake_make = "/var/tmp/panel-acceptance-missing-make"
report_path = ROOT / os.environ.get(
    "PANEL_RUNTIME_FAILURE_REPORT", ".local/production-runtime-failures.json"
)
report_path.parent.mkdir(parents=True, exist_ok=True)
mounted_cache = False
mounted_make = False
report = {"release": release, "checks": []}


def save():
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")


def lifecycle(action):
    job = p.api(
        f"/runtimes/{release}/lifecycle/{action}",
        {"confirm_version": release},
    )["job_id"]
    return p.wait(job, timeout=300)


def retry(job, expected="succeeded", timeout=1200):
    p.api("/jobs/" + job + "/retry", {})
    return p.wait(job, expected=expected, timeout=timeout)


try:
    inventory = p.api("/runtimes")
    assert inventory["active_nginx"] == "nginx-1.30.4"
    refs = p.api(f"/runtimes/{release}/references")
    assert not refs["referenced"], refs
    lifecycle("retire")

    p.vm("sudo", "mount", "-t", "tmpfs", "-o", "size=1m,mode=0755", "tmpfs", cache)
    mounted_cache = True
    p.vm("sudo", "chown", "panel-build:panel-build", cache)
    disk_job = p.api("/runtimes/install", {"release_id": release})["job_id"]
    disk_result = p.wait(disk_job, expected="failed", timeout=300)
    assert "space" in disk_result["error"].lower() or "空间" in disk_result["error"], disk_result
    assert p.vm("sudo", "test", "-e", prefix, check=False).returncode != 0
    assert p.vm("sudo", "test", "-d", "/opt/panel/runtimes/.retired/" + release).returncode == 0
    report["disk_failure"] = disk_result["error"]
    report["checks"].append("1 MiB build filesystem fails without publishing a runtime")
    save()
    p.vm("sudo", "umount", cache)
    mounted_cache = False

    pathlib.Path(fake_make).write_text("#!/bin/sh\necho 'acceptance: make dependency unavailable' >&2\nexit 127\n")
    pathlib.Path(fake_make).chmod(0o755)
    p.vm("sudo", "mount", "--bind", fake_make, "/usr/bin/make")
    mounted_make = True
    dependency_result = retry(disk_job, expected="failed", timeout=300)
    assert "构建" in dependency_result["error"] or "make" in dependency_result["error"].lower(), dependency_result
    assert p.vm("sudo", "test", "-e", prefix, check=False).returncode != 0
    report["dependency_failure"] = dependency_result["error"]
    report["checks"].append("unavailable make dependency fails without publishing a runtime")
    save()
    p.vm("sudo", "umount", "/usr/bin/make")
    mounted_make = False

    final = retry(disk_job, timeout=1200)
    assert p.vm("sudo", prefix + "/sbin/nginx", "-v").returncode == 0
    lifecycle("purge")
    inventory = p.api("/runtimes")
    assert inventory["active_nginx"] == "nginx-1.30.4"
    assert release in [item["id"] for item in inventory["installed"]]
    assert release not in [item["id"] for item in inventory["retired"]]
    report["retry"] = final["state"]
    report["active_nginx"] = inventory["active_nginx"]
    report["checks"].append("same task succeeds after both injected causes are removed")
    save()
    print("PASS disk-full and missing-dependency runtime failures preserve state and retry", flush=True)
finally:
    if mounted_make:
        p.vm("sudo", "umount", "/usr/bin/make", check=False)
    if mounted_cache:
        p.vm("sudo", "umount", cache, check=False)
    pathlib.Path(fake_make).unlink(missing_ok=True)
    p.close()
