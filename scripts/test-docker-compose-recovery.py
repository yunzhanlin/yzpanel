#!/usr/bin/env python3
"""Kill a Compose worker and verify automatic cleanup plus successful retry."""

import http.cookiejar
import json
import os
import pathlib
import subprocess
import time
import urllib.error
import urllib.request
import uuid

BASE = os.environ.get("PANEL_BASE", "http://127.0.0.1:19129")
ORIGIN = os.environ.get("PANEL_ORIGIN", "http://127.0.0.1:19100")
DEV = pathlib.Path(os.environ.get("PANEL_DEV_HOME", "/Volumes/MacSSD/MacData/PanelDev"))
ACCESS = pathlib.Path(os.environ.get("PANEL_ACCESS_FILE", DEV / "private/x86-access.json"))
SSH_CONFIG = DEV / "lima/panel-install-x86/ssh.config"
REPORT = pathlib.Path(os.environ.get("PANEL_COMPOSE_RECOVERY_REPORT", ".local/m20-x86-compose-recovery-acceptance.json"))
credentials = json.loads(ACCESS.read_text())
client = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
csrf = ""


def request(path, body=None, method=None, expected=200):
    raw = None if body is None else json.dumps(body).encode()
    method = method or ("GET" if body is None else "POST")
    headers = {"Content-Type": "application/json", "Origin": ORIGIN, "Idempotency-Key": str(uuid.uuid4())}
    if csrf:
        headers["X-CSRF-Token"] = csrf
    req = urllib.request.Request(BASE + "/api" + path, data=raw, method=method, headers=headers)
    try:
        with client.open(req, timeout=45) as response:
            status, payload = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, payload = error.code, error.read()
    if status != expected:
        raise RuntimeError(f"{method} {path}: expected {expected}, got {status}: {payload.decode(errors='replace')}")
    return json.loads(payload) if payload else {}


def ssh(*args, check=True):
    return subprocess.run(["ssh", "-F", str(SSH_CONFIG), "lima-panel-install-x86", *args], text=True, capture_output=True, check=check, timeout=120)


def wait(job, expected, timeout=300):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        current = request("/docker/jobs/" + job["job_id"])
        if current["state"] in ("succeeded", "failed"):
            if current["state"] != expected:
                raise RuntimeError(f"expected {expected}: {current}")
            return current
        time.sleep(0.5)
    raise RuntimeError("job timeout")


csrf = request("/login", {"username": credentials["username"], "password": credentials["password"]})["csrf"]
suffix = uuid.uuid4().hex[:8]
failed_name = "killed-compose-" + suffix
retry_name = "retry-compose-" + suffix
failed_project = ""
retry_project = ""
report = {"checks": []}

slow = """services:
  app:
    image: node:24.21.0-alpine
    restart: unless-stopped
    command: ["node", "-e", "setInterval(()=>console.log('RECOVERY_PROBE'),1000)"]
"""
retry = """services:
  app:
    image: alpine:3.22
    restart: unless-stopped
    command: ["sh", "-c", "while true; do echo RECOVERY_RETRY_OK; sleep 2; done"]
"""

try:
    job = request("/docker/projects", {"name": failed_name, "template_id": "", "host_port": 0, "compose": slow}, "POST", 202)
    failed_project = job["project_id"]
    unit = "panel-compose-job@" + job["job_id"] + ".service"
    deadline = time.monotonic() + 20
    active = False
    while time.monotonic() < deadline:
        state = ssh("sudo", "systemctl", "is-active", unit, check=False).stdout.strip()
        if state in ("active", "activating"):
            active = True
            break
        time.sleep(0.05)
    assert active, "Compose worker never became active"
    ssh("sudo", "systemctl", "kill", "--kill-whom=all", "--signal=KILL", unit)
    failed = wait(job, "failed")
    assert "中断" in failed.get("error", "") or "停止" in failed.get("error", "")
    report["checks"].append("SIGKILL changed the persistent Compose job to failed instead of reporting success")

    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        tmp = ssh("sudo", "test", "-e", "/etc/panel/compose/.tmp-" + job["job_id"], check=False).returncode == 0
        request_file = ssh("sudo", "test", "-e", "/var/lib/panel-executor/docker-jobs/" + job["job_id"] + ".compose.request.json", check=False).returncode == 0
        if not tmp and not request_file:
            break
        time.sleep(0.5)
    assert not tmp and not request_file
    assert all(x["id"] != failed_project for x in request("/docker/projects")["projects"])
    leaked = ssh("sudo", "docker", "ps", "-aq", "--filter", "label=com.docker.compose.project=panel_" + failed_project[:12]).stdout.strip()
    assert not leaked
    failed_project = ""
    report["checks"].append("OnFailure recovery removed the request, temporary project directory and partial Docker resources")

    created = wait(request("/docker/projects", {"name": retry_name, "template_id": "", "host_port": 0, "compose": retry}, "POST", 202), "succeeded", 900)
    retry_project = created["project_id"]
    assert "RECOVERY_RETRY_OK" in request(f"/docker/projects/{retry_project}/logs")["logs"]
    report["checks"].append("a fresh project completed successfully after the killed operation")
    wait(request(f"/docker/projects/{retry_project}", {"confirm_name": retry_name}, "DELETE", 202), "succeeded")
    retry_project = ""
    for image in request("/docker/images")["images"]:
        tags = image.get("RepoTags") or []
        if "alpine:3.22" in tags or "node:24.21.0-alpine" in tags:
            image_id = image["Id"].replace("sha256:", "")
            request(f"/docker/images/{image_id}", {"confirm_id": image_id[:12]}, "DELETE")
    ssh("sudo", "systemctl", "reset-failed", unit, check=False)
    report["checks"].append("test images and failed unit state were cleaned after retry")
finally:
    if retry_project:
        try:
            wait(request(f"/docker/projects/{retry_project}", {"confirm_name": retry_name}, "DELETE", 202), "succeeded")
        except Exception:
            pass
    try:
        request("/logout", {})
    except Exception:
        pass

REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
REPORT.chmod(0o600)
print(json.dumps({"ok": True, "checks": len(report["checks"])}))
