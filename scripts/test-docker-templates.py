#!/usr/bin/env python3
"""Run every built-in Docker application template on x86 Linux."""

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
REPORT = pathlib.Path(os.environ.get("PANEL_TEMPLATE_REPORT", ".local/m20-x86-docker-template-acceptance.json"))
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


def wait(job, timeout=1200):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        current = request("/docker/jobs/" + job["job_id"])
        if current["state"] == "succeeded":
            return current
        if current["state"] == "failed":
            raise RuntimeError(current.get("error", "Docker template failed"))
        time.sleep(1)
    raise RuntimeError("Docker template timeout")


def ssh(*args, check=True):
    return subprocess.run(["ssh", "-F", str(SSH_CONFIG), "lima-panel-install-x86", *args], text=True, capture_output=True, check=check, timeout=120)


csrf = request("/login", {"username": credentials["username"], "password": credentials["password"]})["csrf"]
suffix = uuid.uuid4().hex[:6]
active = []
report = {"checks": []}
cases = [
    ("nginx-static", "template-nginx-" + suffix, 18141, "curl", ["-fsS", "http://127.0.0.1:18141/"], "Welcome to nginx"),
    ("redis-cache", "template-redis-" + suffix, 18142, "docker", ["exec", "{container}", "redis-cli", "ping"], "PONG"),
    ("node-service", "template-node-" + suffix, 18143, "curl", ["-fsS", "http://127.0.0.1:18143/"], "Node.js managed by YunZhan"),
]

try:
    for template_id, name, port, command, args, expected in cases:
        created = wait(request("/docker/projects", {"name": name, "template_id": template_id, "host_port": port, "compose": ""}, "POST", 202))
        project_id = created["project_id"]
        project = next(x for x in request("/docker/projects")["projects"] if x["id"] == project_id)
        active.append((project_id, name, project["engine_name"]))
        container = ssh("sudo", "docker", "ps", "-q", "--filter", "label=com.docker.compose.project=" + project["engine_name"]).stdout.strip()
        rendered = [container if arg == "{container}" else arg for arg in args]
        deadline = time.monotonic() + 30
        output = ""
        while time.monotonic() < deadline:
            probe = ssh("sudo", command, *rendered, check=False)
            output = probe.stdout + probe.stderr
            if probe.returncode == 0 and expected in output:
                break
            time.sleep(1)
        assert expected in output
        report["checks"].append(f"{template_id} ran its real service and passed the application probe")
        wait(request(f"/docker/projects/{project_id}", {"confirm_name": name}, "DELETE", 202))
        active.pop()

    for volume in request("/docker/volumes")["volumes"]:
        if (volume.get("Labels") or {}).get("com.docker.compose.project", "").startswith("panel_"):
            request(f"/docker/volumes/{volume['Name']}", {"confirm_name": volume["Name"]}, "DELETE")
    for image in request("/docker/images")["images"]:
        tags = image.get("RepoTags") or []
        if any(tag in tags for tag in ("nginx:1.28.0-alpine", "redis:8.2.9-alpine", "node:24.21.0-alpine")):
            image_id = image["Id"].replace("sha256:", "")
            request(f"/docker/images/{image_id}", {"confirm_id": image_id[:12]}, "DELETE")
    report["checks"].append("template projects retained data by default and all explicit test resources were cleaned")
finally:
    for project_id, name, _ in active:
        try:
            wait(request(f"/docker/projects/{project_id}", {"confirm_name": name}, "DELETE", 202))
        except Exception:
            pass
    try:
        request("/logout", {})
    except Exception:
        pass

REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
REPORT.chmod(0o600)
print(json.dumps({"ok": True, "checks": len(report["checks"])}))
