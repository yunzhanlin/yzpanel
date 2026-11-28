#!/usr/bin/env python3
"""Verify a managed Compose project and named data survive a complete x86 reboot."""

import http.cookiejar
import json
import os
import pathlib
import subprocess
import time
import urllib.error
import urllib.request
import uuid


DEV = pathlib.Path(os.environ.get("PANEL_DEV_HOME", "/Volumes/MacSSD/MacData/PanelDev"))
INSTANCE = os.environ.get("PANEL_VM", "panel-install-x86")
LIMA = DEV / "tools/lima/bin/limactl"
LIMA_HOME = DEV / "lima"
SSH_CONFIG = LIMA_HOME / INSTANCE / "ssh.config"
BASE = os.environ.get("PANEL_BASE", "http://127.0.0.1:19129")
ORIGIN = os.environ.get("PANEL_ORIGIN", "http://127.0.0.1:19100")
ACCESS = pathlib.Path(os.environ.get("PANEL_ACCESS_FILE", DEV / "private/x86-access.json"))
REPORT = pathlib.Path(os.environ.get("PANEL_COMPOSE_REBOOT_REPORT", ".local/m20-x86-compose-reboot-acceptance.json"))

tunnel = None
opener = None
csrf = ""
project_id = ""
project_name = "compose-reboot-" + uuid.uuid4().hex[:8]
engine = ""
image_id = ""
report = {"checks": []}


def lima(*args, check=True, timeout=180):
    env = {**os.environ, "LIMA_HOME": str(LIMA_HOME)}
    return subprocess.run([str(LIMA), *args], env=env, text=True, capture_output=True, check=check, timeout=timeout)


def start_tunnel():
    global tunnel
    tunnel = subprocess.Popen(
        ["ssh", "-F", str(SSH_CONFIG), "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ExitOnForwardFailure=yes", "-N", "-L", "127.0.0.1:19129:127.0.0.1:19100", "lima-" + INSTANCE],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if tunnel.poll() is not None:
            raise RuntimeError("SSH tunnel failed: " + (tunnel.stderr.read() if tunnel.stderr else ""))
        try:
            with urllib.request.urlopen(BASE + "/api/ready", timeout=1) as response:
                if response.status == 200:
                    return
        except Exception:
            time.sleep(0.3)
    raise RuntimeError("SSH tunnel did not become ready")


def stop_tunnel():
    global tunnel
    if tunnel is not None and tunnel.poll() is None:
        tunnel.terminate()
        try:
            tunnel.wait(timeout=5)
        except subprocess.TimeoutExpired:
            tunnel.kill()
    tunnel = None


def login():
    global opener, csrf
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    csrf = ""
    access = json.loads(ACCESS.read_text())
    csrf = request("/login", {"username": access["username"], "password": access["password"]})["csrf"]


def request(path, body=None, method=None, expected=200):
    raw = None if body is None else json.dumps(body).encode()
    method = method or ("GET" if body is None else "POST")
    headers = {"Content-Type": "application/json", "Origin": ORIGIN, "Idempotency-Key": str(uuid.uuid4())}
    if csrf:
        headers["X-CSRF-Token"] = csrf
    req = urllib.request.Request(BASE + "/api" + path, data=raw, method=method, headers=headers)
    try:
        with opener.open(req, timeout=45) as response:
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
            raise RuntimeError(current.get("error", "Compose job failed"))
        time.sleep(1)
    raise RuntimeError("Compose job timeout")


def vm(*args, check=True):
    return lima("shell", INSTANCE, *args, check=check)


compose = """services:
  app:
    image: alpine:3.22
    command: ["sh", "-c", "echo COMPOSE_REBOOT_DATA >/data/marker; while true; do echo PANEL_COMPOSE_REBOOT_OK; sleep 2; done"]
    restart: unless-stopped
    ports:
      - "127.0.0.1:18130:8080"
    volumes:
      - data:/data
volumes:
  data: {}
"""

try:
    start_tunnel()
    login()
    created = wait(request("/docker/projects", {"name": project_name, "template_id": "", "host_port": 0, "compose": compose}, "POST", 202))
    project_id = created["project_id"]
    project = next(x for x in request("/docker/projects")["projects"] if x["id"] == project_id)
    engine = project["engine_name"]
    before_id = vm("sudo", "docker", "ps", "-q", "--filter", "label=com.docker.compose.project=" + engine).stdout.strip().splitlines()[-1]
    image = next(x for x in request("/docker/images")["images"] if "alpine:3.22" in (x.get("RepoTags") or []))
    image_id = image["Id"].replace("sha256:", "")
    assert project["state"] == "running" and "PANEL_COMPOSE_REBOOT_OK" in request(f"/docker/projects/{project_id}/logs")["logs"]
    report["checks"].append("Compose project, container, log stream and named-volume marker existed before reboot")
    request("/logout", {})
    stop_tunnel()

    lima("stop", INSTANCE, timeout=120)
    lima("start", "--tty=false", INSTANCE, timeout=180)
    start_tunnel()
    login()
    project = next(x for x in request("/docker/projects")["projects"] if x["id"] == project_id)
    assert project["state"] == "running" and project["running"] == 1
    after_id = vm("sudo", "docker", "ps", "-q", "--filter", "label=com.docker.compose.project=" + engine).stdout.strip().splitlines()[-1]
    assert after_id == before_id
    report["checks"].append("the same Compose container ID restarted automatically after a complete VM reboot")
    marker = vm("sudo", "docker", "exec", after_id, "cat", "/data/marker").stdout.strip().splitlines()[-1]
    assert marker == "COMPOSE_REBOOT_DATA"
    assert "PANEL_COMPOSE_REBOOT_OK" in request(f"/docker/projects/{project_id}/logs")["logs"]
    report["checks"].append("named-volume data and bounded Compose logs remained intact after reboot")
    services = vm("sudo", "systemctl", "is-active", "panel", "panel-executor", "nginx", "docker").stdout.split()
    assert services == ["active", "active", "active", "active"]
    report["checks"].append("panel, executor, nginx and Docker recovered as active services")
    wait(request(f"/docker/projects/{project_id}", {"confirm_name": project_name}, "DELETE", 202))
    project_id = ""
    retained = next(x for x in request("/docker/volumes")["volumes"] if (x.get("Labels") or {}).get("com.docker.compose.project") == engine)
    request(f"/docker/volumes/{retained['Name']}", {"confirm_name": retained["Name"]}, "DELETE")
    request(f"/docker/images/{image_id}", {"confirm_id": image_id[:12]}, "DELETE")
    image_id = ""
    report["checks"].append("post-reboot project deletion retained data until the orphan volume was explicitly confirmed and removed")
    report["architecture"] = vm("uname", "-m").stdout.strip().splitlines()[-1]
    report["release"] = vm("sudo", "cat", "/etc/panel-release").stdout.strip().replace("\n", ",")
finally:
    try:
        if opener is not None and project_id:
            wait(request(f"/docker/projects/{project_id}", {"confirm_name": project_name}, "DELETE", 202))
        if opener is not None:
            for item in request("/docker/volumes")["volumes"]:
                if (item.get("Labels") or {}).get("com.docker.compose.project") == engine:
                    request(f"/docker/volumes/{item['Name']}", {"confirm_name": item["Name"]}, "DELETE")
            if image_id:
                request(f"/docker/images/{image_id}", {"confirm_id": image_id[:12]}, "DELETE")
    except Exception:
        pass
    stop_tunnel()

REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
REPORT.chmod(0o600)
print(json.dumps({"ok": True, "checks": len(report["checks"]), "architecture": report["architecture"]}))
