#!/usr/bin/env python3
"""Verify a constrained panel-managed Docker container across a full x86 VM reboot."""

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
REPORT = pathlib.Path(os.environ.get("PANEL_DOCKER_REBOOT_REPORT", ".local/m20-x86-docker-reboot-acceptance.json"))

tunnel = None
opener = None
csrf = ""
container_id = ""
image_id = ""
name = "panel-reboot-" + uuid.uuid4().hex[:8]
image = "alpine:3.22"
report = {"checks": []}


def lima(*args, check=True, timeout=180):
    env = {**os.environ, "LIMA_HOME": str(LIMA_HOME)}
    return subprocess.run([str(LIMA), *args], env=env, text=True, capture_output=True, check=check, timeout=timeout)


def start_tunnel():
    global tunnel
    tunnel = subprocess.Popen(
        ["ssh", "-F", str(SSH_CONFIG), "-o", "ExitOnForwardFailure=yes", "-N", "-L", "127.0.0.1:19129:127.0.0.1:19100", "lima-" + INSTANCE],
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


def wait_job(job, timeout=900):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        current = request("/docker/jobs/" + job["job_id"])
        if current["state"] == "succeeded":
            return current
        if current["state"] == "failed":
            raise RuntimeError(current.get("error", "Docker job failed"))
        time.sleep(1)
    raise RuntimeError("Docker job timeout")


def inspect_container():
    command = lima(
        "shell",
        INSTANCE,
        "sudo",
        "docker",
        "inspect",
        "--format",
        "{{json .}}",
        container_id,
    )
    return json.loads(command.stdout.strip().splitlines()[-1])


try:
    start_tunnel()
    login()
    wait_job(request("/docker/jobs", {"action": "pull", "image": image}, "POST", 202))
    selected = next(x for x in request("/docker/images")["images"] if image in (x.get("RepoTags") or []))
    image_id = selected["Id"].replace("sha256:", "")
    created = wait_job(
        request(
            "/docker/jobs",
            {
                "action": "create",
                "image": image,
                "name": name,
                "restart": "unless-stopped",
                "ports": [{"host_port": 18109, "container_port": 8080, "protocol": "tcp"}],
                "environment": [{"name": "PANEL_REBOOT_PROBE", "value": "true"}],
                "command": ["sh", "-c", "while true; do echo PANEL_REBOOT_OK; sleep 2; done"],
            },
            "POST",
            202,
        )
    )
    container_id = created["container_id"]
    before = inspect_container()
    assert before["State"]["Running"] is True
    assert before["HostConfig"]["Privileged"] is False and before["Mounts"] == []
    assert before["HostConfig"]["Binds"] in (None, [])
    assert before["HostConfig"]["RestartPolicy"]["Name"] == "unless-stopped"
    binding = before["HostConfig"]["PortBindings"]["8080/tcp"][0]
    assert binding == {"HostIp": "127.0.0.1", "HostPort": "18109"}
    report["checks"].append("pre-reboot inspect confirms no privilege, mounts or socket and a loopback-only port")

    request("/logout", {})
    stop_tunnel()
    lima("stop", INSTANCE, timeout=120)
    lima("start", "--tty=false", INSTANCE, timeout=180)
    start_tunnel()
    login()

    current = next(x for x in request("/docker/containers")["containers"] if x["Id"] == container_id)
    assert current["State"] == "running"
    port = next(x for x in current["Ports"] if x["PrivatePort"] == 8080)
    assert port["IP"] == "127.0.0.1" and port["PublicPort"] == 18109
    report["checks"].append("the same container restarted automatically after a complete x86 VM reboot")
    after = inspect_container()
    assert after["Id"] == before["Id"] and after["State"]["Running"] is True
    assert after["Mounts"] == [] and after["HostConfig"]["Privileged"] is False
    report["checks"].append("post-reboot Docker inspect retained the constrained container configuration")
    assert "PANEL_REBOOT_OK" in request(f"/docker/containers/{container_id}/logs")["logs"]
    report["checks"].append("bounded logs remained available after reboot")
    services = lima("shell", INSTANCE, "sudo", "systemctl", "is-active", "panel", "panel-executor", "nginx", "docker")
    assert services.stdout.split() == ["active", "active", "active", "active"]
    report["checks"].append("panel, executor, nginx and Docker all recovered as active services")

    request(f"/docker/containers/{container_id}/stop", {}, "POST")
    request(f"/docker/containers/{container_id}", {"confirm_id": container_id[:12]}, "DELETE")
    container_id = ""
    request(f"/docker/images/{image_id}", {"confirm_id": image_id[:12]}, "DELETE")
    image_id = ""
    report["checks"].append("post-reboot typed-ID cleanup removed the container and image")
    report["architecture"] = lima("shell", INSTANCE, "uname", "-m").stdout.strip().splitlines()[-1]
    report["release"] = lima("shell", INSTANCE, "sudo", "cat", "/etc/panel-release").stdout.strip().replace("\n", ",")
finally:
    try:
        if opener is not None and container_id:
            try:
                request(f"/docker/containers/{container_id}/stop", {}, "POST")
            except Exception:
                pass
            request(f"/docker/containers/{container_id}", {"confirm_id": container_id[:12]}, "DELETE")
        if opener is not None and image_id:
            request(f"/docker/images/{image_id}", {"confirm_id": image_id[:12]}, "DELETE")
    except Exception:
        pass
    stop_tunnel()

REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
REPORT.chmod(0o600)
print(json.dumps({"ok": True, "checks": len(report["checks"]), "architecture": report["architecture"]}))
