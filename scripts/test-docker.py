#!/usr/bin/env python3
"""Exercise Docker install inventory, image and container lifecycle on real Linux."""

import http.cookiejar
import json
import os
import pathlib
import time
import urllib.error
import urllib.request
import uuid


BASE = os.environ.get("PANEL_BASE", "http://127.0.0.1:19129")
ORIGIN = os.environ.get("PANEL_ORIGIN", "http://127.0.0.1:19100")
ACCESS = pathlib.Path(os.environ.get("PANEL_ACCESS_FILE", "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json"))
REPORT = pathlib.Path(os.environ.get("PANEL_DOCKER_REPORT", ".local/m20-x86-docker-acceptance.json"))
credentials = json.loads(ACCESS.read_text())
cookies = http.cookiejar.CookieJar()
client = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(cookies))
csrf = ""


def request(path, body=None, method=None, expected=200):
    raw = None if body is None else json.dumps(body).encode()
    if method is None:
        method = "GET" if body is None else "POST"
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


def wait(job, timeout=600):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        current = request("/docker/jobs/" + job["job_id"])
        if current["state"] in ("succeeded", "failed"):
            if current["state"] != "succeeded":
                raise RuntimeError(current.get("error", "Docker job failed"))
            return current
        time.sleep(1)
    raise RuntimeError("Docker job timeout")


csrf = request("/login", {"username": credentials["username"], "password": credentials["password"]})["csrf"]
report = {"checks": []}
name = "panel-acceptance-" + uuid.uuid4().hex[:8]
container_id = ""
image_id = ""
image = "alpine:3.22"
try:
    status = request("/docker")
    assert status["active"] and status["version"].startswith("26.1.5") and status["storage_driver"]
    runtimes = request("/runtimes")
    installed = next(x for x in runtimes["installed"] if x["id"] == "docker-debian-26.1.5")
    assert installed["status"] == "installed" and installed["architecture"] == "amd64"
    report["checks"].append("fixed Debian Docker and Compose packages are installed and daemon inventory is live")

    request("/docker/jobs", {"action": "pull", "image": "INVALID IMAGE"}, expected=400)
    request("/docker/jobs", {"action": "create", "image": image, "name": "bad/name", "restart": "no"}, expected=400)
    request("/docker/jobs", {"action": "create", "image": image, "name": "badport", "restart": "no", "ports": [{"host_port": 80, "container_port": 80, "protocol": "tcp"}]}, expected=400)
    report["checks"].append("invalid image, container name and privileged host port are rejected before Docker")

    wait(request("/docker/jobs", {"action": "pull", "image": image}, "POST", 202))
    images = request("/docker/images")["images"]
    selected = next(x for x in images if image in (x.get("RepoTags") or []))
    image_id = selected["Id"].replace("sha256:", "")
    assert len(image_id) == 64 and selected["Size"] > 0
    report["checks"].append("background pull produced a content-addressed alpine image")

    created = wait(
        request(
            "/docker/jobs",
            {
                "action": "create",
                "image": image,
                "name": name,
                "restart": "unless-stopped",
                "ports": [{"host_port": 18099, "container_port": 8080, "protocol": "tcp"}],
                "environment": [{"name": "PANEL_ACCEPTANCE", "value": "true"}],
                "command": ["sh", "-c", "while true; do echo PANEL_DOCKER_OK; sleep 2; done"],
            },
            "POST",
            202,
        )
    )
    container_id = created["container_id"]
    items = request("/docker/containers")["containers"]
    container = next(x for x in items if x["Id"] == container_id)
    assert container["State"] == "running"
    port = next(x for x in container["Ports"] if x["PrivatePort"] == 8080)
    assert port["IP"] == "127.0.0.1" and port["PublicPort"] == 18099
    logs = request(f"/docker/containers/{container_id}/logs")["logs"]
    assert "PANEL_DOCKER_OK" in logs
    report["checks"].append("managed container runs with loopback-only port mapping and readable bounded logs")

    request(f"/docker/images/{image_id}", {"confirm_id": image_id[:12]}, "DELETE", 409)
    request(f"/docker/containers/{container_id}/stop", {}, "POST")
    stopped = next(x for x in request("/docker/containers")["containers"] if x["Id"] == container_id)
    assert stopped["State"] != "running"
    request(f"/docker/containers/{container_id}/start", {}, "POST")
    request(f"/docker/containers/{container_id}/restart", {}, "POST")
    assert next(x for x in request("/docker/containers")["containers"] if x["Id"] == container_id)["State"] == "running"
    report["checks"].append("start, stop and restart operate on the exact container; referenced image deletion is blocked")

    request(f"/docker/containers/{container_id}/stop", {}, "POST")
    request(f"/docker/containers/{container_id}", {"confirm_id": container_id[:12]}, "DELETE")
    container_id = ""
    request(f"/docker/images/{image_id}", {"confirm_id": image_id[:12]}, "DELETE")
    image_id = ""
    assert not any((x.get("Names") or [""])[0].lstrip("/") == name for x in request("/docker/containers")["containers"])
    assert not any(image in (x.get("RepoTags") or []) for x in request("/docker/images")["images"])
    report["checks"].append("typed-ID deletion removed the stopped container and then its unreferenced image")
finally:
    try:
        if container_id:
            try:
                request(f"/docker/containers/{container_id}/stop", {}, "POST")
            except Exception:
                pass
            request(f"/docker/containers/{container_id}", {"confirm_id": container_id[:12]}, "DELETE")
        if image_id:
            request(f"/docker/images/{image_id}", {"confirm_id": image_id[:12]}, "DELETE")
    except Exception:
        pass
    try:
        request("/logout", {})
    except Exception:
        pass

REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
REPORT.chmod(0o600)
print(json.dumps({"ok": True, "checks": len(report["checks"])}))
