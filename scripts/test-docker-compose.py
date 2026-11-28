#!/usr/bin/env python3
"""Exercise constrained Compose projects, networks and volumes on x86 Linux."""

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
INSTANCE = os.environ.get("PANEL_VM", "panel-install-x86")
SSH_CONFIG = DEV / "lima" / INSTANCE / "ssh.config"
REPORT = pathlib.Path(os.environ.get("PANEL_COMPOSE_REPORT", ".local/m20-x86-compose-acceptance.json"))
credentials = json.loads(ACCESS.read_text())
cookies = http.cookiejar.CookieJar()
client = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(cookies))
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


def wait(job, expected="succeeded", timeout=1200):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        current = request("/docker/jobs/" + job["job_id"])
        if current["state"] in ("succeeded", "failed"):
            if current["state"] != expected:
                raise RuntimeError(f"job expected {expected}: {current}")
            return current
        time.sleep(1)
    raise RuntimeError("Compose job timeout")


def ssh(*args, input=None, check=True):
    return subprocess.run(
        ["ssh", "-F", str(SSH_CONFIG), "lima-" + INSTANCE, *args],
        input=input,
        text=True,
        capture_output=True,
        check=check,
        timeout=120,
    )


csrf = request("/login", {"username": credentials["username"], "password": credentials["password"]})["csrf"]
suffix = uuid.uuid4().hex[:8]
project_name = "compose-" + suffix
network_name = "panel-net-" + suffix
volume_name = "panel-vol-" + suffix
probe_name = "panel-ref-" + suffix
project_id = ""
image_id = ""
report = {"checks": []}

compose = """services:
  app:
    image: alpine:3.22
    command: ["sh", "-c", "while true; do echo PANEL_COMPOSE_OK; sleep 2; done"]
    restart: unless-stopped
    ports:
      - "127.0.0.1:18120:8080"
    volumes:
      - data:/data
    networks: [internal]
volumes:
  data: {}
networks:
  internal: {}
"""

try:
    templates = request("/docker/templates")["templates"]
    assert {"nginx-static", "redis-cache", "node-service", "wordpress-blog"} <= {x["id"] for x in templates}
    report["checks"].append("four versioned application templates are exposed through the authenticated API")

    invalid = [
        ("bad-bind-" + suffix, "services:\n  app:\n    image: alpine:3.22\n    volumes: [/etc:/host]\n", "命名卷"),
        ("bad-port-" + suffix, "services:\n  app:\n    image: alpine:3.22\n    ports: [\"0.0.0.0:18121:80\"]\n", "127.0.0.1"),
        ("bad-priv-" + suffix, "services:\n  app:\n    image: alpine:3.22\n    privileged: true\n", "特权"),
        ("bad-file-" + suffix, "services:\n  app:\n    image: alpine:3.22\n    env_file: /etc/shadow\n", "外部文件"),
    ]
    invalid_ids = []
    for name, source, expected_error in invalid:
        failed = wait(request("/docker/projects", {"name": name, "template_id": "", "host_port": 0, "compose": source}, "POST", 202), "failed")
        assert expected_error in failed.get("error", "")
        invalid_ids.append(failed["project_id"])
    disk = ssh("sudo", "find", "/etc/panel/compose", "-mindepth", "1", "-maxdepth", "1", "-type", "d", "-printf", "%f\n").stdout.split()
    assert not set(invalid_ids) & set(disk)
    report["checks"].append("bind mounts, public ports, privileged mode and external env files fail without committed projects")

    network = request("/docker/networks", {"name": network_name, "internal": True}, "POST", 201)
    assert len(network["Id"]) == 64
    volume = request("/docker/volumes", {"name": volume_name}, "POST", 201)
    assert volume["Name"] == volume_name
    bridge = next(x for x in request("/docker/networks")["networks"] if x["Name"] == "bridge")
    request(f"/docker/networks/{bridge['Id']}", {"confirm_name": "bridge"}, "DELETE", 409)
    report["checks"].append("managed network and local volume were created while the system bridge network was protected")

    created = wait(request("/docker/projects", {"name": project_name, "template_id": "", "host_port": 0, "compose": compose}, "POST", 202))
    project_id = created["project_id"]
    project = next(x for x in request("/docker/projects")["projects"] if x["id"] == project_id)
    assert project["state"] == "running" and project["services"] == 1 and project["running"] == 1
    engine = project["engine_name"]
    container_id = ssh("sudo", "docker", "ps", "-q", "--filter", "label=com.docker.compose.project=" + engine).stdout.strip()
    inspected = json.loads(ssh("sudo", "docker", "inspect", container_id).stdout)[0]
    assert inspected["HostConfig"]["Privileged"] is False
    assert inspected["Mounts"][0]["Type"] == "volume"
    named_volume = inspected["Mounts"][0]["Name"]
    assert inspected["Mounts"][0]["Destination"] == "/data"
    assert inspected["HostConfig"]["Binds"] in (None, [], [named_volume + ":/data:rw"])
    assert inspected["HostConfig"]["PortBindings"]["8080/tcp"][0] == {"HostIp": "127.0.0.1", "HostPort": "18120"}
    assert inspected["HostConfig"]["NetworkMode"] == engine + "_internal"
    modes = ssh("sudo", "stat", "--format=%a_%U:%G", f"/etc/panel/compose/{project_id}/compose.yaml", f"/etc/panel/compose/{project_id}/metadata.json").stdout.splitlines()
    assert modes == ["600_root:root", "600_root:root"]
    assert "PANEL_COMPOSE_OK" in request(f"/docker/projects/{project_id}/logs")["logs"]
    report["checks"].append("real Compose project uses a named volume, private bridge, loopback port and root-only source files")

    wait(request(f"/docker/projects/{project_id}/stop", {}, "POST", 202))
    assert next(x for x in request("/docker/projects")["projects"] if x["id"] == project_id)["state"] == "stopped"
    wait(request(f"/docker/projects/{project_id}/start", {}, "POST", 202))
    wait(request(f"/docker/projects/{project_id}/restart", {}, "POST", 202))
    wait(request(f"/docker/projects/{project_id}/update", {}, "POST", 202))
    report["checks"].append("Compose stop, start, restart and pull/redeploy completed through persistent jobs")

    image = next(x for x in request("/docker/images")["images"] if "alpine:3.22" in (x.get("RepoTags") or []))
    image_id = image["Id"].replace("sha256:", "")
    ssh("sudo", "docker", "create", "--name", probe_name, "-v", volume_name + ":/data", "alpine:3.22", "sleep", "600")
    request(f"/docker/volumes/{volume_name}", {"confirm_name": volume_name}, "DELETE", 409)
    ssh("sudo", "docker", "network", "connect", network_name, container_id)
    request(f"/docker/networks/{network['Id']}", {"confirm_name": network_name}, "DELETE", 409)
    ssh("sudo", "docker", "network", "disconnect", network_name, container_id)
    ssh("sudo", "docker", "rm", probe_name)
    report["checks"].append("Docker reference checks blocked deletion of an in-use managed volume and network")

    wrong = wait(request(f"/docker/projects/{project_id}", {"confirm_name": project_name + "-wrong"}, "DELETE", 202), "failed")
    assert "不匹配" in wrong.get("error", "")
    wait(request(f"/docker/projects/{project_id}", {"confirm_name": project_name}, "DELETE", 202))
    project_id = ""
    all_volumes = request("/docker/volumes")["volumes"]
    retained = next(x for x in all_volumes if (x.get("Labels") or {}).get("com.docker.compose.project") == engine)
    request(f"/docker/volumes/{retained['Name']}", {"confirm_name": retained["Name"]}, "DELETE")
    request(f"/docker/volumes/{volume_name}", {"confirm_name": volume_name}, "DELETE")
    request(f"/docker/networks/{network['Id']}", {"confirm_name": network_name}, "DELETE")
    request(f"/docker/images/{image_id}", {"confirm_id": image_id[:12]}, "DELETE")
    image_id = ""
    assert not request("/docker/projects")["projects"]
    report["checks"].append("typed project deletion retained data volume; the orphan volume, standalone resources and image were then explicitly removed")
finally:
    if project_id:
        try:
            wait(request(f"/docker/projects/{project_id}", {"confirm_name": project_name}, "DELETE", 202))
        except Exception:
            pass
    ssh("sudo", "docker", "rm", "-f", probe_name, check=False)
    try:
        current_networks = request("/docker/networks")["networks"]
        for item in current_networks:
            if item["Name"] == network_name:
                request(f"/docker/networks/{item['Id']}", {"confirm_name": network_name}, "DELETE")
        current_volumes = request("/docker/volumes")["volumes"]
        for item in current_volumes:
            if item["Name"] == volume_name or (item.get("Labels") or {}).get("com.docker.compose.project", "").startswith("panel_"):
                request(f"/docker/volumes/{item['Name']}", {"confirm_name": item["Name"]}, "DELETE")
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
