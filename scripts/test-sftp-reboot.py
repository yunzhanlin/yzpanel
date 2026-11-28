#!/usr/bin/env python3
"""Verify an SFTP account and bind mount survive a complete x86 VM reboot."""

import json
import os
import pathlib
import shlex
import subprocess
import time
import urllib.request
import urllib.error
import uuid

from panel_client import PanelClient


DEV = pathlib.Path(os.environ.get("PANEL_DEV_HOME", "/Volumes/MacSSD/MacData/PanelDev"))
INSTANCE = os.environ.get("PANEL_VM", "panel-install-x86")
LIMA = DEV / "tools/lima/bin/limactl"
LIMA_HOME = DEV / "lima"
SSH_CONFIG = LIMA_HOME / INSTANCE / "ssh.config"
BASE = os.environ.get("PANEL_BASE", "http://127.0.0.1:19129")
REPORT = pathlib.Path(os.environ.get("PANEL_SFTP_REBOOT_REPORT", ".local/m19-x86-sftp-reboot-acceptance.json"))
secret_dir = "/tmp/panel-sftp-reboot-" + uuid.uuid4().hex
account = None
password = ""
p = None
tunnel = None
report = {"checks": []}


def lima(*args, check=True, timeout=120):
    env = {**os.environ, "LIMA_HOME": str(LIMA_HOME)}
    return subprocess.run([str(LIMA), *args], env=env, text=True, capture_output=True, check=check, timeout=timeout)


def start_tunnel():
    global tunnel
    tunnel = subprocess.Popen(
        [
            "ssh",
            "-F",
            str(SSH_CONFIG),
            "-o",
            "ExitOnForwardFailure=yes",
            "-N",
            "-L",
            "127.0.0.1:19129:127.0.0.1:19100",
            "lima-" + INSTANCE,
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        if tunnel.poll() is not None:
            raise RuntimeError("SSH tunnel failed: " + (tunnel.stderr.read() if tunnel.stderr else ""))
        try:
            with urllib.request.urlopen(BASE + "/api/ready", timeout=1) as response:
                if response.status == 200:
                    return
        except Exception:
            time.sleep(0.25)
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


def api(path, body=None):
    return p.api(path, body)


def delete_account(item):
    raw = json.dumps({"confirm_username": item["username"]}).encode()
    request = urllib.request.Request(
        p.base + "/api/sftp/" + item["id"],
        data=raw,
        method="DELETE",
        headers={
            "Content-Type": "application/json",
            "Origin": p.origin,
            "X-CSRF-Token": p.csrf,
            "Idempotency-Key": str(uuid.uuid4()),
        },
    )
    try:
        with p.http.open(request, timeout=40) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        raise RuntimeError(
            f"DELETE SFTP account: HTTP {error.code}: {error.read().decode()}"
        ) from None


def sftp_login(username, secret):
    setup = f"""set -eu
install -d -m 700 {shlex.quote(secret_dir)}
cat > {shlex.quote(secret_dir + '/password')}
chmod 600 {shlex.quote(secret_dir + '/password')}
cat > {shlex.quote(secret_dir + '/askpass')} <<'EOF'
#!/bin/sh
cat "$PANEL_SFTP_PASSWORD_FILE"
EOF
chmod 700 {shlex.quote(secret_dir + '/askpass')}
"""
    p.vm("bash", "-c", setup, input=secret)
    command = (
        f"PANEL_SFTP_PASSWORD_FILE={shlex.quote(secret_dir + '/password')} "
        f"SSH_ASKPASS={shlex.quote(secret_dir + '/askpass')} "
        "SSH_ASKPASS_REQUIRE=force DISPLAY=panel "
        "/usr/bin/sftp -q -oBatchMode=no -oPreferredAuthentications=password "
        "-oPubkeyAuthentication=no -oStrictHostKeyChecking=no "
        "-oUserKnownHostsFile=/dev/null -P 22 "
        + shlex.quote(username + "@127.0.0.1")
    )
    result = p.vm("bash", "-c", command, input="ls\nbye\n", check=False)
    if result.returncode != 0:
        raise RuntimeError("SFTP login after reboot failed: " + result.stderr[-1200:])


try:
    start_tunnel()
    p = PanelClient()
    site = next(s for s in api("/sites") if s["status"] == "running")
    created = api("/sftp", {"site_id": site["id"]})
    account, password = created["account"], created["password"]
    sftp_login(account["username"], password)
    report["checks"].append("account authenticated before reboot")
    p.close()
    p = None
    stop_tunnel()

    lima("stop", INSTANCE, timeout=90)
    lima("start", "--tty=false", INSTANCE, timeout=120)
    start_tunnel()
    p = PanelClient()
    current = next(x for x in api("/sftp")["accounts"] if x["id"] == account["id"])
    assert current["status"] == "enabled" and current["username"] == account["username"]
    report["checks"].append("panel database retained the enabled account across reboot")
    sftp_login(account["username"], password)
    report["checks"].append("the same credential authenticated after a complete VM reboot")
    system = p.vm(
        "sudo",
        "bash",
        "-c",
        f"systemctl is-active --quiet panel panel-executor nginx ssh && "
        f"mountpoint -q {shlex.quote('/srv/panel/sftp/' + account['username'] + '/site')} && "
        "/usr/sbin/sshd -t",
        check=False,
    )
    assert system.returncode == 0, system.stderr + system.stdout
    report["checks"].append("panel services, sshd validation and the SFTP bind mount recovered after reboot")
    delete_account(account)
    assert all(x["id"] != account["id"] for x in api("/sftp")["accounts"])
    report["checks"].append("post-reboot account deletion completed and removed the panel record")
    report["architecture"] = p.vm("uname", "-m").stdout.strip()
    report["release"] = p.vm("sudo", "cat", "/etc/panel-release").stdout.strip().replace("\n", ",")
finally:
    if p is not None:
        if account is not None:
            try:
                if any(x["id"] == account["id"] for x in api("/sftp")["accounts"]):
                    delete_account(account)
            except Exception:
                pass
        p.vm("rm", "-rf", secret_dir, check=False)
        try:
            p.close()
        except Exception:
            pass
    stop_tunnel()

REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
REPORT.chmod(0o600)
print(json.dumps({"ok": True, "checks": len(report["checks"]), "architecture": report["architecture"]}))
