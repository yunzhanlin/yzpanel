#!/usr/bin/env python3
"""Real Linux acceptance for per-site, chrooted SFTP accounts."""

import json
import os
import pathlib
import shlex
import time
import uuid

from panel_client import PanelClient


REPORT = pathlib.Path(os.environ.get("PANEL_SFTP_REPORT", ".local/m19-x86-sftp-acceptance.json"))
p = PanelClient()
report = {"checks": []}
account = None
passwords: list[str] = []
remote_name = "sftp-proof-" + uuid.uuid4().hex[:10] + ".txt"
local_source = "/tmp/" + remote_name
local_copy = local_source + ".download"
guest_secret_root = "/tmp/panel-sftp-test-" + uuid.uuid4().hex


def api(path, body=None, method=None, expected=200):
    import urllib.error
    import urllib.request

    raw = None if body is None else json.dumps(body).encode()
    if method is None:
        method = "GET" if body is None else "POST"
    headers = {
        "Content-Type": "application/json",
        "Origin": p.origin,
        "X-CSRF-Token": p.csrf,
        "Idempotency-Key": str(uuid.uuid4()),
    }
    request = urllib.request.Request(
        p.base + "/api" + path, data=raw, headers=headers, method=method
    )
    try:
        response = p.http.open(request, timeout=40)
        status, payload = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, payload = error.code, error.read()
    if status != expected:
        raise RuntimeError(
            f"{method} {path}: expected {expected}, got {status}: {payload.decode(errors='replace')}"
        )
    return json.loads(payload) if payload else {}


def vm(*args, input=None, check=True):
    return p.vm(*args, input=input, check=check)


def install_guest_secret(password):
    script = f"""set -eu
install -d -m 700 {shlex.quote(guest_secret_root)}
cat > {shlex.quote(guest_secret_root + '/password')}
chmod 600 {shlex.quote(guest_secret_root + '/password')}
cat > {shlex.quote(guest_secret_root + '/askpass')} <<'EOF'
#!/bin/sh
cat "$PANEL_SFTP_PASSWORD_FILE"
EOF
chmod 700 {shlex.quote(guest_secret_root + '/askpass')}
"""
    vm("bash", "-c", script, input=password, check=True)


def sftp(username, password, commands, expect=True):
    install_guest_secret(password)
    env = (
        f"PANEL_SFTP_PASSWORD_FILE={shlex.quote(guest_secret_root + '/password')} "
        f"SSH_ASKPASS={shlex.quote(guest_secret_root + '/askpass')} "
        "SSH_ASKPASS_REQUIRE=force DISPLAY=panel "
    )
    command = (
        "set -o pipefail; "
        + env
        + "/usr/bin/sftp -q -oBatchMode=no -oPreferredAuthentications=password "
        + "-oPubkeyAuthentication=no -oStrictHostKeyChecking=no "
        + "-oUserKnownHostsFile=/dev/null -P 22 "
        + shlex.quote(username + "@127.0.0.1")
    )
    result = vm("bash", "-c", command, input=commands, check=False)
    if expect and result.returncode != 0:
        raise RuntimeError("SFTP command failed: " + result.stderr[-1200:])
    if expect is False and result.returncode == 0:
        raise RuntimeError("SFTP command unexpectedly succeeded")
    return result


def shell_login(username, password):
    install_guest_secret(password)
    env = (
        f"PANEL_SFTP_PASSWORD_FILE={shlex.quote(guest_secret_root + '/password')} "
        f"SSH_ASKPASS={shlex.quote(guest_secret_root + '/askpass')} "
        "SSH_ASKPASS_REQUIRE=force DISPLAY=panel "
    )
    command = (
        env
        + "/usr/bin/ssh -oBatchMode=no -oPreferredAuthentications=password "
        + "-oPubkeyAuthentication=no -oStrictHostKeyChecking=no "
        + "-oUserKnownHostsFile=/dev/null "
        + shlex.quote(username + "@127.0.0.1")
        + " id"
    )
    return vm("bash", "-c", command, check=False)


try:
    sites = [s for s in p.api("/sites") if s["status"] == "running"]
    if not sites:
        raise RuntimeError("没有可用于 SFTP 验收的运行中网站")
    site = sites[0]
    created = api("/sftp", {"site_id": site["id"]}, "POST", 201)
    account, password = created["account"], created["password"]
    passwords.append(password)
    assert account["site_id"] == site["id"] and account["status"] == "enabled"
    assert password not in json.dumps(api("/sftp"), ensure_ascii=False)
    report["checks"].append("account created for one managed site; password returned once and not listed")

    content = "panel-sftp-real-transfer-" + uuid.uuid4().hex
    vm("bash", "-c", f"umask 077; cat > {shlex.quote(local_source)}", input=content)
    sftp(
        account["username"],
        password,
        f"put {local_source} {remote_name}\nget {remote_name} {local_copy}\nbye\n",
    )
    downloaded = vm("cat", local_copy).stdout
    actual = vm(
        "sudo",
        "cat",
        f"/srv/panel/sites/{site['id']}/public/{remote_name}",
    ).stdout
    assert downloaded == content and actual == content
    report["checks"].append("real OpenSSH SFTP uploaded and downloaded the managed site's public file")

    sftp(account["username"], password, "get /etc/passwd /tmp/escaped\n", expect=None)
    assert vm("test", "!", "-e", "/tmp/escaped", check=False).returncode == 0
    shell = shell_login(account["username"], password)
    assert shell.returncode != 0
    report["checks"].append("chroot blocked /etc and forced internal-sftp refused an SSH shell")

    inspect = vm(
        "sudo",
        "bash",
        "-c",
        " && ".join(
            [
                "/usr/sbin/sshd -t",
                f"test \"$(stat -c '%U:%G:%a' {shlex.quote('/srv/panel/sftp/' + account['username'])})\" = root:root:755",
                f"mountpoint -q {shlex.quote('/srv/panel/sftp/' + account['username'] + '/site')}",
                f"getfacl -cp {shlex.quote('/srv/panel/sites/' + site['id'] + '/public')} | grep -Fqx 'user:{account['username']}:rwx'",
                f"getent passwd {shlex.quote(account['username'])} | grep -Fq ':/site:/usr/sbin/nologin'",
            ]
        ),
        check=False,
    )
    assert inspect.returncode == 0, inspect.stderr + inspect.stdout
    report["checks"].append("root-owned chroot, bind mount, per-user ACL, nologin shell and sshd config validated")

    rotated = api(f"/sftp/{account['id']}/password", {}, "POST", 200)
    new_password = rotated["password"]
    passwords.append(new_password)
    sftp(account["username"], password, "ls\n", expect=False)
    sftp(account["username"], new_password, "ls\nbye\n")
    report["checks"].append("password rotation invalidated the old password and accepted the new one")

    api(f"/sftp/{account['id']}/status", {"enabled": False}, "PUT", 200)
    sftp(account["username"], new_password, "ls\n", expect=False)
    api(f"/sftp/{account['id']}/status", {"enabled": True}, "PUT", 200)
    sftp(account["username"], new_password, f"rm {remote_name}\nbye\n")
    report["checks"].append("disable rejected login; enable restored login without changing credentials")

    api(
        f"/sftp/{account['id']}",
        {"confirm_username": account["username"]},
        "DELETE",
        200,
    )
    sftp(account["username"], new_password, "ls\n", expect=False)
    gone = vm(
        "sudo",
        "bash",
        "-c",
        f"! getent passwd {shlex.quote(account['username'])} && "
        f"test ! -e {shlex.quote('/var/lib/panel-executor/sftp-users/' + account['username'] + '.json')} && "
        f"test ! -e {shlex.quote('/srv/panel/sftp/' + account['username'])}",
        check=False,
    )
    assert gone.returncode == 0, gone.stderr + gone.stdout
    assert not api("/sftp")["accounts"] or all(
        item["id"] != account["id"] for item in api("/sftp")["accounts"]
    )
    report["checks"].append("confirmed deletion removed login, manifest, chroot and panel record")

    audit = vm(
        "sudo",
        "python3",
        "-c",
        "import json,sqlite3,sys; p=json.loads(sys.stdin.read()); "
        "db=sqlite3.connect('/var/lib/panel/panel.db'); "
        "n=db.execute(\"select count(*) from audit_logs where action like 'sftp.%'\").fetchone()[0]; "
        "raw=open('/var/lib/panel/panel.db','rb').read(); "
        "assert n>=6 and all(x.encode() not in raw for x in p); print(n)",
        input=json.dumps(passwords),
        check=False,
    )
    assert audit.returncode == 0, audit.stderr + audit.stdout
    report["checks"].append("all lifecycle changes were audited while passwords stayed out of SQLite")
    report["architecture"] = vm("uname", "-m").stdout.strip()
    report["release"] = vm("sudo", "cat", "/etc/panel-release").stdout.strip().replace("\n", ",")
finally:
    if account is not None:
        try:
            existing = api("/sftp").get("accounts", [])
            if any(item["id"] == account["id"] for item in existing):
                api(
                    f"/sftp/{account['id']}",
                    {"confirm_username": account["username"]},
                    "DELETE",
                    200,
                )
        except Exception:
            pass
    vm("rm", "-rf", guest_secret_root, local_source, local_copy, check=False)
    p.close()

REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
REPORT.chmod(0o600)
print(json.dumps({"ok": True, "checks": len(report["checks"]), "architecture": report["architecture"]}))
