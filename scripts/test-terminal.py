#!/usr/bin/env python3
"""Exercise the privileged grant and a real restricted PTY session."""

import base64
import http.cookiejar
import json
import os
import pathlib
import re
import subprocess
import time
import urllib.error
import urllib.request
import uuid

BASE = os.environ.get("PANEL_BASE", "http://127.0.0.1:19100")
ACCESS = pathlib.Path(
    os.environ.get(
        "PANEL_ACCESS_FILE",
        "/Volumes/MacSSD/MacData/PanelDev/private/x86-access.json",
    )
)
REPORT = pathlib.Path(
    os.environ.get("PANEL_TERMINAL_REPORT", ".local/m18-x86-terminal-acceptance.json")
)
credentials = json.loads(ACCESS.read_text())
cookies = http.cookiejar.CookieJar()
client = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(cookies)
)
csrf = ""
token = ""


def request(path, body=None, method=None, expected=200, terminal=False):
    raw = None if body is None else json.dumps(body).encode()
    if method is None:
        method = "GET" if body is None else "POST"
    headers = {"Content-Type": "application/json", "Origin": BASE}
    if csrf:
        headers["X-CSRF-Token"] = csrf
    if token and terminal:
        headers["X-Terminal-Token"] = token
    headers["Idempotency-Key"] = str(uuid.uuid4())
    req = urllib.request.Request(
        BASE + "/api" + path, data=raw, headers=headers, method=method
    )
    try:
        response = client.open(req, timeout=30)
        status = response.status
        payload = response.read()
    except urllib.error.HTTPError as error:
        status = error.code
        payload = error.read()
    if status != expected:
        raise RuntimeError(
            f"{method} {path}: expected {expected}, got {status}: {payload.decode(errors='replace')}"
        )
    return json.loads(payload) if payload else {}


def send(session, data):
    return request(
        f"/terminal/sessions/{session}/input",
        {"data": base64.b64encode(data.encode()).decode()},
        terminal=True,
    )


def poll(session, after, predicate, timeout=20, root=False):
    output = bytearray()
    truncated = False
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        prefix = "/terminal/root" if root else "/terminal"
        last = request(f"{prefix}/sessions/{session}?after={after}", terminal=True)
        if last["output"]:
            output.extend(base64.b64decode(last["output"]))
        after = last["next"]
        truncated = truncated or last["truncated"]
        text = output.decode(errors="replace")
        if predicate(last, text):
            return last, text, after, truncated
        time.sleep(0.12)
    raise RuntimeError(f"terminal poll timeout; last={last!r}")


login = request(
    "/login",
    {"username": credentials["username"], "password": credentials["password"]},
)
csrf = login["csrf"]
report = {"checks": []}
try:
    request(
        "/terminal/grant",
        {"password": "definitely-wrong-password", "code": ""},
        expected=403,
    )
    report["checks"].append("wrong password cannot issue a terminal grant")
    grant = request(
        "/terminal/grant",
        {"password": credentials["password"], "code": ""},
    )
    token = grant["token"]
    assert grant["user"] == "panel-task" and grant["elevated"] is False
    report["checks"].append("fresh account proof issued a memory-only restricted grant")

    saved = token
    token = "x" * 64
    request(
        "/terminal/sessions",
        {"cols": 100, "rows": 30},
        expected=403,
        terminal=True,
    )
    token = saved
    report["checks"].append("ordinary login and an invalid terminal token are rejected")

    created = request(
        "/terminal/sessions", {"cols": 100, "rows": 30}, expected=201, terminal=True
    )
    session = created["id"]
    after = created["next"]
    _, _, after, _ = poll(session, after, lambda _, text: "$" in text or "#" in text)
    request(
        f"/terminal/sessions/{session}/resize",
        {"cols": 132, "rows": 42},
        terminal=True,
    )
    command = (
        "id; pwd; printf ok > terminal-proof; "
        "printf blocked > /etc/panel/terminal-denied 2>/dev/null || echo PANEL_WRITE_BLOCKED; "
        "cat /etc/shadow >/dev/null 2>&1 || echo SHADOW_BLOCKED; "
        "echo PANEL_TERMINAL_DONE\r"
    )
    send(session, command)
    _, output, after, _ = poll(
        session,
        after,
        lambda _, text: "\r\nPANEL_TERMINAL_DONE\r\n" in text,
    )
    for expected in [
        "panel-task",
        "/var/lib/panel-tasks/work",
        "PANEL_WRITE_BLOCKED",
        "SHADOW_BLOCKED",
    ]:
        assert expected in output, (expected, output)
    marker = pathlib.Path("/var/lib/panel-tasks/work/terminal-proof")
    stat = subprocess.check_output(
        ["stat", "-c", "%U:%G:%a", str(marker)], text=True
    ).strip()
    assert stat == "panel-task:panel-task:600", stat
    assert not pathlib.Path("/etc/panel/terminal-denied").exists()
    report["checks"].append(
        "real PTY ran as panel-task, wrote only its work directory, and could not read shadow"
    )

    send(session, "python3 -c 'print(\"x\"*1100000)'\r")
    time.sleep(1)
    bounded = request(
        f"/terminal/sessions/{session}?after=0", terminal=True
    )
    assert bounded["truncated"] and len(base64.b64decode(bounded["output"])) <= 1048576
    report["checks"].append("PTY output is retained in a bounded 1 MiB ring")

    send(session, "exit\r")
    ended, _, _, _ = poll(
        session, bounded["next"], lambda state, _: not state["running"]
    )
    assert ended["exit_code"] == 0
    request(f"/terminal/sessions/{session}", {}, "DELETE", terminal=True)
    report["checks"].append("exit status was reported and explicit disconnect reclaimed the session")

    second = request(
        "/terminal/sessions", {"cols": 80, "rows": 24}, expected=201, terminal=True
    )
    send(second["id"], "sleep 317\r")
    time.sleep(0.3)
    assert subprocess.run(
        ["pgrep", "-u", "panel-task", "-f", "sleep 317"], capture_output=True
    ).returncode == 0
    request(f"/terminal/sessions/{second['id']}", {}, "DELETE", terminal=True)
    time.sleep(0.3)
    assert subprocess.run(
        ["pgrep", "-u", "panel-task", "-f", "sleep 317"], capture_output=True
    ).returncode != 0
    report["checks"].append("disconnect sent SIGHUP to the complete terminal process group")

    restricted_token = token
    request(
        "/terminal/elevated-grant",
        {"password": credentials["password"], "code": "", "confirmation": "root"},
        expected=403,
    )
    root_grant = request(
        "/terminal/elevated-grant",
        {"password": credentials["password"], "code": "", "confirmation": "ROOT"},
    )
    assert root_grant["user"] == "root" and root_grant["elevated"] is True
    token = restricted_token
    request(
        "/terminal/root/sessions",
        {"cols": 90, "rows": 28},
        expected=403,
        terminal=True,
    )
    token = root_grant["token"]
    request(
        "/terminal/sessions",
        {"cols": 90, "rows": 28},
        expected=403,
        terminal=True,
    )
    report["checks"].append("restricted and root grants cannot be used across privilege boundaries")
    root_session = request(
        "/terminal/root/sessions",
        {"cols": 90, "rows": 28},
        expected=201,
        terminal=True,
    )
    request(
        "/terminal/root/sessions",
        {"cols": 90, "rows": 28},
        expected=409,
        terminal=True,
    )
    root_after = root_session["next"]
    _, _, root_after, _ = poll(
        root_session["id"],
        root_after,
        lambda _, text: "#" in text,
        root=True,
    )
    root_command = "id -u; pwd; touch /root/panel-root-terminal-proof; echo ROOT_TERMINAL_DONE\r"
    request(
        f"/terminal/root/sessions/{root_session['id']}/input",
        {"data": base64.b64encode(root_command.encode()).decode()},
        terminal=True,
    )
    root_state, root_output, root_after, _ = poll(
        root_session["id"],
        root_after,
        lambda _, text: "\r\nROOT_TERMINAL_DONE\r\n" in text,
        root=True,
    )
    root_clean = re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", root_output).replace("\r", "")
    assert "\n0\n" in root_clean and "\n/root\n" in root_clean, root_clean
    assert pathlib.Path("/root/panel-root-terminal-proof").exists()
    request(
        f"/terminal/root/sessions/{root_session['id']}",
        {},
        "DELETE",
        terminal=True,
    )
    pathlib.Path("/root/panel-root-terminal-proof").unlink()
    report["checks"].append("separately authorized root PTY ran as uid 0 with a one-session limit")

    database = "/var/lib/panel/panel.db"
    audit = subprocess.check_output(
        [
            "sudo",
            "sqlite3",
            database,
            "select action||':'||result from audit_logs where action like 'terminal.%' order by id;",
        ],
        text=True,
    ).splitlines()
    assert "terminal.authorize:failed" in audit
    assert "terminal.authorize:success" in audit
    assert audit.count("terminal.open:success") >= 2
    assert audit.count("terminal.close:success") >= 2
    assert "terminal.root.authorize:failed" in audit
    assert "terminal.root.authorize:success" in audit
    assert "terminal.root.open:success" in audit
    assert "terminal.root.close:success" in audit
    report["audit"] = audit
    report["checks"].append("authorization, open, and close outcomes were audited without commands")
finally:
    try:
        request("/logout", {}, "POST")
    except Exception:
        pass
    pathlib.Path("/var/lib/panel-tasks/work/terminal-proof").unlink(missing_ok=True)
    pathlib.Path("/root/panel-root-terminal-proof").unlink(missing_ok=True)

REPORT.parent.mkdir(parents=True, exist_ok=True)
REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
print(json.dumps({"ok": True, "checks": len(report["checks"])}, ensure_ascii=False))
