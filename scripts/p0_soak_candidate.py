"""Installed-candidate identity and state shared by the P0 soak commands."""

import hashlib
import json
import pathlib
import re
import subprocess


PROGRAMS = {"panel": "panel.service", "panel-executor": "panel-executor.service"}
ID = re.compile(r"[0-9a-f]{32}")
SHA256 = re.compile(r"[0-9a-f]{64}")
MYSQL_RELEASE = re.compile(r"mysql-[0-9]+\.[0-9]+\.[0-9]+")
ZONE = "Asia/Shanghai"
RETENTION = 10


def digest(path):
    sha = hashlib.sha256()
    with path.open("rb") as file:
        for block in iter(lambda: file.read(1024 * 1024), b""):
            sha.update(block)
    return sha.hexdigest()


def installed_identity():
    root = pathlib.Path("/opt/panel/current")
    release = root.resolve(strict=True)
    if release.parent != root.parent / "releases":
        raise ValueError("panel current does not select a managed release")
    boot_file = pathlib.Path("/proc/sys/kernel/random/boot_id")
    boot = boot_file.read_text().strip()
    programs, invocations = {}, {}
    for name, unit in PROGRAMS.items():
        command = ["systemctl", "show", unit, "-p", "ActiveState", "-p", "MainPID", "-p", "InvocationID"]

        def service():
            raw = subprocess.check_output(command, text=True, timeout=10)
            return dict(line.split("=", 1) for line in raw.splitlines())

        before = service()
        if before.get("ActiveState") != "active" or not ID.fullmatch(before.get("InvocationID", "")):
            raise ValueError(f"{unit} is not active")
        pid = int(before["MainPID"])
        if pid <= 1:
            raise ValueError(f"{unit} has no main process")
        exe = pathlib.Path(f"/proc/{pid}/exe")
        if exe.resolve(strict=True) != release / "bin" / name:
            raise ValueError(f"{unit} is outside the selected release")
        programs[name] = digest(exe)
        invocations[name] = before["InvocationID"]
        if service() != before:
            raise ValueError(f"{unit} changed during inspection")
    if root.resolve(strict=True) != release or boot_file.read_text().strip() != boot:
        raise ValueError("release or boot changed during inspection")
    return {"release": release.name, "boot": boot, "programs": programs, "invocations": invocations}


def read_state(path):
    if path.is_symlink():
        raise ValueError("soak state cannot be a symbolic link")
    with path.open("rb") as file:
        raw = file.read(65537)
    if len(raw) > 65536:
        raise ValueError("soak state exceeds 64 KiB")
    state = json.loads(raw)
    if not isinstance(state, dict) or type(state.get("format")) is not int or state["format"] != 1:
        raise ValueError("unknown soak state format")
    return state


def ready_plans(state):
    plans = state.get("plans")
    if not isinstance(plans, list) or len(plans) != 3 or any(
        not isinstance(plan, dict) or plan.get("phase") != "ready" or not ID.fullmatch(plan.get("id", ""))
        for plan in plans
    ):
        raise ValueError("all three backup plans must be confirmed")
    site, first, second = plans
    if [plan["spec"]["kind"] for plan in plans] != ["site_backup", "database_backup", "database_backup"]:
        raise ValueError("soak plans must contain one website and two MySQL plans")
    if len({plan["id"] for plan in plans}) != 3 or len({plan["spec"]["target_id"] for plan in plans}) != 3:
        raise ValueError("soak plans and targets must be distinct")
    releases = [plan["release"] for plan in (first, second)]
    if any(not MYSQL_RELEASE.fullmatch(release) for release in releases) or len(
        {release.rsplit(".", 1)[0] for release in releases}
    ) != 2 or first["instance"] == second["instance"]:
        raise ValueError("soak MySQL plans must use two distinct version series and instances")
    return site, first, second
