#!/usr/bin/env python3
"""Reset only the dedicated panel-store-apps-debian13 QA administrator."""

import json
import os
import pathlib
import secrets
import string
import subprocess


DEV = pathlib.Path("/Volumes/MacSSD/MacData/PanelDev")
LIMA = DEV / "tools/lima/bin/limactl"
INSTANCE = "panel-store-apps-debian13"
ACCESS = DEV / "private/store-apps-debian13-access.json"
ENV = {**os.environ, "LIMA_HOME": str(DEV / "lima")}


def vm(*args, input_text=None):
    return subprocess.run(
        [str(LIMA), "shell", "--workdir=/tmp", INSTANCE, *args],
        input=input_text,
        text=True,
        capture_output=True,
        check=True,
        env=ENV,
        timeout=60,
    )


def main():
    username = vm(
        "sudo",
        "python3",
        "-c",
        "import sqlite3; print(sqlite3.connect('/var/lib/panel/panel.db').execute('select username from users order by id limit 1').fetchone()[0])",
    ).stdout.strip()
    if not username or len(username) > 64:
        raise RuntimeError("QA administrator identity is invalid")
    alphabet = string.ascii_letters + string.digits + "-_."
    password = "".join(secrets.choice(alphabet) for _ in range(40))
    vm("sudo", "systemctl", "stop", "panel")
    try:
        vm(
            "sudo",
            "/opt/panel/current/bin/panel",
            "-data",
            "/var/lib/panel",
            "-recover-account",
            username,
            input_text=password + "\n",
        )
    finally:
        vm("sudo", "systemctl", "start", "panel")
    fd = os.open(ACCESS, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as handle:
        json.dump({"username": username, "password": password}, handle)
        handle.write("\n")
    print(f"reset dedicated QA access and wrote {ACCESS.name} with mode 0600")


if __name__ == "__main__":
    main()
