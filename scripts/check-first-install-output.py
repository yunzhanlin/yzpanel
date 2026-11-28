#!/usr/bin/env python3
"""Check the interactive installer transcript without revealing first-login secrets."""

import argparse
import json
import pathlib
import re


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("transcript", type=pathlib.Path)
    parser.add_argument("--first-login", type=pathlib.Path, default=pathlib.Path("/etc/panel/first-login.json"))
    args = parser.parse_args()

    output = args.transcript.read_text(errors="replace").replace("\r", "")
    credentials = json.loads(args.first_login.read_text())
    entry = credentials["entry"]
    assert re.fullmatch(r"[A-Za-z0-9]{10}", entry)
    assert f"Local panel: http://127.0.0.1:19100/{entry}/" in output
    assert f"  http://127.0.0.1:19110/{entry}/" in output
    assert re.search(r"SSH tunnel command: ssh -p [0-9]+ -N -L 127\.0\.0\.1:19110:127\.0\.0\.1:19100 SSH_USER@SERVER_IP", output)
    assert "First-login details (root only): sudo cat /etc/panel/first-login.json" in output
    assert credentials["password"] not in output
    print("interactive_install_output=ok local_entry=ok remote_entry=ok ssh_tunnel=ok password_not_echoed=ok")


if __name__ == "__main__":
    main()
