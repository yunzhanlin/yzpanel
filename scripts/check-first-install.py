#!/usr/bin/env python3
"""Exercise credentials and the generated HTTP path on a fresh local test VM.

Run as root only on an isolated Debian acceptance machine. Never prints secrets.
"""

import http.cookiejar
import json
import os
import pathlib
import re
import sqlite3
import stat
import urllib.error
import urllib.request


BASE = "http://127.0.0.1:19100"
LOGIN_FILE = pathlib.Path("/etc/panel/first-login.json")
DATABASE = pathlib.Path("/var/lib/panel/panel.db")


def request(opener, url, method="GET", payload=None, csrf=None):
    data = None if payload is None else json.dumps(payload).encode()
    headers = {"Origin": "/".join(url.split("/", 3)[:3])}
    if data is not None:
        headers["Content-Type"] = "application/json"
    if csrf:
        headers["X-CSRF-Token"] = csrf
    with opener.open(urllib.request.Request(url, data=data, headers=headers, method=method), timeout=10) as response:
        return response.status, response.read(), response.headers


def status(opener, url):
    try:
        return request(opener, url)[0]
    except urllib.error.HTTPError as error:
        return error.code


def main():
    if os.geteuid() != 0:
        raise SystemExit("root required")
    metadata = LOGIN_FILE.stat()
    assert metadata.st_uid == 0 and stat.S_IMODE(metadata.st_mode) == 0o600
    credentials = json.loads(LOGIN_FILE.read_text())
    entry = credentials["entry"]
    assert credentials["username"] == "admin"
    assert len(credentials["password"]) == 28
    assert re.fullmatch(r"[A-Za-z0-9]{10}", entry)
    with sqlite3.connect(DATABASE) as database:
        stored_entry, http_enabled, http_ip, http_port = database.execute(
            "SELECT http_entry,http_enabled,http_ip,http_port FROM panel_access WHERE id=1"
        ).fetchone()
        users = database.execute("SELECT count(*) FROM users").fetchone()[0]
    assert stored_entry == entry and users == 1
    assert not http_enabled or (http_ip, http_port) == ("127.0.0.1", 27727)
    assert not pathlib.Path("/var/lib/panel/bootstrap-token").exists()

    client = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    code, body, _ = request(
        client,
        BASE + "/api/login",
        "POST",
        {"username": credentials["username"], "password": credentials["password"]},
    )
    assert code == 200
    session = json.loads(body)
    assert session["username"] == "admin" and session["csrf"]
    code, body, _ = request(client, BASE + "/api/panel-access")
    assert code == 200
    config = json.loads(body)
    assert config["http_entry"] == entry

    if not config["http_enabled"]:
        config.update({"http_enabled": True, "http_ip": "127.0.0.1", "http_port": 27727})
        code, body, _ = request(client, BASE + "/api/panel-access", "PUT", config, session["csrf"])
        assert code == 200, body.decode(errors="replace")

    public = "http://127.0.0.1:27727"
    path = "/" + entry + "/"
    anonymous = urllib.request.build_opener(urllib.request.HTTPHandler())
    assert status(anonymous, public + "/") == 404
    assert status(anonymous, public + "/api/ready") == 404
    assert status(anonymous, public + "/assets/nonexistent.js") == 404
    assert status(anonymous, public + path) == 200
    assert status(anonymous, public + path + "api/ready") == 200
    print("fresh_install=ok credentials=root-0600 login=ok random_entry=ok prefixed_http=200 unprefixed_http=404")


if __name__ == "__main__":
    main()
