#!/usr/bin/env python3
"""Create the first administrator and save its one-time credentials for root."""

import json
import contextlib
import fcntl
import os
import pathlib
import re
import secrets
import sqlite3
import stat
import string
import sys
import uuid
import urllib.error
import urllib.request


DB = pathlib.Path("/var/lib/panel/panel.db")
TOKEN = pathlib.Path("/var/lib/panel/bootstrap-token")
OUTPUT = pathlib.Path("/etc/panel/first-login.json")
BASE = "http://127.0.0.1:19100"
ROOT = pathlib.Path("/")
OWNER_UID = 0


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def safe_parent(path):
    path.relative_to(ROOT)
    for parent in [ROOT, *reversed(path.parents), path]:
        if parent == ROOT or ROOT in parent.parents:
            info = parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != OWNER_UID or info.st_mode & 0o022:
                raise RuntimeError("unsafe first-login parent")


def private_file(fd):
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != OWNER_UID
            or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
            or info.st_size > 4096):
        raise RuntimeError("unsafe first-login private file")


@contextlib.contextmanager
def credential_lock():
    safe_parent(OUTPUT.parent)
    lock = OUTPUT.parent / ".first-login.lock"
    fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        private_file(fd)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def read_credentials(entry):
    # link() publishes without replacing another writer's file. A kill between
    # publication and temporary-name removal can leave precisely our own alias.
    # Recover only that root-private inode; arbitrary hard links remain conflicts.
    info = OUTPUT.lstat()
    if info.st_nlink == 2 and stat.S_ISREG(info.st_mode) and info.st_uid == OWNER_UID and stat.S_IMODE(info.st_mode) == 0o600:
        aliases = []
        for alias in OUTPUT.parent.iterdir():
            if re.fullmatch(r"\.first-login-[a-f0-9]{32}\.tmp", alias.name):
                other = alias.lstat()
                if (other.st_dev, other.st_ino) == (info.st_dev, info.st_ino):
                    aliases.append(alias)
        if len(aliases) == 1:
            aliases[0].unlink()
            sync_directory(OUTPUT.parent)
    fd = os.open(OUTPUT, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        private_file(fd)
        with os.fdopen(fd, "r", encoding="utf-8", closefd=False) as source:
            credentials = json.load(source)
    finally:
        os.close(fd)
    if (not isinstance(credentials, dict) or set(credentials) != {"username", "password", "entry"}
            or credentials["entry"] != entry
            or not isinstance(credentials["username"], str)
            or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{2,31}", credentials["username"])
            or not isinstance(credentials["password"], str)
            or not 12 <= len(credentials["password"].encode("utf-8")) <= 72):
        raise RuntimeError("stored first-login details do not match panel state")
    return credentials


def credentials_for(entry):
    if OUTPUT.exists() or OUTPUT.is_symlink():
        return read_credentials(entry)
    alphabet = string.ascii_letters + string.digits
    credentials = {"username": "yz_" + "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(8)), "password": "".join(secrets.choice(alphabet) for _ in range(28)), "entry": entry}
    # Never expose a partially written final record. The root-only lock serializes
    # helpers, and the complete, fsynced temporary file precedes atomic publication.
    temporary = OUTPUT.parent / (".first-login-" + uuid.uuid4().hex + ".tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as source:
            os.fchmod(source.fileno(), 0o600)
            json.dump(credentials, source, ensure_ascii=False)
            source.write("\n")
            source.flush()
            os.fsync(source.fileno())
        try:
            os.link(temporary, OUTPUT, follow_symlinks=False)
        except FileExistsError:
            return read_credentials(entry)
        temporary.unlink()
        sync_directory(OUTPUT.parent)
        return credentials
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def panel_state():
    # Opening read-only also prevents a missing/wrong database becoming a new
    # empty SQLite file during a failed or interrupted install.
    with sqlite3.connect(DB.as_uri() + "?mode=ro", uri=True) as db:
        usernames = [row[0] for row in db.execute("SELECT username FROM users")]
        entry = db.execute("SELECT http_entry FROM panel_access WHERE id=1").fetchone()[0]
    if not isinstance(entry, str) or not re.fullmatch(r"[A-Za-z0-9]{10}", entry):
        raise RuntimeError("installer did not generate a valid panel entry")
    return usernames, entry


def initialized_matches(credentials):
    usernames, entry = panel_state()
    return entry == credentials["entry"] and credentials["username"] in usernames


def print_login_guidance():
    # Shared by the real fresh-install controller and the legacy shell path.
    # CI receives no entry or credentials; the root-only record stays private.
    print("查看初始登录信息（仅 root 可读）：sudo cat /etc/panel/first-login.json")
    if not sys.stdout.isatty():
        return
    usernames, entry = panel_state()
    if not usernames:
        raise RuntimeError("first administrator is not initialized")
    connection = os.environ.get("SSH_CONNECTION", "").split()
    port = connection[3] if len(connection) == 4 else ""
    if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        port = "SSH_PORT"
    print("服务器本机入口：http://127.0.0.1:19100/")
    print("在自己的电脑执行 SSH 转发（替换 SSH_USER、SERVER_IP；SSH_PORT 为实际 SSH 端口）：")
    print("ssh -p " + port + " -N -L 127.0.0.1:19110:127.0.0.1:19100 SSH_USER@SERVER_IP")
    print("保持转发连接，然后在自己的电脑打开：http://127.0.0.1:19110/")
    print("安装生成的公网安全路径：/" + entry + "/；登录后可在面板设置中启用公网 HTTP 并填写 IP 与端口。")


def main():
    if os.geteuid() != OWNER_UID:
        raise RuntimeError("first administrator initialization requires root")
    with credential_lock():
        usernames, entry = panel_state()
        if usernames:
            # A successful POST can outlive the helper. Validate the durable
            # original record without reading a now-removed token or rotating it.
            credentials = read_credentials(entry)
            if credentials["username"] not in usernames:
                raise RuntimeError("stored first administrator is not initialized")
            return
        credentials = credentials_for(entry)
        token = TOKEN.read_text(encoding="ascii").strip()
        if not re.fullmatch(r"[a-f0-9]{64}", token):
            raise RuntimeError("invalid first administrator bootstrap token")
        initialize(credentials, token)


def initialize(credentials, token):
    request = urllib.request.Request(
        BASE + "/api/bootstrap",
        data=json.dumps({"username": credentials["username"], "password": credentials["password"], "token": token}).encode("utf-8"),
        headers={"Content-Type": "application/json", "Origin": BASE},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            if response.status != 201:
                raise RuntimeError("administrator initialization failed")
    except urllib.error.HTTPError as error:
        if error.code != 409 or not initialized_matches(credentials):
            raise RuntimeError("administrator initialization failed") from None
    if not initialized_matches(credentials):
        raise RuntimeError("administrator initialization was not committed")
    print("First-login credentials saved in /etc/panel/first-login.json (root only)")


if __name__ == "__main__":
    main()
