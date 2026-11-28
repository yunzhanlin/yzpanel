#!/usr/bin/python3
"""Install only the panel update command and its pinned public trust key."""
import argparse
import hashlib
import os
import pathlib
import stat

PUBLIC_KEY_SHA256 = "020caff21d9d7af7d4f14539b0a858fced9ce57087aa3dfc73ac49e882dda78f"
COMMAND_BYTES = b'#!/bin/sh\n# managed by yzpanel\nexec /usr/bin/python3 /opt/panel/current/updater/github-update.py "$@"\n'

TOOLBOX_COMMAND_BYTES = b'#!/bin/sh\n# managed by yzpanel toolbox\nexec /usr/bin/python3 -I /opt/panel/current/updater/yz.py "$@"\n'


def install(root, source):
    root = root.resolve(strict=True)
    key_source = source / "updater/release-signing.pub"
    if hashlib.sha256(key_source.read_bytes()).hexdigest() != PUBLIC_KEY_SHA256:
        raise ValueError("release public key does not match the fixed identity")

    def target(path):
        return root / path.lstrip("/")

    def directory(path, mode):
        for parent in reversed([path, *path.parents]):
            if parent == root or root not in parent.parents:
                continue
            if not parent.exists() and not parent.is_symlink():
                parent.mkdir(mode=mode if parent == path else 0o755)
            s = parent.lstat()
            if not stat.S_ISDIR(s.st_mode) or s.st_uid != os.geteuid() or s.st_mode & 0o022:
                raise ValueError("unsafe panel updater ancestor")

    key = target("/etc/panel/release-signing.pub")
    directory(key.parent, 0o750)
    if key.exists() or key.is_symlink():
        s = key.lstat()
        if not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid() or s.st_mode & 0o022 or key.read_bytes() != key_source.read_bytes():
            raise ValueError("existing release trust key cannot be silently replaced")
    else:
        fd = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        with os.fdopen(fd, "wb") as out:
            out.write(key_source.read_bytes())
            out.flush()
            os.fsync(out.fileno())
    commands = {'/usr/local/sbin/yzpanel-update': COMMAND_BYTES}
    if (source/'updater/yz.py').is_file():
        commands['/usr/local/sbin/yz'] = TOOLBOX_COMMAND_BYTES
    for name, content in commands.items():
        command = target(name)
        directory(command.parent, 0o755)
        if command.exists() or command.is_symlink():
            s=command.lstat()
            if not stat.S_ISREG(s.st_mode) or s.st_uid != os.geteuid() or s.st_mode & 0o022 or command.read_bytes() != content:
                raise ValueError('existing non-panel command cannot be replaced')
        else:
            fd=os.open(command, os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW, 0o755)
            with os.fdopen(fd,'wb') as out:
                out.write(content);out.flush();os.fsync(out.fileno())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path("/"))
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.exit(1, "root required\n")
    install(args.root, pathlib.Path(__file__).resolve().parent)


if __name__ == "__main__":
    main()
