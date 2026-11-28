#!/usr/bin/env python3
"""Read-only installer gate: retain any unfinished recovery and foreign path."""
import argparse
import os
import pathlib
import stat
import json
import re


def check(root):
    root = pathlib.Path(root)
    if not root.is_absolute() or str(root) != os.path.normpath(str(root)):
        raise ValueError("target root must be an absolute normalized path")
    current = pathlib.Path(root.anchor)
    parts = (*root.parts[1:], "var", "lib", "panel-executor", "recovery-active")
    root_index = len(root.parts) - 2
    for index, component in enumerate(parts):
        current /= component
        try:
            info = current.lstat()
        except FileNotFoundError:
            if index == len(parts) - 1:
                check_journals(root)
            return
        if index == len(parts) - 1:
            raise ValueError("unfinished recovery marker exists; resume its original task before installing")
        # --root may be an explicit private installation fixture below /tmp.
        # Never follow any ancestor link, but require trusted ownership/modes
        # from the supplied target root onward, rather than rejecting /tmp.
        if not stat.S_ISDIR(info.st_mode) or index >= root_index and (info.st_uid != 0 or info.st_mode & 0o022):
            raise ValueError("recovery path is linked, foreign or writable; retained")


def check_journals(root):
    base = root / "var/lib/panel-executor/recovery-runs"
    try:
        info = base.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("recovery journal root is foreign; retained")
    entries = list(base.iterdir())
    if len(entries) > 1001:
        raise ValueError("recovery journal inspection bound exceeded")
    for work in entries:
        info = work.lstat()
        if work.name == "execution.lock":
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600:
                raise ValueError("foreign recovery execution lock; retained")
            continue
        if not re.fullmatch(r"[a-f0-9]{32}", work.name) or not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("foreign recovery workspace; retained")
        journal = work / "journal.json"
        try:
            info = journal.lstat()
        except FileNotFoundError:
            if list(work.iterdir()):
                raise ValueError("unreceipted recovery material; retained")
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600 or not 0 < info.st_size <= 512 * 1024:
            raise ValueError("foreign recovery journal; retained")
        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("duplicate recovery journal field")
                result[key] = value
            return result
        value = json.loads(journal.read_bytes(), object_pairs_hook=unique)
        if not isinstance(value, dict) or value.get("format") != "panel-recovery-coordinator-v1" or not isinstance(value.get("source"),dict) or value["source"].get("import_id") != work.name or value.get("state") != "complete":
            raise ValueError("unfinished recovery journal exists; resume its original task before installing")
        phases = value.get("phases")
        if not isinstance(phases, list) or not 1 <= len(phases) <= 16 or any(not isinstance(p, dict) or p.get("state") != "complete" for p in phases):
            raise ValueError("incomplete recovery phase receipts; retained")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default="/")
    args = parser.parse_args()
    try:
        check(args.root)
    except (OSError, ValueError) as error:
        parser.exit(1, "recovery preflight refused: " + str(error) + "\n")


if __name__ == "__main__":
    main()
