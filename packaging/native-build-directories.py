#!/usr/bin/env python3
"""Provision fixed root native directories before systemd confinement."""
import argparse
import errno
import grp
import os
import pathlib
import stat
import struct


LEGACY_GATEWAY_LOG = ("var", "log", "panel-gateway")
PRIVATE_GATEWAY_LOG = ("var", "lib", "panel-gateway")
PRIVATE_APACHE_LOG = ("var", "lib", "panel-apache-logs")


def gateway_log_directory(root):
    # A previously provisioned private directory is the stable layout marker.
    # lstat also keeps a substituted link visible so prepare_target refuses it.
    private = root.joinpath(*PRIVATE_GATEWAY_LOG)
    try:
        private.lstat()
    except FileNotFoundError:
        pass
    else:
        return PRIVATE_GATEWAY_LOG

    parent = root.joinpath(*LEGACY_GATEWAY_LOG[:-1])
    try:
        info = parent.lstat()
    except FileNotFoundError:
        return LEGACY_GATEWAY_LOG
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0:
        return LEGACY_GATEWAY_LOG
    if info.st_mode & 0o002 or not info.st_mode & 0o020:
        return LEGACY_GATEWAY_LOG

    # Stock distributions can delegate /var/log to their syslog group. Select
    # a different protected tree for a new gateway. Existing legacy layouts
    # still have to pass the original guard and are never silently moved.
    try:
        root.joinpath(*LEGACY_GATEWAY_LOG).lstat()
    except FileNotFoundError:
        return PRIVATE_GATEWAY_LOG
    return LEGACY_GATEWAY_LOG


def prepare_application_logs(root, create):
    gateway = gateway_log_directory(root)
    targets = (gateway, PRIVATE_APACHE_LOG) if gateway == PRIVATE_GATEWAY_LOG else (gateway,)
    if create:
        for parts in targets:
            prepare_target(root, parts, False, 0o755)
    for parts in targets:
        prepare_target(root, parts, create, 0o755)
    return gateway


def logging_unit_image(root, name, data):
    if name not in ("panel-gateway.service", "panel-executor.service", "panel-apache.service"):
        return data
    if gateway_log_directory(root) == LEGACY_GATEWAY_LOG:
        return data

    gateway_paths = (b"/var/log/panel-gateway", b"/var/lib/panel-gateway")
    apache_paths = (b" /var/log/apache2 ", b" /var/lib/panel-apache-logs ")
    gateway_directory = (
        b"LogsDirectory=panel-gateway\nLogsDirectoryMode=0750\n",
        b"StateDirectory=panel-gateway\nStateDirectoryMode=0750\n",
    )
    replacements = {
        "panel-gateway.service": (gateway_paths, gateway_directory),
        "panel-executor.service": (gateway_paths, apache_paths),
        "panel-apache.service": (apache_paths,),
    }
    for old, new in replacements[name]:
        if data.count(old) != 1 or new in data:
            raise ValueError("unexpected signed logging directory unit")
        data = data.replace(old, new)
    return data


def prepare(root, create):
    if os.geteuid() != 0:
        raise ValueError("native build cache provisioning requires root")
    root = pathlib.Path(root)
    if root.anchor != "/" or str(root) != os.path.normpath(str(root)):
        raise ValueError("target root must be an absolute normalized ordinary directory")
    if create:
        # Validate every namespace before making even the first directory.
        # A later /opt refusal must not leave new /var directories behind.
        prepare(root, False)
    for parts, mode in (
        # The current executor unit also mounts these fixed programme roots.
        # Older installations may predate exports, updater and the gateway.
        # Missing roots are created before changing units; existing roots and
        # their data must already match and are never repaired or removed.
        (("var", "lib", "panel-updater"), 0o700),
        (("var", "backups", "panel", "recovery-exports"), 0o700),
        (("var", "cache", "panel-gateway"), 0o755),
        (("var", "cache", "panel-runtime-build"), 0o755),
        (("var", "cache", "panel-analytics-html-build"), 0o755),
        (("var", "lib", "panel-network-ids"), 0o755),
        (("opt", "panel", "network-rule-feeds"), 0o755),
        (("var", "cache", "panel-apache-body-build"), 0o755),
        (("var", "cache", "panel-apache-body"), 0o755),
        (("var", "lib", "panel-apache-body"), 0o755),
        (("var", "lib", "panel-executor", "apache-body-builds"), 0o700),
        (("var", "lib", "panel-executor", "apache-body-requests"), 0o700),
        (("var", "lib", "panel-executor", "apache-body-cancellations"), 0o700),
        (("opt", "panel", "app-modules", "apache-waf", "engines"), 0o755),
    ):
        prepare_target(root, parts, create, mode)
    prepare_application_logs(root, create)
    prepare_build_lock(root, create)


def prepare_target(root, parts, create, mode=0o755):
    target = root.joinpath(*parts)
    current = root
    missing = False
    for component in (None, *parts):
        if component is not None:
            current /= component
        try:
            info = current.lstat()
        except FileNotFoundError:
            if current == root:
                raise ValueError("target root does not exist")
            if not missing:
                check_inherited_default_acl(current.parent)
            if not create:
                missing = True
                continue
            current_mode = mode if current == target else 0o755
            current.mkdir(mode=current_mode)
            # Only directories newly created by this invocation are assigned
            # ownership/mode. Never repair, follow or recursively chown an
            # existing path selected by another administrator or program.
            os.chown(current, 0, 0)
            os.chmod(current, current_mode)
            descriptor = os.open(current.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
            info = current.lstat()
        if missing or not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise ValueError("native build cache ancestor is foreign, linked or writable; not repaired")
        # An existing Root-owned gateway log directory can be more private:
        # older supported programmes created it as 0750. Retain that exact
        # mode and all contents; do not broaden access during an upgrade.
        allowed_modes = {mode}
        if parts in (LEGACY_GATEWAY_LOG, PRIVATE_GATEWAY_LOG):
            allowed_modes.add(0o750)
        if current == target and (stat.S_IMODE(info.st_mode) not in allowed_modes or info.st_gid != 0):
            raise ValueError("existing native build cache permissions/group differ at " + str(target) + "; not repaired")


def inherited_acl_mode(raw):
    # Linux's POSIX ACL xattr ABI: little-endian version 2 and <tag,perm,id>.
    # The group mode bits reflect ACL_MASK when present, not GROUP_OBJ.
    if len(raw) < 28 or len(raw) > 65536 or (len(raw) - 4) % 8 or struct.unpack_from("<I", raw)[0] != 2:
        raise ValueError("invalid inherited default ACL; not repaired")
    ranks = {1: 0, 2: 1, 4: 2, 8: 3, 16: 4, 32: 5}
    basic, named, previous = {}, set(), -1
    for tag, permission, identity in struct.iter_unpack("<HHI", raw[4:]):
        if tag not in ranks or permission & ~7 or ranks[tag] < previous:
            raise ValueError("invalid inherited default ACL entry; not repaired")
        previous = ranks[tag]
        if tag in (2, 8):
            if identity == 0xffffffff or (tag, identity) in named:
                raise ValueError("invalid inherited default ACL identity; not repaired")
            named.add((tag, identity))
        else:
            if identity != 0xffffffff or tag in basic:
                raise ValueError("invalid inherited default ACL base; not repaired")
            basic[tag] = permission
    if not {1, 4, 32}.issubset(basic) or named and 16 not in basic:
        raise ValueError("incomplete inherited default ACL; not repaired")
    return basic[1] << 6 | basic.get(16, basic[4]) << 3 | basic[32]


def check_inherited_default_acl(parent):
    # Read only the nearest existing parent, when a descendant is missing.
    # An existing tree does not inherit an unrelated ancestor's current ACL.
    descriptor = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISDIR(before.st_mode) or before.st_uid != 0 or before.st_mode & 0o022:
            raise ValueError("native build cache parent is foreign or writable; not repaired")
        try:
            raw = os.getxattr(descriptor, "system.posix_acl_default")
        except OSError as error:
            if error.errno not in (errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP):
                raise
            raw = None
        after = os.fstat(descriptor)
        identity = lambda value: (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid, value.st_ctime_ns)
        if identity(before) != identity(after):
            raise ValueError("native build cache parent changed during ACL check; not repaired")
        if raw is not None and inherited_acl_mode(raw) & 0o022:
            raise ValueError("native build cache parent default ACL would inherit writable permissions; not repaired")
    finally:
        os.close(descriptor)


def prepare_build_lock(root, create):
    # The narrow worker mount must exist before systemd starts. Preserve a
    # valid shared lock's inode/content; never truncate or repair an old lock.
    path = root / "var/lib/panel-executor/build.lock"
    try:
        info = path.lstat()
    except FileNotFoundError:
        if not create:
            return
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        try:
            os.fchown(descriptor, 0, 0)
            os.fchmod(descriptor, 0o600)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
        info = path.lstat()
    # The fixed executor runs User=root, Group=panel. Its legitimate existing
    # 0600 lock therefore has the named panel GID on older installations.
    # Accept only root or that fixed NSS identity; never infer authority from
    # the parent GID, caller's group, a numeric CLI option or arbitrary groups.
    groups = {0}
    try:
        groups.add(grp.getgrnam('panel').gr_gid)
    except KeyError:
        pass  # Fresh preflight may precede creation of the panel account.
    if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600 or info.st_uid != 0 or info.st_gid not in groups or info.st_nlink != 1 or info.st_size > 1024:
        raise ValueError("existing native build lock is foreign, linked or invalid; not repaired")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("check", "create"))
    parser.add_argument("--root", default="/")
    args = parser.parse_args()
    try:
        prepare(args.root, args.mode == "create")
    except (OSError, ValueError) as error:
        parser.exit(1, "native build directory refused: " + str(error) + "\n")


if __name__ == "__main__":
    main()
