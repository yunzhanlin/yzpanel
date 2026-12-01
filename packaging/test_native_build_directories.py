import importlib.util
import errno
import os
import pathlib
import stat
import struct
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("native_build_directories", pathlib.Path(__file__).with_name("native-build-directories.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def default_acl(mask=5, other=5, named=True):
    entries = [(1, 7, 0xffffffff)]
    if named:
        entries.append((2, 7, 65534))
    entries.append((4, 7 if named else mask, 0xffffffff))
    if named:
        entries.append((16, mask, 0xffffffff))
    entries.append((32, other, 0xffffffff))
    return struct.pack('<I', 2) + b''.join(struct.pack('<HHI', *entry) for entry in entries)


def unchanged_metadata(path):
    value = path.lstat()
    return (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_gid,
            value.st_nlink, value.st_size, value.st_mtime_ns, value.st_ctime_ns)


class NativeBuildACLDecoderTests(unittest.TestCase):
    def test_linux_mask_controls_group_mode_even_when_named_user_or_group_has_write(self):
        self.assertEqual(module.inherited_acl_mode(default_acl()), 0o755)
        self.assertEqual(module.inherited_acl_mode(default_acl(mask=7)), 0o775)
        self.assertEqual(module.inherited_acl_mode(default_acl(other=7)), 0o757)
        self.assertEqual(module.inherited_acl_mode(default_acl(named=False)), 0o755)

    def test_invalid_acl_layouts_and_duplicate_identities_are_rejected(self):
        valid = default_acl()
        entries = list(struct.iter_unpack('<HHI', valid[4:]))
        encode = lambda rows: struct.pack('<I', 2) + b''.join(struct.pack('<HHI', *entry) for entry in rows)
        malformed = [b'', valid[:4], valid[:-1], struct.pack('<I', 3) + valid[4:], b'x' * 65540,
                     encode(entries + [entries[-1]]), encode([entry for entry in entries if entry[0] != 16]),
                     encode(entries[:2] + [entries[1]] + entries[2:]), encode(list(reversed(entries))),
                     encode([(1, 7, 123)] + entries[1:]), encode([entries[0], (2, 7, 0xffffffff)] + entries[2:]),
                     encode([entries[0], (2, 8, 65534)] + entries[2:]), encode([entries[0], (64, 5, 65534)] + entries[2:])]
        for raw in malformed:
            with self.subTest(raw=raw.hex()[:64]), self.assertRaises(ValueError):
                module.inherited_acl_mode(raw)


class NativeBuildPackagingTests(unittest.TestCase):
    def test_verified_helper_is_bundled_and_preflighted_before_upgrade_writes(self):
        root = pathlib.Path(__file__).resolve().parents[1]
        installer = (root / "packaging/install.sh").read_text()
        check = 'python3 "$HERE/native-build-directories.py" check --root "$TARGET_ROOT"'
        create = 'python3 "$HERE/native-build-directories.py" create --root "$TARGET_ROOT"'
        self.assertLess(installer.index(check), installer.index('if ((PREFLIGHT_ONLY));then'))
        self.assertLess(installer.index(check), installer.index('fresh_apt_acquire apt-get update'))
        self.assertLess(installer.index(check), installer.index('useradd --system --gid panel'))
        self.assertLess(installer.index(create), installer.index('systemctl stop panel panel-executor'))
        self.assertLess(installer.index(create), installer.index('ln -sfn "$RELEASE_DIR" "$CURRENT.new"'))
        copy = next(line for line in installer.splitlines() if line.startswith('cp -a "$HERE/bin"'))
        self.assertIn('"$HERE/native-build-directories.py"', copy)
        builder = (root / "packaging/build-release.sh").read_text()
        self.assertIn('"$BUILD_ROOT/packaging/native-build-directories.py"', builder)
        self.assertIn('native-build-directories.py backup-directories.py release-file-modes.py upgrade-release.py development-upgrade.py start-guard-install.py;', builder)
        development = (root / "dev/provision-app.sh").read_text()
        self.assertLess(development.index('"$PANEL_NATIVE_BUILD_PREPARER" check'), development.index('touch /etc/panel-development-vm'))
        self.assertLess(development.index('"$PANEL_NATIVE_BUILD_PREPARER" create'), development.index('systemctl stop panel.service'))
        migration = (root / "scripts/upgrade-running-development.sh").read_text()
        self.assertIn('exec /usr/bin/python3 "$RELEASE_PATH/development-upgrade.py" run "$RELEASE_PATH"', migration)
        transaction = (root / 'packaging/development-upgrade.py').read_text()
        self.assertIn("for helper in ('waf-state-directory.py', 'native-build-directories.py'):", transaction)
        self.assertIn("str(self.release/helper), 'check'", transaction)
        self.assertNotIn("str(self.release/helper), 'create'", transaction)
        self.assertLess(transaction.index('self.preflight()\n'), transaction.index('self.backup.mkdir(mode=0o700)'))
        production = (root / 'packaging/upgrade-release.py').read_text()
        run = production[production.index('    def run(self):'):production.index('    def rollback(self):')]
        self.assertLess(run.index("self.journal('prepared')"),run.index('self.native_prerequisites(create=True)'))
        self.assertLess(run.index('self.start_guard(install=True)'),run.index('self.native_prerequisites(create=True)'))
        self.assertLess(run.index('self.native_prerequisites(create=True)'),run.index('self.stop_writers()'))
        self.assertLess(run.index('self.native_prerequisites(create=True)'),run.index('self.switch('))
        self.assertIn("'policy':'create-missing-retain-on-rollback'",production)

    def test_non_root_cannot_initialize_any_directory(self):
        with tempfile.TemporaryDirectory(prefix="panel-native-cache-refusal-") as directory:
            with mock.patch.object(module.os, "geteuid", return_value=501):
                for create in (False, True):
                    with self.assertRaises(ValueError):
                        module.prepare(directory, create)
            self.assertEqual(list(pathlib.Path(directory).iterdir()), [])

    def test_runtime_cache_is_root_managed_without_reowning_legacy_compiler_output(self):
        root = pathlib.Path(__file__).resolve().parents[1]
        installer = (root / "packaging/install.sh").read_text()
        self.assertNotIn("chown -R panel-build:panel-build /var/cache/panel-build", installer)
        self.assertNotIn("chmod 0755 /var/cache/panel-build", installer)
        unit = (root / "dev/panel-install@.service").read_text()
        writable = next(line for line in unit.splitlines() if line.startswith("ReadWritePaths="))
        self.assertIn("/var/cache/panel-runtime-build", writable)
        # A stopped original Main attempt may still need its Root-only seal.
        self.assertIn("/var/cache/panel-build", writable)
        attempts=(root / "internal/executor/runtime_build_attempt_linux.go").read_text()
        self.assertIn("const runtimeAttemptCache = runtimeBuildCache",attempts)
        self.assertIn("selectRuntimeAttemptCache(",attempts)
        self.assertIn("historical native attempt retained; it cannot be executed again",attempts)
        for name in ("install_linux.go", "php_extensions_linux.go", "redis_node_install_linux.go", "mysql_install_linux.go", "mariadb_install_linux.go", "app_ftp_runtime_linux.go"):
            code = (root / "internal/executor" / name).read_text()
            if name=="app_ftp_runtime_linux.go":
                self.assertIn("prepareRuntimeBuildDirectory(",code)
            elif name in ("mysql_install_linux.go","mariadb_install_linux.go"):
                self.assertIn("prepareRuntimeSQLArchive(",code)
            else:
                self.assertIn("prepareRuntimeAttemptSource(",code)
            self.assertNotIn('"/var/cache/panel-build"', code)
        for name in ("install_linux.go", "php_extensions_linux.go", "redis_node_install_linux.go"):
            code = (root / "internal/executor" / name).read_text()
            self.assertIn("prepareRuntimeAttemptSource(",code)
            self.assertNotIn("os.RemoveAll(work)", code)

    def test_native_compiler_scope_and_serialization_are_closed(self):
        root = pathlib.Path(__file__).resolve().parents[1]
        unit = (root / "dev/panel-install@.service").read_text()
        for required in ("NoNewPrivileges=true", "ProtectControlGroups=true", "KillMode=control-group", "TasksMax=512"):
            self.assertIn(required, unit)
        self.assertIn("ProtectControlGroups=true", (root / "dev/panel-app-dependencies@.service").read_text())
        for name in ("install_linux.go", "app_ftp_runtime_linux.go"):
            self.assertIn("acquireRuntimeNativeBuildSerialization(", (root / "internal/executor" / name).read_text())
        scope = (root / "internal/executor/runtime_compiler_scope_linux.go").read_text()
        for required in ("unix.CGROUP2_SUPER_MAGIC", "unix.PidfdOpen", "unix.PidfdSendSignal", "syscall.Wait4", "apacheBodyCompilerSubreaper"):
            self.assertIn(required, scope)
        for required in ("pidfds map[int]compilerProcessReference", "compilerPIDFDTask", "unix.WNOWAIT|unix.WALL", "syscall.WNOHANG|unix.WALL", "len(s.pidfds) == 0 && noChildren", "s.pruneReapedLocked()"):
            self.assertIn(required, scope.replace("\t", " ") if required.startswith("pidfds ") else scope)
        self.assertIn("defer func() { ret = errors.Join(ret, scope.Close()) }()", (root / "internal/executor/install_linux.go").read_text())
        self.assertNotIn("defer scope.Root.Close()", (root / "internal/executor/install_linux.go").read_text())
        self.assertNotIn("syscall.Kill(-", scope)
        build = (root / "internal/executor/install_linux.go").read_text()
        self.assertIn("scope.collect()", build)
        self.assertNotIn("syscall.Kill(-cmd.Process.Pid", build)
        apache_unit = (root / "dev/panel-apache-body-build@.service").read_text()
        self.assertIn("ProtectControlGroups=true", apache_unit)
        runner = (root / "internal/executor/waf_engine_build_command_linux.go").read_text()
        for required in ("beginNativeCompilerScope(authority)", "scope.signalMembers()", "scope.collect()", "syscall.O_NONBLOCK", "log.Sync()", "runtimeBuildIdentityArgs(command.Program, command.Arguments...)"):
            self.assertIn(required, runner)
        self.assertNotIn("syscall.Kill(-",runner)
        for name in ("panel-waf-engine-build@.service", "panel-analytics-html-build@.service"):
            self.assertIn("ProtectControlGroups=true", (root / "dev" / name).read_text())
        self.assertNotIn("collectApacheBodyCompilerGroup", runner)
        old_process = (root / "internal/executor/apache_body_process_linux.go").read_text()
        self.assertNotIn("syscall.Kill(-", old_process)
        self.assertNotIn("Wait4(-", old_process)


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "actual root Linux private fixture required")
class NativeBuildDirectoryTests(unittest.TestCase):
    def test_programme_mount_roots_created_before_unit_start_and_existing_data_unchanged(self):
        with tempfile.TemporaryDirectory(prefix='panel-programme-mounts-') as directory:
            root = pathlib.Path(directory)
            targets = {'var/lib/panel-updater': 0o700,
                       'var/backups/panel/recovery-exports': 0o700,
                       'var/log/panel-gateway': 0o755,
                       'var/cache/panel-gateway': 0o755}
            module.prepare(root, False)
            self.assertEqual(list(root.iterdir()), [])
            module.prepare(root, True)
            witnesses = {}
            for name, mode in targets.items():
                path = root / name
                info = path.lstat()
                self.assertEqual((info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)), (0, 0, mode))
                (path / 'original-data').write_bytes(b'preserve-original\n')
                witnesses[name] = (unchanged_metadata(path), unchanged_metadata(path / 'original-data'))
            module.prepare(root, False)
            module.prepare(root, True)
            for name in targets:
                path = root / name
                self.assertEqual(witnesses[name], (unchanged_metadata(path), unchanged_metadata(path / 'original-data')))
                self.assertEqual((path / 'original-data').read_bytes(), b'preserve-original\n')

    def test_stock_group_writable_logs_keep_the_system_tree_and_use_the_private_gateway(self):
        with tempfile.TemporaryDirectory(prefix='panel-stock-logs-') as directory:
            root = pathlib.Path(directory)
            system_logs = root / 'var/log'
            system_logs.mkdir(parents=True)
            os.chown(system_logs, 0, 65534)
            system_logs.chmod(0o775)
            original = system_logs / 'system.log'
            original.write_bytes(b'original syslog bytes\n')
            metadata = unchanged_metadata(system_logs), unchanged_metadata(original)
            protected = root / 'var/lib/panel-gateway'

            module.prepare(root, False)
            self.assertFalse(protected.exists())
            module.prepare(root, True)
            self.assertEqual(module.gateway_log_directory(root), module.PRIVATE_GATEWAY_LOG)
            self.assertEqual(protected.stat().st_uid, 0)
            self.assertEqual(stat.S_IMODE(protected.stat().st_mode), 0o755)
            self.assertFalse((system_logs / 'panel-gateway').exists())
            self.assertEqual(metadata, (unchanged_metadata(system_logs), unchanged_metadata(original)))
            self.assertEqual(original.read_bytes(), b'original syslog bytes\n')

            units = pathlib.Path(__file__).resolve().parents[1] / 'dev'
            gateway = module.logging_unit_image(root, 'panel-gateway.service', (units/'panel-gateway.service').read_bytes())
            executor = module.logging_unit_image(root, 'panel-executor.service', (units/'panel-executor.service').read_bytes())
            self.assertIn(b'StateDirectory=panel-gateway\n', gateway)
            self.assertIn(b'/var/lib/panel-gateway', gateway)
            self.assertIn(b'/var/lib/panel-gateway', executor)
            self.assertNotIn(b'/var/log/panel-gateway', gateway + executor)
            apache = module.logging_unit_image(root, 'panel-apache.service', (units/'panel-apache.service').read_bytes())
            state_logs = root / 'var/lib/panel-apache-logs'
            self.assertEqual((state_logs.stat().st_uid, stat.S_IMODE(state_logs.stat().st_mode)), (0, 0o755))
            self.assertIn(b'/var/lib/panel-apache-logs', apache)
            self.assertIn(b'/var/lib/panel-apache-logs', executor)
            self.assertNotIn(b'/var/log/apache2', apache + executor)

    def test_existing_private_gateway_logs_retained_without_chmod_or_content_changes(self):
        with tempfile.TemporaryDirectory(prefix='panel-private-gateway-') as directory:
            root = pathlib.Path(directory)
            logs = root / 'var/log/panel-gateway'
            logs.mkdir(parents=True, mode=0o750)
            logs.chmod(0o750)  # Root may invoke the suite with umask 077.
            witness = logs / 'original.log'
            witness.write_bytes(b'original gateway log\n')
            before = (unchanged_metadata(logs), unchanged_metadata(witness))
            module.prepare(root, False)
            module.prepare(root, True)
            self.assertEqual(before, (unchanged_metadata(logs), unchanged_metadata(witness)))
            self.assertEqual(witness.read_bytes(), b'original gateway log\n')
            self.assertEqual(stat.S_IMODE(logs.stat().st_mode), 0o750)

    def test_gateway_log_exception_does_not_admit_special_writable_or_foreign_directories(self):
        for mode, group in ((0o775, 0), (0o777, 0), (0o2750, 0), (0o1750, 0), (0o750, 65534)):
            with self.subTest(mode=oct(mode), group=group), tempfile.TemporaryDirectory(prefix='panel-gateway-boundary-') as directory:
                root = pathlib.Path(directory)
                logs = root / 'var/log/panel-gateway'
                logs.mkdir(parents=True)
                logs.chmod(mode)
                os.chown(logs, 0, group)
                before = unchanged_metadata(logs)
                for create in (False, True):
                    with self.assertRaises(ValueError):
                        module.prepare(root, create)
                    self.assertEqual(before, unchanged_metadata(logs))
                    self.assertFalse((root / 'var/lib/panel-updater').exists())

    def test_foreign_programme_mount_refuses_before_any_other_directory_creation(self):
        for name in ('var/lib/panel-updater', 'var/backups/panel/recovery-exports', 'var/log/panel-gateway', 'var/cache/panel-gateway'):
            for kind in ('link', 'writable', 'wrong-private-mode', 'foreign-group'):
                with self.subTest(name=name, kind=kind), tempfile.TemporaryDirectory(prefix='panel-programme-refusal-') as directory:
                    root = pathlib.Path(directory)
                    path = root / name
                    path.parent.mkdir(parents=True, mode=0o755)
                    if kind == 'link':
                        target = root / 'retained-target'; target.mkdir(mode=0o700)
                        path.symlink_to(target)
                    else:
                        mode = 0o700 if name.endswith(('panel-updater', 'recovery-exports')) else 0o755
                        path.mkdir(mode=mode)
                        if kind == 'writable': path.chmod(0o777)
                        elif kind == 'wrong-private-mode': path.chmod(0o750 if mode == 0o700 else 0o700)
                        else: os.chown(path, 0, 65534)
                    def snapshot():
                        return {str(p.relative_to(root)): unchanged_metadata(p) for p in root.rglob('*')}
                    before = snapshot()
                    for create in (False, True):
                        with self.assertRaises(ValueError): module.prepare(root, create)
                        self.assertEqual(before, snapshot())

    def test_inherited_writable_acl_refuses_all_checks_and_creation_without_any_repairs(self):
        for raw in (default_acl(mask=7), default_acl(other=7), default_acl(mask=7, named=False)):
            with self.subTest(acl=raw.hex()), tempfile.TemporaryDirectory(prefix='panel-native-inherited-acl-') as directory:
                root = pathlib.Path(directory)
                parent = root / 'opt'
                parent.mkdir(mode=0o755)
                os.setxattr(parent, 'system.posix_acl_default', raw)
                witness = unchanged_metadata(parent)
                for create in (False, True):
                    with self.assertRaisesRegex(ValueError, 'default ACL would inherit writable'):
                        module.prepare(root, create)
                    self.assertEqual(list(root.iterdir()), [parent])
                    self.assertEqual(list(parent.iterdir()), [])
                    self.assertEqual(os.getxattr(parent, 'system.posix_acl_default'), raw)
                    self.assertEqual(unchanged_metadata(parent), witness)

    def test_masked_read_only_default_acl_is_preserved_through_normal_creation(self):
        with tempfile.TemporaryDirectory(prefix='panel-native-safe-inherited-acl-') as directory:
            root = pathlib.Path(directory)
            parent = root / 'opt'
            parent.mkdir(mode=0o755)
            raw = default_acl(mask=5)
            os.setxattr(parent, 'system.posix_acl_default', raw)
            before = unchanged_metadata(parent)
            module.prepare(root, False)
            self.assertEqual(unchanged_metadata(parent), before)
            module.prepare(root, True)
            self.assertEqual(os.getxattr(parent, 'system.posix_acl_default'), raw)
            created = root / 'opt/panel/network-rule-feeds'
            self.assertEqual(stat.S_IMODE(created.stat().st_mode), 0o755)
            self.assertEqual(os.getxattr(created, 'system.posix_acl_default'), raw)
            marker = created / 'retained-build'
            marker.write_bytes(b'original private build evidence')
            marker.chmod(0o600)
            original = unchanged_metadata(marker)
            for create in (False, True):
                module.prepare(root, create)
                self.assertEqual(unchanged_metadata(marker), original)
                self.assertEqual(marker.read_bytes(), b'original private build evidence')
                self.assertEqual(os.getxattr(parent, 'system.posix_acl_default'), raw)

    def test_existing_complete_tree_does_not_inherit_ancestor_acl_or_repair_it(self):
        with tempfile.TemporaryDirectory(prefix='panel-native-existing-acl-') as directory:
            root = pathlib.Path(directory)
            module.prepare(root, True)
            parent = root / 'opt'
            raw = default_acl(mask=7)
            os.setxattr(parent, 'system.posix_acl_default', raw)
            before = unchanged_metadata(parent)
            for create in (False, True):
                module.prepare(root, create)
                self.assertEqual(unchanged_metadata(parent), before)
                self.assertEqual(os.getxattr(parent, 'system.posix_acl_default'), raw)

    def test_only_nearest_existing_parent_can_supply_missing_descendant_acl(self):
        with tempfile.TemporaryDirectory(prefix='panel-native-nearest-acl-') as directory:
            root = pathlib.Path(directory)
            (root / 'var').mkdir(mode=0o755)
            (root / 'opt').mkdir(mode=0o755)
            raw = default_acl(mask=7)
            os.setxattr(root, 'system.posix_acl_default', raw)
            module.prepare(root, False)
            self.assertEqual(sorted(p.name for p in root.iterdir()), ['opt', 'var'])
            module.prepare(root, True)
            self.assertEqual(os.getxattr(root, 'system.posix_acl_default'), raw)
            self.assertEqual(stat.S_IMODE((root / 'opt/panel/network-rule-feeds').stat().st_mode), 0o755)

    def test_acl_permission_errors_or_invalid_bytes_fail_closed_without_directories(self):
        for outcome in (OSError(errno.EACCES, 'fixture ACL read denied'), b'corrupt ACL'):
            with self.subTest(outcome=str(outcome)), tempfile.TemporaryDirectory(prefix='panel-native-unreadable-acl-') as directory:
                root = pathlib.Path(directory)
                before = unchanged_metadata(root)
                patched = mock.patch.object(module.os, 'getxattr', side_effect=outcome) if isinstance(outcome, OSError) else mock.patch.object(module.os, 'getxattr', return_value=outcome)
                with patched:
                    for create in (False, True):
                        with self.assertRaises((ValueError, OSError)):
                            module.prepare(root, create)
                        self.assertEqual(list(root.iterdir()), [])
                        self.assertEqual(unchanged_metadata(root), before)

    def test_real_cli_acl_refusal_precedes_any_directory_creation(self):
        with tempfile.TemporaryDirectory(prefix='panel-native-ACL-process-') as directory:
            root = pathlib.Path(directory)
            parent = root / 'opt'
            parent.mkdir(mode=0o755)
            raw = default_acl(mask=7)
            os.setxattr(parent, 'system.posix_acl_default', raw)
            before = unchanged_metadata(parent)
            for operation in ('check', 'create'):
                child = subprocess.run([sys.executable, '-I', '-B', module.__file__, operation, '--root', str(root)], capture_output=True, text=True, timeout=15)
                self.assertEqual(child.returncode, 1, child.stdout + child.stderr)
                self.assertIn('default ACL would inherit writable', child.stderr)
                self.assertEqual(list(root.iterdir()), [parent])
                self.assertEqual(unchanged_metadata(parent), before)
                self.assertEqual(os.getxattr(parent, 'system.posix_acl_default'), raw)

    def test_legacy_root_panel_private_lock_preserves_inode_group_and_content_without_repairs(self):
        with tempfile.TemporaryDirectory(prefix='panel-fixed-runtime-group-') as directory:
            root=pathlib.Path(directory)
            module.prepare(root,True)
            lock=root/'var/lib/panel-executor/build.lock'
            lock.write_bytes(b'original runtime lock');lock.chmod(0o600)
            os.chown(lock,0,34567)
            original=lock.lstat()
            with mock.patch.object(module.grp,'getgrnam',return_value=types.SimpleNamespace(gr_gid=34567)) as lookup:
                for create in (False,True):
                    module.prepare(root,create)
                    after=lock.lstat()
                    self.assertEqual((after.st_ino,after.st_mode,after.st_uid,after.st_gid),(original.st_ino,original.st_mode,0,34567))
                    self.assertEqual(lock.read_bytes(),b'original runtime lock')
                self.assertTrue(all(call==mock.call('panel') for call in lookup.call_args_list))
            for missing in (True,False):
                value=mock.Mock(side_effect=KeyError('panel')) if missing else mock.Mock(return_value=types.SimpleNamespace(gr_gid=34568))
                with mock.patch.object(module.grp,'getgrnam',value):
                    for create in (False,True):
                        with self.assertRaises(ValueError):module.prepare(root,create)
                        self.assertEqual(lock.stat().st_gid,34567)
                        self.assertEqual(lock.stat().st_ino,original.st_ino)
                        self.assertEqual(lock.read_bytes(),b'original runtime lock')

    def test_runtime_root_refuses_foreign_paths_and_preserves_legacy_and_completed_work(self):
        for kind in ("valid", "symlink", "foreign-owner", "foreign-group", "writable", "private-mode"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(prefix="panel-runtime-native-provision-") as directory:
                root = pathlib.Path(directory)
                module.prepare(root, True)
                cache = root / "var/cache/panel-runtime-build"
                legacy = root / "var/cache/panel-build"
                legacy.mkdir(mode=0o755)
                legacy_marker = legacy / "retained-untrusted-build"
                legacy_marker.write_bytes(b"do not chown or silently remove legacy evidence")
                os.chown(legacy, 65534, 65534)
                legacy_before = legacy.lstat()
                marker = cache / "previous-root-job"
                marker.write_bytes(b"retained native work")
                marker.chmod(0o600)
                if kind == "symlink":
                    original = cache.with_name("retained-original")
                    cache.rename(original); cache.symlink_to(original)
                elif kind == "foreign-owner": os.chown(cache, 65534, 0)
                elif kind == "foreign-group": os.chown(cache, 0, 65534)
                elif kind == "writable": cache.chmod(0o777)
                elif kind == "private-mode": cache.chmod(0o700)
                before = cache.lstat()
                for create in (False, True):
                    if kind == "valid": module.prepare(root, create)
                    else:
                        with self.assertRaises(ValueError): module.prepare(root, create)
                    after = cache.lstat()
                    self.assertEqual((before.st_mode,before.st_uid,before.st_gid,before.st_ino),(after.st_mode,after.st_uid,after.st_gid,after.st_ino))
                    self.assertEqual(marker.read_bytes(), b"retained native work")
                    self.assertEqual((legacy.stat().st_mode,legacy.stat().st_uid,legacy.stat().st_gid,legacy.stat().st_ino), (legacy_before.st_mode,legacy_before.st_uid,legacy_before.st_gid,legacy_before.st_ino))
                    self.assertEqual(legacy_marker.read_bytes(), b"do not chown or silently remove legacy evidence")

    def test_apache_private_namespaces_and_shared_lock_preserve_existing_evidence(self):
        with tempfile.TemporaryDirectory(prefix="panel-apache-native-provision-") as directory:
            root = pathlib.Path(directory)
            module.prepare(root, False)
            self.assertEqual(list(root.iterdir()), [])
            module.prepare(root, True)
            for name in ("apache-body-builds", "apache-body-requests", "apache-body-cancellations"):
                target = root / "var/lib/panel-executor" / name
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
                self.assertEqual((target.stat().st_uid, target.stat().st_gid), (0, 0))
                self.assertEqual(list(target.iterdir()), [])
            for name in ("var/cache/panel-apache-body-build", "var/cache/panel-apache-body", "var/lib/panel-apache-body", "opt/panel/app-modules/apache-waf/engines"):
                target = root / name
                self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o755)
                self.assertEqual(list(target.iterdir()), [])
            lock = root / "var/lib/panel-executor/build.lock"
            lock.write_bytes(b"retained-lock-evidence")
            before = lock.stat()
            for create in (False, True):
                module.prepare(root, create)
                self.assertEqual(lock.stat().st_ino, before.st_ino)
                self.assertEqual(lock.read_bytes(), b"retained-lock-evidence")
            lock.chmod(0o644)
            for create in (False, True):
                with self.assertRaises(ValueError):
                    module.prepare(root, create)
                self.assertEqual(stat.S_IMODE(lock.stat().st_mode), 0o644)

    def test_apache_paths_refuse_links_foreign_permissions_and_shared_lock(self):
        for name in ("var/cache/panel-apache-body-build", "var/cache/panel-apache-body", "var/lib/panel-apache-body", "var/lib/panel-executor/apache-body-builds", "var/lib/panel-executor/apache-body-requests", "var/lib/panel-executor/apache-body-cancellations", "opt/panel/app-modules/apache-waf/engines", "var/lib/panel-executor/build.lock"):
            for kind in ("symlink", "foreign-owner", "foreign-group", "writable"):
                with self.subTest(name=name, kind=kind), tempfile.TemporaryDirectory(prefix="panel-apache-native-refusal-") as directory:
                    root = pathlib.Path(directory)
                    module.prepare(root, True)
                    target = root / name
                    if kind == "symlink":
                        retained = target.with_name("retained-original")
                        target.rename(retained)
                        target.symlink_to(retained)
                    elif kind == "foreign-owner": os.chown(target, 65534, 0)
                    elif kind == "foreign-group": os.chown(target, 0, 65534)
                    else: target.chmod(0o777)
                    before = target.lstat()
                    for create in (False, True):
                        with self.assertRaises(ValueError): module.prepare(root, create)
                        after = target.lstat()
                        self.assertEqual((after.st_ino, after.st_mode, after.st_uid, after.st_gid), (before.st_ino, before.st_mode, before.st_uid, before.st_gid))

    def test_rule_feed_parent_refuses_foreign_state_without_repairs(self):
        for kind in ("writable", "private-mode", "foreign-owner", "foreign-group", "symlink"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(prefix="panel-native-rules-test-") as directory:
                root = pathlib.Path(directory)
                module.prepare(root, True)
                target = root / "opt/panel/network-rule-feeds"
                if kind == "writable": target.chmod(0o777)
                elif kind == "private-mode": target.chmod(0o700)
                elif kind == "foreign-owner": os.chown(target, 65534, 0)
                elif kind == "foreign-group": os.chown(target, 0, 65534)
                else:
                    retained = target.with_name("retained-rules")
                    target.rename(retained); target.symlink_to(retained)
                before = target.lstat()
                for create in (False, True):
                    with self.assertRaises(ValueError): module.prepare(root, create)
                    after = target.lstat()
                    self.assertEqual((before.st_mode, before.st_uid, before.st_gid, before.st_ino), (after.st_mode, after.st_uid, after.st_gid, after.st_ino))

    def test_check_is_read_only_and_creation_does_not_repair_or_change_contents(self):
        with tempfile.TemporaryDirectory(prefix="panel-native-cache-test-") as directory:
            root = pathlib.Path(directory)
            target = root / "var/cache/panel-analytics-html-build"
            ids = root / "var/lib/panel-network-ids"
            module.prepare(root, False)
            self.assertEqual(list(root.iterdir()), [])
            module.prepare(root, True)
            self.assertEqual((ids.stat().st_uid, ids.stat().st_gid, stat.S_IMODE(ids.stat().st_mode)), (0, 0, 0o755))
            self.assertEqual(list(ids.iterdir()), [])  # no account/config/capture as part of a core update
            rules = root / "opt/panel/network-rule-feeds"
            self.assertEqual((rules.stat().st_uid, rules.stat().st_gid, stat.S_IMODE(rules.stat().st_mode)), (0, 0, 0o755))
            self.assertEqual(list(rules.iterdir()), [])  # empty data root only, no rules or native application installed
            self.assertEqual((target.stat().st_uid, target.stat().st_gid, stat.S_IMODE(target.stat().st_mode)), (0, 0, 0o755))
            marker = target / "retained-private-build-evidence"
            marker.write_bytes(b"never prune or repair a previous compiler job")
            marker.chmod(0o600)
            before = target.stat()
            for create in (False, True):
                module.prepare(root, create)
                self.assertEqual((target.stat().st_ino, target.stat().st_mode), (before.st_ino, before.st_mode))
                self.assertEqual(marker.read_bytes(), b"never prune or repair a previous compiler job")
                self.assertEqual(stat.S_IMODE(marker.stat().st_mode), 0o600)

    def test_ids_parent_preflight_refuses_external_state_without_repairs(self):
        for kind in ("writable", "private-mode", "foreign-owner", "foreign-group", "symlink"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(prefix="panel-native-ids-test-") as directory:
                root=pathlib.Path(directory)
                module.prepare(root, True)
                ids=root / "var/lib/panel-network-ids"
                if kind=="writable":ids.chmod(0o777)
                elif kind=="private-mode":ids.chmod(0o700)
                elif kind=="foreign-owner":os.chown(ids,65534,0)
                elif kind=="foreign-group":os.chown(ids,0,65534)
                else:
                    retained=ids.with_name("retained-ids")
                    ids.rename(retained);ids.symlink_to(retained)
                before=ids.lstat()
                for create in (False,True):
                    with self.assertRaises(ValueError):module.prepare(root,create)
                    after=ids.lstat()
                    self.assertEqual((before.st_mode,before.st_uid,before.st_gid,before.st_ino),(after.st_mode,after.st_uid,after.st_gid,after.st_ino))

    def test_foreign_paths_and_linked_ancestors_are_refused_without_repair(self):
        for kind in ("writable", "private-mode", "foreign-owner", "foreign-group", "symlink", "ancestor-symlink", "file"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(prefix="panel-native-cache-test-") as directory:
                root = pathlib.Path(directory)
                module.prepare(root, True)
                target = root / "var/cache/panel-analytics-html-build"
                if kind == "writable":
                    target.chmod(0o777)
                elif kind == "private-mode":
                    target.chmod(0o700)
                elif kind == "foreign-owner":
                    os.chown(target, 65534, 0)
                elif kind == "foreign-group":
                    os.chown(target, 0, 65534)
                elif kind in ("symlink", "file"):
                    retained = target.with_name("retained-original-cache")
                    target.rename(retained)
                    if kind == "symlink":
                        target.symlink_to(retained)
                    else:
                        target.write_bytes(b"foreign file must remain")
                elif kind == "ancestor-symlink":
                    original = root / "var"
                    retained = root / "retained-original-var"
                    original.rename(retained)
                    original.symlink_to(retained)
                before = target.lstat()
                for create in (False, True):
                    with self.assertRaises(ValueError):
                        module.prepare(root, create)
                    after = target.lstat()
                    self.assertEqual((before.st_mode, before.st_uid, before.st_gid, before.st_ino), (after.st_mode, after.st_uid, after.st_gid, after.st_ino))


if __name__ == "__main__":
    unittest.main()
