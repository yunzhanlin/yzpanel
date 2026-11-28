import importlib.util
import os
import pathlib
import stat
import sys
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location("waf_build", pathlib.Path(__file__).with_name("waf-build-directories.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

class WAFBuildPackagingTests(unittest.TestCase):
    def test_helpers_are_used_by_first_install_and_upgrade_before_mutation(self):
        root = pathlib.Path(__file__).resolve().parents[1]
        installer = (root / "packaging/install.sh").read_text()
        for helper in ("waf-state-directory.py", "waf-build-directories.py"):
            self.assertLess(installer.index('python3 "$HERE/' + helper + '" check'), installer.index('if ((PREFLIGHT_ONLY));then'))
            self.assertLess(installer.index('python3 "$HERE/' + helper + '" check'), installer.index('exec python3 "$HERE/fresh-install.py"'))
            self.assertLess(installer.index('python3 "$HERE/' + helper + '" create'), installer.index('ln -sfn "$RELEASE_DIR" "$CURRENT.new"'))
            self.assertIn('"$HERE/' + helper + '"', next(line for line in installer.splitlines() if line.startswith('cp -a "$HERE/bin"')))
            self.assertIn('"$BUILD_ROOT/packaging/' + helper + '"', (root / "packaging/build-release.sh").read_text())
            first = (root / "packaging/fresh-install.py").read_text()
            self.assertIn('module(source/"' + helper + '"', first)
            self.assertIn('.prepare(self.g.root, False)', first)
            self.assertIn('.prepare(self.g.root, True)', first)

    def test_non_root_refusal_creates_nothing(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(module.os, "geteuid", return_value=501):
            for create in (False, True):
                with self.assertRaises(ValueError): module.prepare(directory, create)
            self.assertEqual(list(pathlib.Path(directory).iterdir()), [])

@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "root Linux directory acceptance required")
class WAFBuildDirectoryTests(unittest.TestCase):
    def test_read_only_check_and_creation_preserve_existing_material(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            module.prepare(root, False)
            self.assertEqual(list(root.iterdir()), [])
            module.prepare(root, True)
            for relative in ("var/cache/panel-waf-build", "opt/panel/app-modules"):
                target = root / relative
                self.assertEqual((target.stat().st_uid, target.stat().st_gid, stat.S_IMODE(target.stat().st_mode)), (0, 0, 0o755))
                marker = target / "retained-build"
                marker.write_bytes(b"immutable failure evidence")
                before = target.stat().st_ino
                module.prepare(root, False); module.prepare(root, True)
                self.assertEqual(target.stat().st_ino, before)
                self.assertEqual(marker.read_bytes(), b"immutable failure evidence")

    def test_foreign_path_is_not_repaired(self):
        for relative in ("var/cache/panel-waf-build", "opt/panel/app-modules"):
            for kind in ("mode", "owner", "group", "symlink", "ancestor", "file"):
                with self.subTest(relative=relative, kind=kind), tempfile.TemporaryDirectory() as directory:
                    root = pathlib.Path(directory); module.prepare(root, True); target = root / relative
                    if kind == "mode": target.chmod(0o777)
                    elif kind == "owner": os.chown(target, 65534, 0)
                    elif kind == "group": os.chown(target, 0, 65534)
                    else:
                        affected = target.parent if kind == "ancestor" else target
                        retained = affected.with_name(affected.name + "-retained"); affected.rename(retained)
                        if kind == "file": affected.write_bytes(b"foreign")
                        else: affected.symlink_to(retained)
                    before = target.lstat()
                    for create in (False, True):
                        with self.assertRaises(ValueError): module.prepare(root, create)
                        after = target.lstat()
                        self.assertEqual((before.st_uid, before.st_gid, before.st_mode, before.st_ino), (after.st_uid, after.st_gid, after.st_mode, after.st_ino))
