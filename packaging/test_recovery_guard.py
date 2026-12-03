import importlib.util
import os
import pathlib
import sys
import tempfile
import unittest
import json

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("recovery_guard", ROOT/"packaging/recovery-guard.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class RecoveryGuardPackagingTests(unittest.TestCase):
    def test_guard_is_verified_bundled_and_runs_before_mutations(self):
        installer = (ROOT/"packaging/install.sh").read_text()
        gate = 'python3 "$HERE/recovery-guard.py" --root "$TARGET_ROOT"'
        self.assertLess(installer.index(gate), installer.index('exec python3 "$HERE/fresh-install.py"'))
        self.assertLess(installer.index(gate), installer.index('exec python3 "$HERE/upgrade-release.py" run'))
        for name in ('upgrade-release.py','development-upgrade.py'):
            source=(ROOT/'packaging'/name).read_text()
            self.assertIn('def preflight(self):\n        self.recovery_quiescent()',source)
        transaction=(ROOT/'packaging/upgrade-release.py').read_text()
        self.assertIn('recovery.check(self.root)',transaction)
        self.assertGreaterEqual(transaction.count('self.preflight()'),2)
        copy = next(line for line in installer.splitlines() if line.startswith('cp -a "$HERE/bin"'))
        self.assertIn('"$HERE/recovery-guard.py"', copy)
        builder = (ROOT/"packaging/build-release.sh").read_text()
        self.assertIn('"$BUILD_ROOT/packaging/recovery-guard.py"', builder)
        self.assertIn('recovery-guard.py waf-state-directory.py', builder)
        self.assertIn('ConditionPathExists=!/var/lib/panel-executor/recovery-active', (ROOT/"dev/panel.service").read_text())
        self.assertIn('module(source/"recovery-guard.py", "fresh_recovery_guard").check(self.g.root)', (ROOT/"packaging/fresh-install.py").read_text())


@unittest.skipUnless(sys.platform=="linux" and os.geteuid()==0, "actual root Linux fixture required")
class RecoveryGuardReadOnlyTests(unittest.TestCase):
    def test_unfinished_journal_blocks_after_startup_marker_was_cleared(self):
        with tempfile.TemporaryDirectory(prefix="panel-m274-journal-") as directory:
            root=pathlib.Path(directory).resolve();work=root/'var/lib/panel-executor/recovery-runs'/('a'*32);work.mkdir(parents=True,mode=0o700);work.parent.chmod(0o700)
            module.check(root)  # A failed preflight may retain an empty workspace.
            journal=work/'journal.json';value={'format':'panel-recovery-coordinator-v1','source':{'import_id':work.name},'state':'running','phases':[{'name':'services','state':'running'}]}
            journal.write_text(json.dumps(value));journal.chmod(0o600);before=journal.stat()
            with self.assertRaises(ValueError):module.check(root)
            self.assertEqual(journal.stat().st_ctime_ns,before.st_ctime_ns)
            value['state']='complete';value['phases'][0]['state']='complete';journal.write_text(json.dumps(value));module.check(root)
            for raw in ('{}','{"state":"complete","state":"running"}',json.dumps(dict(value,source=[])),json.dumps(dict(value,phases=[]))):
                journal.write_text(raw)
                with self.assertRaises(ValueError):module.check(root)
            journal.unlink();(work/'unreceipted').write_bytes(b'preserve original material')
            with self.assertRaises(ValueError):module.check(root)
    def test_explicit_private_root_under_temporary_parent(self):
        with tempfile.TemporaryDirectory(prefix="panel-m273-private-root-") as directory:
            root=pathlib.Path(directory).resolve()
            module.check(root)
            self.assertFalse((root/"var").exists())

    def test_missing_marker_and_every_existing_type(self):
        with tempfile.TemporaryDirectory(prefix="panel-m273-guard-", dir="/var/lib") as directory:
            root = pathlib.Path(directory)
            module.check(root)
            self.assertFalse((root/"var").exists())
            parent=root/"var/lib/panel-executor";parent.mkdir(parents=True)
            module.check(root)
            marker=parent/"recovery-active"
            for kind in ("file", "torn", "directory", "dangling-symlink"):
                if kind=="file": marker.write_bytes(b"retained original recovery")
                elif kind=="torn": marker.touch()
                elif kind=="directory": marker.mkdir()
                else: marker.symlink_to(root/"missing")
                before=marker.lstat()
                with self.assertRaises(ValueError): module.check(root)
                after=marker.lstat()
                self.assertEqual((before.st_ino,before.st_ctime_ns), (after.st_ino,after.st_ctime_ns))
                if kind=="directory": marker.rmdir()
                else: marker.unlink()

    def test_linked_or_writable_parent_is_retained(self):
        for kind in ("symlink", "writable", "foreign-owner"):
            with tempfile.TemporaryDirectory(prefix="panel-m273-guard-",dir="/var/lib") as directory:
                root=pathlib.Path(directory);parent=root/"var/lib/panel-executor";parent.mkdir(parents=True)
                if kind=="symlink":
                    kept=parent.with_name("retained");parent.rename(kept);parent.symlink_to(kept)
                elif kind=="writable": parent.chmod(0o777)
                else: os.chown(parent,65534,0)
                before=parent.lstat()
                with self.assertRaises(ValueError): module.check(root)
                self.assertEqual(parent.lstat().st_ctime_ns,before.st_ctime_ns)


if __name__=="__main__": unittest.main()
