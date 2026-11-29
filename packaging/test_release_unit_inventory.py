"""Actual delivered unit set through upgrade and killed-owner recovery fixtures."""
import contextlib
import importlib.util
import json
import os
import pathlib
import shutil
import sqlite3
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT/'packaging'/filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

support = load('unit_inventory_production_fixture', 'test_production_upgrade.py')
dev = load('unit_inventory_development_fixture', 'test_development_upgrade_safety.py')
upgrade = support.upgrade


def delivered_units():
    return sorted(p for p in (ROOT/'dev').iterdir()
                  if p.suffix in ('.service', '.timer', '.mount') and not p.name.startswith('panel-pebble'))


def copy_delivered(transaction):
    target = transaction.release/'systemd'
    for p in target.iterdir():
        p.unlink()  # Only isolated ordinary fixture files, never host units.
    for p in delivered_units():
        shutil.copyfile(p, target/p.name)
        (target/p.name).chmod(0o644)


def database_contents(path):
    # SQLite backup preserves schema and rows; its file-header change counter
    # may legitimately differ after a rollback. Compare the actual database.
    with contextlib.closing(sqlite3.connect(path.as_uri()+'?mode=ro', uri=True)) as db:
        return tuple(db.iterdump())


class ReleaseUnitInventoryPolicyTests(unittest.TestCase):
    def test_real_release_exceeds_old_limit_but_fits_shared_finite_budget(self):
        files = delivered_units()
        self.assertGreater(len(files), 64)
        self.assertLessEqual(len(files), upgrade.MAX_RELEASE_UNITS)
        self.assertEqual(upgrade.MAX_RELEASE_UNITS, 128)
        self.assertIn('panel-ftp-runtime-build.service', [p.name for p in files])
        self.assertTrue(all(upgrade.UNIT.fullmatch(p.name) for p in files))
        self.assertEqual(dev.development.production.MAX_RELEASE_UNITS, upgrade.MAX_RELEASE_UNITS)


@unittest.skipUnless(sys.platform.startswith('linux') and os.geteuid() == 0,
                     'actual root Linux ordinary ownership fixture required')
class ReleaseUnitInventoryTransactionTests(unittest.TestCase):
    def cases(self):
        return [('production', support.UpgradeTransactionTests().fixture, upgrade.Upgrade),
                ('development', dev.DevelopmentUpgradeTransactionTests().fixture,
                 dev.development.DevelopmentUpgrade)]

    def test_complete_delivered_inventory_installs_new_unit_in_both_layouts(self):
        for layout, fixture, _ in self.cases():
            with self.subTest(layout=layout), fixture() as (transaction, runner, root):
                copy_delivered(transaction)
                original_database = database_contents(root/'var/lib/panel/panel.db')
                transaction.run()
                self.assertTrue(transaction.committed)
                self.assertEqual(len(transaction.original_units), len(delivered_units()))
                source = (ROOT/'dev/panel-ftp-runtime-build.service').read_bytes()
                if layout == 'production':
                    source = source.replace(b'/opt/panel/bin/', b'/opt/panel/current/bin/').replace(b'development ', b'')
                target = root/'etc/systemd/system/panel-ftp-runtime-build.service'
                self.assertEqual(target.read_bytes(), source)
                self.assertEqual(target.stat().st_mode & 0o777, 0o644)
                self.assertEqual(database_contents(root/'var/lib/panel/panel.db'), original_database)

    def test_killed_owner_restores_original_units_and_data_with_large_inventory(self):
        for layout, fixture, cls in self.cases():
            with self.subTest(layout=layout), fixture() as (transaction, runner, root):
                copy_delivered(transaction)
                original = {p.name: p.read_bytes() for p in (root/'etc/systemd/system').iterdir() if p.is_file()}
                database = database_contents(root/'var/lib/panel/panel.db')
                backup = support.UpgradeTransactionTests().kill_transaction_at(transaction, runner, root, 'program-swapped')
                plan = json.loads((backup/'recovery-plan.json').read_bytes())
                self.assertGreater(len(plan['original_units']), 64)
                recovered = cls(backup, root, runner)
                recovered.wait_startup_socket = runner.wait_startup_socket
                try:
                    recovered.recover(backup)
                    self.assertEqual({p.name: p.read_bytes() for p in (root/'etc/systemd/system').iterdir() if p.is_file()}, original)
                    self.assertEqual(database_contents(root/'var/lib/panel/panel.db'), database)
                    self.assertFalse((root/'etc/systemd/system/panel-ftp-runtime-build.service').exists())
                finally:
                    recovered.close()

    def test_excess_inventory_refuses_before_writes_in_both_layouts(self):
        for layout, fixture, _ in self.cases():
            with self.subTest(layout=layout), fixture() as (transaction, runner, root):
                copy_delivered(transaction)
                target = transaction.release/'systemd'
                while len(list(target.iterdir())) <= upgrade.MAX_RELEASE_UNITS:
                    (target/('panel-inventory-fixture-'+str(len(list(target.iterdir())))+'.service')).write_text('[Service]\nExecStart=/bin/true\n')
                before = {str(p): (p.lstat().st_ino, p.lstat().st_mode, p.lstat().st_mtime_ns,
                                  p.lstat().st_ctime_ns) for p in (root, *root.rglob('*'))}
                with self.assertRaisesRegex(ValueError, 'unit inventory'):
                    transaction.preflight()
                self.assertEqual(before, {str(p): (p.lstat().st_ino, p.lstat().st_mode,
                                 p.lstat().st_mtime_ns, p.lstat().st_ctime_ns)
                                 for p in (root, *root.rglob('*'))})
                self.assertFalse(transaction.original_units)


if __name__ == '__main__':
    unittest.main()
