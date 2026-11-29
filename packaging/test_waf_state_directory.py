import grp
import importlib.util
import os
import pathlib
import stat
import sys
import tempfile
import unittest

spec=importlib.util.spec_from_file_location("waf_state_directory",pathlib.Path(__file__).with_name("waf-state-directory.py"))
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)


class WAFStatePackagingTests(unittest.TestCase):
    def test_verified_helper_is_bundled_and_copied_before_release_commit(self):
        root=pathlib.Path(__file__).resolve().parents[1]
        installer=(root/'packaging/install.sh').read_text()
        copy=next(line for line in installer.splitlines() if line.startswith('cp -a "$HERE/bin"'))
        self.assertIn('"$HERE/waf-state-directory.py"',copy)
        self.assertLess(installer.index(copy),installer.index('"$RELEASE_DIR.tmp/verify-release.sh"'))
        builder=(root/'packaging/build-release.sh').read_text()
        self.assertIn('"$BUILD_ROOT/packaging/waf-state-directory.py"',builder)
        self.assertIn('waf-state-directory.py waf-build-directories.py',builder)
        executor=(root/'dev/panel-executor.service').read_text()
        self.assertIn('ProtectSystem=strict',executor)
        self.assertIn('/var/lib/panel-waf /var/cache/panel-waf-body ',executor)


@unittest.skipUnless(sys.platform=="linux" and os.geteuid()==0,"actual root Linux private fixture required")
class WAFStateDirectoryTests(unittest.TestCase):
    def test_body_cache_has_private_fixed_owner_and_preserves_existing_files(self):
        with tempfile.TemporaryDirectory(prefix="panel-waf-body-test-") as directory:
            root=pathlib.Path(directory);module.prepare(root,False)
            self.assertFalse((root/'var').exists())
            module.prepare(root,True);target=root/'var/cache/panel-waf-body'
            self.assertEqual((target.stat().st_uid,target.stat().st_gid,stat.S_IMODE(target.stat().st_mode)),(0,grp.getgrnam('www-data').gr_gid,0o750))
            marker=target/'existing-body-evidence';marker.write_bytes(b'private request cache fixture');identity=target.stat().st_ino
            module.prepare(root,False);module.prepare(root,True)
            self.assertEqual(target.stat().st_ino,identity);self.assertEqual(marker.read_bytes(),b'private request cache fixture')
            target.chmod(0o777)
            for create in (False,True):
                with self.assertRaises(ValueError):module.prepare(root,create)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode),0o777)

    def test_exact_legacy_root_body_parent_is_preserved_without_permission_repair(self):
        with tempfile.TemporaryDirectory(prefix="panel-waf-legacy-body-") as directory:
            root=pathlib.Path(directory);module.prepare(root,True)
            target=root/'var/cache/panel-waf-body';os.chown(target,0,0);target.chmod(0o755)
            site=target/('a'*32);site.mkdir(mode=0o700)
            owner=__import__('pwd').getpwnam('www-data');os.chown(site,owner.pw_uid,owner.pw_gid)
            evidence=site/'retained';evidence.write_bytes(b'original private body fixture');evidence.chmod(0o600)
            before={p:(p.lstat().st_ino,p.lstat().st_mode,p.lstat().st_uid,p.lstat().st_gid) for p in (target,site,evidence)}
            for create in (False,True):
                module.prepare(root,create)
                self.assertEqual(before,{p:(p.lstat().st_ino,p.lstat().st_mode,p.lstat().st_uid,p.lstat().st_gid) for p in before})
                self.assertEqual(evidence.read_bytes(),b'original private body fixture')

    def test_legacy_body_exception_rejects_other_owners_modes_groups_and_links(self):
        for kind in ('private-mode','group-mode','foreign-group','foreign-owner','writable','symlink','ancestor-symlink'):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory(prefix="panel-waf-legacy-body-") as directory:
                root=pathlib.Path(directory);module.prepare(root,True);target=root/'var/cache/panel-waf-body'
                os.chown(target,0,0);target.chmod(0o755)
                if kind=='private-mode':target.chmod(0o700)
                elif kind=='group-mode':target.chmod(0o750)
                elif kind=='foreign-group':os.chown(target,0,65534)
                elif kind=='foreign-owner':os.chown(target,65534,0)
                elif kind=='writable':target.chmod(0o777)
                elif kind=='symlink':
                    retained=target.with_name('retained-original-body');target.rename(retained);target.symlink_to(retained)
                elif kind=='ancestor-symlink':
                    original=root/'var/cache';retained=root/'retained-original-cache';original.rename(retained);original.symlink_to(retained)
                before=target.lstat()
                for create in (False,True):
                    with self.assertRaises(ValueError):module.prepare(root,create)
                    after=target.lstat();self.assertEqual((before.st_ino,before.st_mode,before.st_uid,before.st_gid),(after.st_ino,after.st_mode,after.st_uid,after.st_gid))

    def test_foreign_body_path_is_refused_before_any_state_namespace_creation(self):
        with tempfile.TemporaryDirectory(prefix="panel-waf-body-precheck-") as directory:
            root=pathlib.Path(directory);target=root/'var/cache/panel-waf-body'
            target.mkdir(parents=True,mode=0o700);original=target.stat().st_ino
            for create in (False,True):
                with self.assertRaises(ValueError):module.prepare(root,create)
                self.assertFalse((root/'var/lib').exists())
                self.assertEqual((target.stat().st_ino,stat.S_IMODE(target.stat().st_mode)),(original,0o700))

    def test_check_is_read_only_and_create_preserves_existing_contents(self):
        with tempfile.TemporaryDirectory(prefix="panel-waf-state-test-") as directory:
            root=pathlib.Path(directory);target=root/"var/lib/panel-waf"
            module.prepare(root,False);self.assertFalse((root/"var").exists())
            module.prepare(root,True)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode),0o750)
            self.assertEqual(target.stat().st_gid,grp.getgrnam("www-data").gr_gid)
            marker=target/"owned-fixture";marker.write_bytes(b"existing metadata must remain")
            before=target.stat().st_ino
            module.prepare(root,False);module.prepare(root,True)
            self.assertEqual(before,target.stat().st_ino);self.assertEqual(marker.read_bytes(),b"existing metadata must remain")

    def test_foreign_paths_are_not_repaired_or_followed(self):
        for kind in ("writable","private-mode","foreign-owner","foreign-group","symlink","ancestor-symlink"):
            with self.subTest(kind=kind),tempfile.TemporaryDirectory(prefix="panel-waf-state-test-") as directory:
                root=pathlib.Path(directory);module.prepare(root,True);target=root/"var/lib/panel-waf"
                if kind=="writable":target.chmod(0o777)
                elif kind=="private-mode":target.chmod(0o700)
                elif kind=="foreign-owner":os.chown(target,65534,target.stat().st_gid)
                elif kind=="foreign-group":os.chown(target,0,0)
                elif kind=="symlink":
                    retained=target.with_name("not-a-managed-target");target.rename(retained);target.symlink_to(retained)
                elif kind=="ancestor-symlink":
                    original=root/"var";retained=root/"not-a-managed-var";original.rename(retained);original.symlink_to(retained)
                before=target.lstat()
                for create in (False,True):
                    with self.assertRaises(ValueError):module.prepare(root,create)
                    after=target.lstat();self.assertEqual((before.st_mode,before.st_uid,before.st_gid,before.st_ino),(after.st_mode,after.st_uid,after.st_gid,after.st_ino))


if __name__=="__main__":unittest.main()
