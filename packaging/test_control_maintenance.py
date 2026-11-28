import fcntl, importlib.util, os, pathlib, stat, subprocess, sys, tempfile, types, unittest

SOURCE = pathlib.Path(__file__).with_name('installer-guard.py').resolve()
spec = importlib.util.spec_from_file_location('maintenance_guard', SOURCE)
g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)


class ControlMaintenanceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temp.name).resolve()
        self.guard = g.Guard(self.root, os.getuid())
        self.guard.prepare_lease()
        self.path = self.guard.path('/var/lib/panel-executor/control-maintenance.lock')

    def tearDown(self): self.temp.cleanup()

    def test_release_and_maintenance_are_held_until_context_exit(self):
        with self.guard.recovery_lease():
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
            for path in (self.guard.lease,self.path):
                fd = os.open(path, os.O_RDONLY)
                try:
                    with self.assertRaises(BlockingIOError): fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                finally: os.close(fd)
        with self.guard.recovery_lease(): pass

    def test_unsafe_locks_are_not_repaired(self):
        for kind in ('link','hardlink','fifo','directory','data','mode','parent-link','parent-mode'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as raw:
                guard=g.Guard(pathlib.Path(raw).resolve(),os.getuid());guard.prepare_lease()
                path=guard.path('/var/lib/panel-executor/control-maintenance.lock');guard.mkdir(path.parent)
                if kind=='link':path.symlink_to('/missing-maintenance')
                elif kind=='fifo':os.mkfifo(path,0o600)
                elif kind=='directory':path.mkdir()
                else:
                    path.write_bytes(b'preserve' if kind=='data' else b'');path.chmod(0o644 if kind=='mode' else 0o600)
                    if kind=='hardlink':os.link(path,path.with_name('held'))
                    if kind=='parent-mode':path.parent.chmod(0o770)
                    if kind=='parent-link':path.parent.rename(path.parent.with_name('held-parent'));path.parent.symlink_to('held-parent')
                before=path.lstat()
                with self.assertRaises((OSError,ValueError)):
                    with guard.recovery_lease():self.fail('unsafe lease admitted')
                after=path.lstat()
                self.assertEqual((before.st_ino,before.st_mode,before.st_size),(after.st_ino,after.st_mode,after.st_size))

    def test_inherited_fd_is_still_locked_and_open_after_nested_context(self):
        code = '''import fcntl,importlib.util,os,pathlib,subprocess,sys
spec=importlib.util.spec_from_file_location('guard',sys.argv[1]);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
g=m.Guard(pathlib.Path(sys.argv[2]),os.getuid())
fd=os.open(g.lease,os.O_RDWR);os.dup2(fd,9)
if fd!=9:os.close(fd)
fcntl.flock(9,fcntl.LOCK_EX)
with g.recovery_lease(True): pass
os.fstat(9)
other=os.open(g.lease,os.O_RDONLY)
try:
 try:fcntl.flock(other,fcntl.LOCK_SH|fcntl.LOCK_NB)
 except BlockingIOError:pass
 else:raise AssertionError('parent release lease was unlocked')
finally:os.close(other)
os.close(9)
with g.recovery_lease():pass
'''
        result=subprocess.run([sys.executable,'-c',code,str(SOURCE),str(self.root)],capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr)

    def test_new_independent_ssh_units_block_writer_stop(self):
        for operation in ('apply','commit','rollback'):
            with self.subTest(operation=operation):
                calls=[]
                def runner(*args):
                    calls.append(args)
                    return types.SimpleNamespace(returncode=0,stdout='panel-ssh-'+operation+'-'+'a'*32+'.service loaded active running\n' if args[0]=='list-units' else '',stderr='')
                self.guard.runner=runner
                with self.assertRaisesRegex(ValueError,'independent panel job'):self.guard.stop_writers()
                self.assertFalse(any(c[0]=='stop' and 'panel-executor.service' in c for c in calls))

    def test_similarly_named_foreign_units_are_not_claimed(self):
        def runner(*args):
            text='panel-ssh-apply-not-a-panel-id.service loaded active running\n' if args[0]=='list-units' else 'inactive' if args[0]=='show' else ''
            return types.SimpleNamespace(returncode=0,stdout=text,stderr='')
        self.guard.runner=runner;self.guard.stop_writers()


if __name__ == '__main__': unittest.main()
