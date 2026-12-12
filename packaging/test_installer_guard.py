import copy
import importlib.util
import json
import os
import pathlib
import tempfile
import shlex
import subprocess
import sqlite3
import types
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('guard', pathlib.Path(__file__).with_name('installer-guard.py'))
g = importlib.util.module_from_spec(spec); spec.loader.exec_module(g)

class GuardTests(unittest.TestCase):
    def test_installed_security_check_matches_executor_primary_group(self):
        guard = g.Guard(pathlib.Path('/'))
        executable = pathlib.Path('/opt/panel/releases/0.1.0-dev.312/bin/panel-executor')
        for flag in ('--check-security-apps-recovery', '--check-intrusion-startup-history', '--check-intrusion-migration-history', '--check-intrusion-factory-retirement'):
            with self.subTest(flag=flag), patch.object(g.grp, 'getgrnam', return_value=types.SimpleNamespace(gr_gid=994)) as lookup, patch.object(g.subprocess, 'run') as run:
                guard.run_installed_security_checker(executable, flag)
                lookup.assert_called_once_with('panel')
                run.assert_called_once_with([str(executable), flag], capture_output=True, text=True, timeout=10, group=994)
        with patch.object(g.grp, 'getgrnam', side_effect=KeyError), patch.object(g.subprocess, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'installed panel group is unavailable'):
                guard.run_installed_security_checker(executable, '--check-security-apps-recovery')
            run.assert_not_called()

    def migration_directory(self):
        path=self.guard.path('/var/lib/panel-executor/intrusion-migration-workers')
        path.mkdir(mode=0o700,parents=True)
        return path

    def migration_checker(self):
        release=pathlib.Path(self.guard.fingerprint()['release'])
        checker=release/'bin/panel-executor'
        checker.parent.mkdir();checker.write_text('#!/bin/sh\n');checker.chmod(0o700)
        return release,checker

    def test_migration_history_requires_distinct_compatible_checker(self):
        self.migration_directory();release,checker=self.migration_checker()
        for status in (0,1,2):
            with self.subTest(status=status),patch.object(g.subprocess,'run',return_value=types.SimpleNamespace(returncode=status)) as run:
                if status==0:self.assertTrue(self.guard.intrusion_update_ready(release))
                else:
                    with self.assertRaisesRegex(ValueError,'invalid intrusion migration history'):self.guard.intrusion_update_ready(release)
                run.assert_called_once_with([str(checker),'--check-intrusion-migration-history'],capture_output=True,text=True,timeout=10)
        self.assertFalse(self.guard.record.exists());self.assertEqual(self.calls,[])

    def test_migration_checker_unknown_or_timeout_precedes_package_changes(self):
        self.migration_directory();release,checker=self.migration_checker()
        for failure in (subprocess.TimeoutExpired([str(checker)],10),OSError('fixture unavailable')):
            with self.subTest(failure=type(failure).__name__),patch.object(g.subprocess,'run',side_effect=failure):
                with self.assertRaisesRegex(ValueError,'migration checker could not finish'):self.begin()
                self.assertFalse(self.guard.record.exists());self.assertFalse(self.guard.writing.exists());self.assertEqual(self.calls,[])

    def test_migration_without_compatibility_history_is_not_absence(self):
        self.migration_directory();release,checker=self.migration_checker()
        with patch.object(g.subprocess,'run',return_value=types.SimpleNamespace(returncode=0)):
            with self.assertRaisesRegex(ValueError,'lacks original compatibility directory'):self.guard.access_update_ready(release)
        self.assertEqual(self.calls,[]);self.assertFalse(self.guard.record.exists())

    def retirement_directory(self, location='state'):
        path=self.guard.path('/var/lib/panel-executor/intrusion-factory-retired' if location=='state' else '/etc/panel/security-apps/intrusion-startup-closures')
        path.mkdir(mode=0o700,parents=True)
        return path

    def test_retirement_or_closure_requires_new_fixed_capability(self):
        for location in ('state','security','both'):
            with self.subTest(location=location):
                paths=[self.retirement_directory(x) for x in (('state','security') if location=='both' else (location,))]
                release,checker=self.migration_checker()
                for status in (0,1,2):
                    with self.subTest(status=status),patch.object(g.subprocess,'run',return_value=types.SimpleNamespace(returncode=status)) as run:
                        if status==0:self.assertTrue(self.guard.intrusion_update_ready(release))
                        else:
                            with self.assertRaisesRegex(ValueError,'invalid intrusion factory retirement'):self.guard.intrusion_update_ready(release)
                        run.assert_called_once_with([str(checker),'--check-intrusion-factory-retirement'],capture_output=True,text=True,timeout=10)
                checker.unlink();checker.parent.rmdir()
                for path in paths:path.rmdir()
        self.assertEqual(self.calls,[]);self.assertFalse(self.guard.record.exists());self.assertFalse(self.guard.writing.exists())

    def test_retirement_without_installed_checker_is_not_absence(self):
        for location in ('state','security'):
            with self.subTest(location=location):
                path=self.retirement_directory(location)
                with patch.object(g.subprocess,'run') as run:
                    with self.assertRaises(ValueError):self.guard.intrusion_update_ready()
                    run.assert_not_called()
                path.rmdir()
        self.assertEqual(self.calls,[]);self.assertFalse(self.guard.record.exists())

    def test_retirement_unknown_or_timeout_precedes_installer_changes(self):
        self.retirement_directory();release,checker=self.migration_checker()
        for failure in (subprocess.TimeoutExpired([str(checker)],10),OSError('private unavailable checker')):
            with self.subTest(kind=type(failure).__name__),patch.object(g.subprocess,'run',side_effect=failure) as run:
                with self.assertRaisesRegex(ValueError,'factory retirement checker could not finish'):self.begin()
                run.assert_called_once_with([str(checker),'--check-intrusion-factory-retirement'],capture_output=True,text=True,timeout=10)
                self.assertFalse(self.guard.record.exists());self.assertFalse(self.guard.writing.exists());self.assertFalse(self.guard.mask.is_symlink());self.assertEqual(self.calls,[])

    def test_retirement_and_closure_bad_types_rejected_before_checker(self):
        for location in ('state','security'):
            path=self.retirement_directory(location);path.rmdir()
            for kind in ('file','symlink','fifo','public-directory'):
                with self.subTest(location=location,kind=kind):
                    if kind=='file':path.write_bytes(b'{')
                    elif kind=='symlink':path.symlink_to('missing-original')
                    elif kind=='fifo':os.mkfifo(path,0o600)
                    else:
                        path.mkdir(mode=0o755);path.chmod(0o755)
                    with patch.object(g.subprocess,'run') as run:
                        with self.assertRaises(ValueError):self.begin()
                        run.assert_not_called()
                    self.assertFalse(self.guard.record.exists());self.assertFalse(self.guard.writing.exists());self.assertEqual(self.calls,[])
                    if kind=='public-directory':path.rmdir()
                    else:path.unlink()

    def test_retirement_history_change_during_checker_is_rejected(self):
        release,checker=self.migration_checker()
        for location in ('state','security'):
            path=self.retirement_directory(location)
            def changed(*args,**kwargs):
                path.rename(path.with_name(path.name+'.original'))
                path.mkdir(mode=0o700)
                return types.SimpleNamespace(returncode=0)
            with self.subTest(location=location),patch.object(g.subprocess,'run',side_effect=changed):
                with self.assertRaisesRegex(ValueError,'path changed during inspection'):self.guard.intrusion_update_ready(release)
            self.assertTrue(path.with_name(path.name+'.original').is_dir())
            path.rmdir();path.with_name(path.name+'.original').rmdir()
        self.assertEqual(self.calls,[]);self.assertFalse(self.guard.record.exists())

    def test_retirement_arrival_after_checker_cannot_be_ignored(self):
        path=self.retirement_directory('state');release,checker=self.migration_checker()
        closure=self.guard.path('/etc/panel/security-apps/intrusion-startup-closures')
        def changed(*args,**kwargs):
            closure.mkdir(mode=0o700,parents=True)
            return types.SimpleNamespace(returncode=0)
        # The complete security parent exists, so its named absence is observed.
        closure.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        with patch.object(g.subprocess,'run',side_effect=changed):
            with self.assertRaisesRegex(ValueError,'path changed during inspection'):self.guard.intrusion_update_ready(release)
        self.assertEqual(self.calls,[]);self.assertFalse(self.guard.record.exists())

    def test_target_factory_namespace_blocks_before_package_changes(self):
        parent=self.guard.path('/var/lib/panel-executor');parent.mkdir(mode=0o700,parents=True)
        path=parent/'intrusion-migration-factory'
        for kind in ('directory','file','symlink','fifo'):
            with self.subTest(kind=kind):
                if kind=='directory':path.mkdir(mode=0o700)
                elif kind=='file':path.write_bytes(b'{')
                elif kind=='symlink':path.symlink_to('missing-original')
                else:os.mkfifo(path,0o600)
                with patch.object(g.subprocess,'run') as run:
                    with self.assertRaisesRegex(ValueError,'target configuration blocks update'):self.begin()
                    run.assert_not_called()
                self.assertFalse(self.guard.record.exists());self.assertFalse(self.guard.writing.exists());self.assertEqual(self.calls,[])
                if kind=='directory':path.rmdir()
                else:path.unlink()

    def test_migration_directory_unknown_types_rejected_without_opening(self):
        path=self.migration_directory();path.rmdir()
        for kind in ('file','symlink','fifo','public-directory'):
            with self.subTest(kind=kind):
                if kind=='file':path.write_bytes(b'{')
                elif kind=='symlink':path.symlink_to('absent-original')
                elif kind=='fifo':os.mkfifo(path,0o600)
                else:path.mkdir(mode=0o755)
                with patch.object(g.subprocess,'run') as run:
                    with self.assertRaises(ValueError):self.guard.intrusion_update_ready()
                    run.assert_not_called()
                if kind=='public-directory':path.rmdir()
                else:path.unlink()

    def test_migration_parent_change_during_readonly_check_rejected(self):
        path=self.migration_directory();release,checker=self.migration_checker()
        def changed(*args,**kwargs):
            path.rename(path.with_name('original-retained'))
            path.mkdir(mode=0o700)
            return types.SimpleNamespace(returncode=0)
        with patch.object(g.subprocess,'run',side_effect=changed):
            with self.assertRaisesRegex(ValueError,'path changed during inspection'):self.guard.intrusion_update_ready(release)
        self.assertTrue(path.with_name('original-retained').is_dir());self.assertEqual(self.calls,[])

    def test_active_migration_helper_or_observer_not_stopped_with_resident_writers(self):
        for unit in ('panel-intrusion-migrate-'+'a'*32+'.service','panel-intrusion-backend-observe-'+'b'*32+'-'+'c'*32+'.service'):
            with self.subTest(unit=unit):
                calls=[]
                def runner(*args):
                    calls.append(args)
                    return types.SimpleNamespace(returncode=0,stdout=unit+' loaded active running original operation\n' if args[0]=='list-units' else '')
                self.guard.runner=runner
                with self.assertRaisesRegex(ValueError,'independent panel job is active'):self.guard.stop_writers()
                self.assertEqual(calls[0],('stop','panel.service'))
                self.assertEqual(len(calls),2)
                self.assertFalse(any(args[0] in ('kill','restart','reset-failed') for args in calls))

    def test_startup_history_requires_compatible_installed_checker(self):
        root = self.guard.path('/etc/panel/security-apps')
        (root / 'intrusion-startup-retired').mkdir(mode=0o700, parents=True)
        (root / 'intrusion-backend-operations').mkdir(mode=0o700)
        release = self.guard.path('/opt/panel/releases/0.1.0-dev.312')
        checker = release / 'bin/panel-executor'
        checker.parent.mkdir()
        checker.write_text('#!/bin/sh\n')
        checker.chmod(0o700)
        for status in (0, 2):
            with self.subTest(status=status), patch.object(g.subprocess, 'run', return_value=types.SimpleNamespace(returncode=status)) as run:
                if status == 0:
                    self.assertTrue(self.guard.intrusion_update_ready(release))
                else:
                    with self.assertRaisesRegex(ValueError, 'invalid intrusion startup history'):
                        self.guard.intrusion_update_ready(release)
                run.assert_called_once_with([str(checker), '--check-intrusion-startup-history'], capture_output=True, text=True, timeout=10)
        (root / 'intrusion.pending.json').write_text('still pending')
        with patch.object(g.subprocess, 'run') as run:
            with self.assertRaisesRegex(ValueError, 'unfinished or unknown intrusion recovery'):
                self.guard.intrusion_update_ready(release)
            run.assert_not_called()

    def test_unclosed_startup_retirement_blocks_update(self):
        root = self.guard.path('/etc/panel/security-apps')
        root.mkdir(mode=0o700, parents=True)
        self.assertFalse(self.guard.intrusion_update_ready())
        retired = root / 'intrusion-startup-retired'
        retired.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, 'startup retirement blocks update'):
            self.guard.intrusion_update_ready()
        self.assertTrue(retired.is_dir())

    def test_restore_cleanup_blocks_update_until_original_completion(self):
        self.guard.db.parent.mkdir(parents=True,exist_ok=True)
        for job_state,receipt_state,allowed in [('cleanup_pending','pending',False),('failed','pending',False),('failed','invalid',False),('failed',None,False),('failed','completed',True)]:
            with self.subTest(job_state=job_state,receipt=receipt_state):
                with sqlite3.connect(self.guard.db) as db:
                    db.executescript('DROP TABLE IF EXISTS mysql_jobs; DROP TABLE IF EXISTS mysql_restore_cleanup; CREATE TABLE mysql_jobs(state TEXT); CREATE TABLE mysql_restore_cleanup(state TEXT);')
                    db.execute('INSERT INTO mysql_jobs VALUES(?)',(job_state,));db.execute('INSERT INTO mysql_restore_cleanup VALUES(?)',(receipt_state,))
                self.guard.db.chmod(0o600)
                if allowed:self.guard.database_update_ready()
                else:
                    with self.assertRaisesRegex(ValueError,'pending.*(panel task|MySQL restore cleanup)'):self.guard.database_update_ready()
                self.assertEqual(self.calls,[]);self.assertFalse(self.guard.record.exists())
    def test_schedule_runs_must_be_terminal_before_upgrade(self):
        self.guard.db.parent.mkdir(parents=True,exist_ok=True)
        for state in ('queued','running','needs_attention','unknown',None,'succeeded','failed','skipped'):
            with self.subTest(state=state):
                with sqlite3.connect(self.guard.db) as db:
                    db.executescript('DROP TABLE IF EXISTS schedule_runs;CREATE TABLE schedule_runs(id TEXT,state TEXT,job_id TEXT,log TEXT);')
                    db.execute('INSERT INTO schedule_runs VALUES(?,?,?,?)',('original-run',state,'original-lower-job','original log'))
                self.guard.db.chmod(0o600)
                before=self.guard.db.read_bytes()
                if state in ('succeeded','failed','skipped'):self.guard.database_update_ready()
                else:
                    with self.assertRaisesRegex(ValueError,'schedule run'):self.guard.database_update_ready()
                self.assertEqual(self.guard.db.read_bytes(),before)
                self.assertEqual(self.calls,[]);self.assertFalse(self.guard.record.exists())

    def test_schedule_pending_blocks_begin_before_any_installer_mutation(self):
        self.guard.db.parent.mkdir(parents=True,exist_ok=True)
        with sqlite3.connect(self.guard.db) as db:
            db.execute('CREATE TABLE schedule_runs(id TEXT,state TEXT)')
            db.execute("INSERT INTO schedule_runs VALUES('original','queued')")
        self.guard.db.chmod(0o600);before=self.guard.db.read_bytes()
        with self.assertRaisesRegex(ValueError,'schedule run'):self.begin()
        self.assertEqual(self.guard.db.read_bytes(),before)
        self.assertFalse(self.guard.record.exists());self.assertFalse(self.guard.writing.exists());self.assertFalse(self.guard.mask.exists());self.assertEqual(self.calls,[])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.root = pathlib.Path(self.temp.name).resolve()
        self.proc = self.root / 'proc'; self.boot = self.proc / 'sys/kernel/random/boot_id'
        self.boot.parent.mkdir(parents=True); self.boot.write_text('11111111-1111-1111-1111-111111111111')
        self.active = 'inactive'; self.enabled = 'enabled'; self.calls = []
        self.guard = g.Guard(self.root, os.getuid(), self.runner, self.proc)
        self.guard.mask.parent.mkdir(parents=True)
        release = self.guard.path('/opt/panel/releases/0.1.0-dev.312'); release.mkdir(parents=True)
        (release / 'RELEASE').write_text('PANEL_VERSION=0.1.0-dev.312\n')
        self.guard.path('/opt/panel/current').symlink_to(release)
        self.guard.path('/etc/panel-release').write_text('version=0.1.0-dev.312\n')
        self.guard.prepare_lease(); self.pid(1234, 1234, 80)

    def tearDown(self): self.temp.cleanup()

    def pid(self, pid, sid, start, state='S'):
        p = self.proc / str(pid); p.mkdir(exist_ok=True)
        fields = ['0'] * 30; fields[0] = state; fields[1] = '1'; fields[2] = str(sid); fields[3] = str(sid); fields[19] = str(start)
        (p / 'stat').write_text(str(pid) + ' (package child with ) name) ' + ' '.join(fields))

    def dead_owner(self): (self.proc / '1234/stat').unlink()

    def runner(self, *args):
        self.calls.append(args)
        if args[0] == 'enable' and args[-1] == 'nginx.service': self.enabled = 'enabled'
        if args[0] == 'disable' and args[-1] == 'nginx.service': self.enabled = 'disabled'
        if args[0] == 'start' and args[-1] == 'nginx.service': self.active = 'active'
        if args[0] == 'stop' and args[-1] == 'nginx.service': self.active = 'inactive'
        stdout = self.active if args[0] == 'show' else ('masked' if self.guard.mask.is_symlink() else self.enabled) if args[0] == 'is-enabled' else ''
        return types.SimpleNamespace(stdout=stdout, stderr='', returncode=0)

    def begin(self): return self.guard.begin(1234, '0.1.0-dev.313')

    def test_pending_nginx_tuning_blocks_update_without_touching_evidence(self):
        pending = self.guard.path('/var/lib/panel-executor/nginx-performance/pending.json')
        pending.parent.mkdir(parents=True, mode=0o700)
        pending.write_text('original tuning evidence')
        with self.assertRaisesRegex(ValueError, 'Nginx performance configuration'):
            self.begin()
        self.assertEqual(pending.read_text(), 'original tuning evidence')
        self.assertEqual(self.calls, [])
        self.assertFalse(self.guard.record.exists())
        self.assertFalse(self.guard.writing.exists())
        self.assertFalse(self.guard.mask.is_symlink())

    def test_pending_ssh_is_rejected_before_package_guard_or_service_changes(self):
        release=pathlib.Path(self.guard.fingerprint()['release'])
        executable=release/'bin/panel-executor';executable.parent.mkdir();executable.write_text('#!/bin/sh\nexit 1\n');executable.chmod(0o755)
        journal=self.guard.path('/var/lib/panel-executor/ssh-config-changes');self.guard.mkdir(journal);journal.chmod(0o700)
        for timed_out in (False,True):
            with self.subTest(timeout=timed_out):
                response=types.SimpleNamespace(returncode=1)
                with patch.object(g.subprocess,'run',side_effect=subprocess.TimeoutExpired([str(executable),'--check-ssh-changes'],10) if timed_out else None,return_value=response) as checker:
                    with self.assertRaisesRegex(ValueError,'SSH recovery'):self.begin()
                    self.assertEqual(checker.call_args.args[0],[str(executable),'--check-ssh-changes'])
                self.assertEqual(self.calls,[]);self.assertFalse(self.guard.record.exists());self.assertFalse(self.guard.writing.exists());self.assertFalse(self.guard.mask.is_symlink())

    def test_preallocated_receipt_is_durable_before_mask_publication(self):
        self.begin(); r = self.guard.load()
        self.assertEqual(r['intent'], {'active':'inactive','enabled':'enabled'})
        self.assertEqual(self.guard.link_token(self.guard.mask), r['mask_token'])
        self.assertEqual(r['state'], 'masked'); self.assertFalse(self.guard.staging(r).is_symlink())
        self.assertEqual(self.guard.record.stat().st_mode & 0o777, 0o600)

    def test_dead_session_recovers_stopped_and_autostart_intents(self):
        for enabled in ('enabled', 'disabled'):
            with self.subTest(enabled=enabled):
                self.enabled = enabled; self.pid(1234,1234,80); self.begin(); self.dead_owner()
                self.assertIn('recovered', self.guard.recover())
                self.assertFalse(self.guard.mask.is_symlink()); self.assertFalse(self.guard.record.exists())
                self.assertEqual((self.active,self.enabled), ('inactive',enabled))

    def test_surviving_package_child_blocks_even_after_parent_dies(self):
        self.begin(); self.dead_owner(); self.pid(1235,1234,81)
        self.assertIn('child still active', self.guard.recover()); self.assertTrue(self.guard.mask.is_symlink())
        (self.proc/'1235/stat').unlink(); self.assertIn('recovered', self.guard.recover())

    def test_zombie_is_terminal_but_pid_reuse_cannot_finish(self):
        self.begin(); self.pid(1234,1234,81)
        with self.assertRaisesRegex(ValueError,'identity'): self.guard.finish(1234)
        self.pid(1234,1234,81,'Z'); self.assertIn('recovered',self.guard.recover())

    def test_reboot_recovers_persistent_mask_with_original_intent(self):
        self.begin(); self.boot.write_text('22222222-2222-2222-2222-222222222222')
        self.assertIn('recovered', self.guard.recover()); self.assertEqual(self.active,'inactive')

    def test_release_mutation_phase_is_not_claimed_recovered(self):
        self.begin(); self.guard.handoff(1234); self.dead_owner(); self.calls=[]
        with self.assertRaisesRegex(ValueError,'full transaction'): self.guard.recover()
        self.assertTrue(self.guard.mask.is_symlink()); self.assertEqual(self.calls,[])

    def test_original_marker_change_blocks_automatic_and_abort_cleanup(self):
        self.begin(); self.guard.path('/etc/panel-release').write_text('external')
        with self.assertRaisesRegex(ValueError,'release changed'): self.guard.finish(1234,abort=True)
        self.dead_owner()
        with self.assertRaisesRegex(ValueError,'full transaction'): self.guard.recover()
        self.assertTrue(self.guard.mask.is_symlink())

    def test_replaced_mask_is_retained(self):
        self.begin(); r=self.guard.load(); hold=self.guard.mask.parent/'own-original'; self.guard.mask.rename(hold); self.guard.mask.symlink_to('/dev/null'); replacement=self.guard.mask.lstat().st_ino; self.dead_owner()
        with self.assertRaisesRegex(ValueError,'identity changed'): self.guard.recover()
        self.assertEqual(self.guard.mask.lstat().st_ino,replacement); self.assertTrue(hold.is_symlink()); self.assertEqual(self.guard.load(),r)

    def test_mask_missing_from_masked_phase_refused(self):
        self.begin(); self.guard.mask.unlink(); self.dead_owner()
        with self.assertRaisesRegex(ValueError,'disappeared'): self.guard.recover()
        self.assertTrue(self.guard.record.exists())

    def test_prepared_before_publish_interruption_recovers(self):
        self.begin(); r=self.guard.load(); staged=self.guard.staging(r); self.guard.mask.rename(staged); r['state']='prepared'; self.guard.save(r); self.dead_owner()
        self.assertIn('recovered',self.guard.recover()); self.assertFalse(staged.is_symlink())

    def test_prepared_after_publish_interruption_recovers_both_links(self):
        self.begin(); r=self.guard.load(); r['state']='prepared'; self.guard.save(r); os.link(self.guard.mask,self.guard.staging(r),follow_symlinks=False); self.dead_owner()
        self.assertIn('recovered',self.guard.recover()); self.assertFalse(self.guard.staging(r).is_symlink())

    def test_restoring_after_unmask_interruption_is_idempotent(self):
        self.begin(); r=self.guard.load(); r['state']='restoring'; self.guard.save(r); self.guard.mask.unlink(); self.dead_owner()
        self.assertIn('recovered',self.guard.recover()); self.assertFalse(self.guard.record.exists())

    def test_history_written_before_receipt_cleanup_is_idempotent(self):
        self.begin(); r=self.guard.load(); r['state']='restoring'; self.guard.save(r); self.guard.mask.unlink()
        history=self.guard.directory/('website-'+r['nonce']+'.json'); history.write_text(json.dumps(dict(r,result='recovered'))); history.chmod(0o600); self.dead_owner()
        self.assertIn('recovered',self.guard.recover()); self.assertFalse(self.guard.record.exists())

    def test_private_record_hardlink_and_writable_parent_refused(self):
        self.begin(); os.link(self.guard.record,self.root/'own-link'); self.dead_owner()
        with self.assertRaisesRegex(ValueError,'unsafe installer file'): self.guard.recover()
        (self.root/'own-link').unlink(); self.guard.directory.chmod(0o777)
        with self.assertRaisesRegex(ValueError,'unsafe installer parent'): self.guard.recover()

    def test_active_site_does_not_get_a_mask(self):
        self.active='active'; self.enabled='disabled'; self.begin(); self.dead_owner()
        self.assertFalse(self.guard.mask.is_symlink()); self.assertIn('recovered',self.guard.recover()); self.assertEqual((self.active,self.enabled),('active','disabled'))

    def test_foreign_service_override_refused_before_receipt(self):
        self.guard.mask.write_text('operator custom service')
        with self.assertRaisesRegex(ValueError,'override'): self.begin()
        self.assertFalse(self.guard.record.exists()); self.assertEqual(self.guard.mask.read_text(),'operator custom service')

    def test_bootstrap_refuses_foreign_files_and_recovers_identical_partial_copy(self):
        self.guard.mkdir(self.guard.code.parent); self.guard.code.write_text('foreign')
        with self.assertRaisesRegex(ValueError,'foreign'): self.guard.bootstrap(pathlib.Path(g.__file__))
        self.guard.code.write_bytes(pathlib.Path(g.__file__).read_bytes()); self.guard.bootstrap(pathlib.Path(g.__file__))
        self.assertTrue(self.guard.receipt.exists()); self.assertEqual(self.guard.service.read_bytes(),g.SERVICE)
        self.guard.service.write_text('operator edit')
        with self.assertRaisesRegex(ValueError,'changed'): self.guard.bootstrap(pathlib.Path(g.__file__))

    def test_private_mysql_backup_root_preserves_existing_backup_bytes_and_identity(self):
        base = self.guard.path('/var/backups/panel/mysql'); base.mkdir(parents=True)
        base.chmod(0o755); server = base / 'original-server'; server.mkdir(mode=0o700)
        backup = server / 'original.sql'; backup.write_bytes(b'original SQL bytes\n'); backup.chmod(0o600)
        inode = base.stat().st_ino; child_inode = backup.stat().st_ino
        self.guard.private_mysql_backup_root(); self.guard.private_mysql_backup_root()
        self.assertEqual(base.stat().st_mode & 0o777, 0o700)
        self.assertEqual(base.stat().st_ino, inode)
        self.assertEqual(backup.stat().st_ino, child_inode)
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        self.assertEqual(backup.read_bytes(), b'original SQL bytes\n')

    def test_private_mysql_backup_root_rejects_relative_ancestor_and_final_links(self):
        for ancestor in (True, False):
            with self.subTest(ancestor=ancestor), tempfile.TemporaryDirectory(dir=self.root) as temporary:
                root = pathlib.Path(temporary); guard = g.Guard(root, os.getuid(), self.runner, self.proc)
                parent = root / 'var/backups'; parent.mkdir(parents=True)
                if ancestor:
                    target = parent / 'original-panel'; target.mkdir(); (target/'mysql').mkdir()
                    (parent/'panel').symlink_to('original-panel')
                    leaf = target/'mysql'
                else:
                    (parent/'panel').mkdir(); leaf = parent/'panel/original-mysql'; leaf.mkdir()
                    (parent/'panel/mysql').symlink_to('original-mysql')
                leaf.chmod(0o755)
                with self.assertRaises((OSError, ValueError)): guard.private_mysql_backup_root()
                self.assertEqual(leaf.stat().st_mode & 0o777, 0o755)

    def test_private_mysql_backup_root_rejects_writable_parent_and_regular_leaf(self):
        base = self.guard.path('/var/backups/panel/mysql'); base.mkdir(parents=True); base.chmod(0o755)
        parent = base.parent; parent.chmod(0o777)
        with self.assertRaisesRegex(ValueError, 'unsafe'): self.guard.private_mysql_backup_root()
        self.assertEqual(base.stat().st_mode & 0o777, 0o755)
        parent.chmod(0o755); base.rmdir(); base.write_bytes(b'unknown original file')
        with self.assertRaises(OSError): self.guard.private_mysql_backup_root()
        self.assertEqual(base.read_bytes(), b'unknown original file')

    def test_all_private_backup_roots_preserve_original_children(self):
        saved = {}
        for family in ('mysql', 'sites', 'mariadb'):
            base = self.guard.path('/var/backups/panel/' + family)
            base.mkdir(parents=True); base.chmod(0o755)
            child = base / 'original'; child.mkdir(mode=0o700)
            file = child / 'original.backup'; file.write_bytes((family + ' private bytes').encode()); file.chmod(0o600)
            saved[family] = (base.stat().st_ino, child.stat().st_ino, file.stat().st_ino, file.read_bytes())
        report = self.guard.private_backup_roots(); self.guard.private_backup_roots()
        self.assertEqual(set(report), {'mysql', 'sites', 'mariadb', 'recovery-exports'})
        for family, (root_inode, child_inode, file_inode, raw) in saved.items():
            base = self.guard.path('/var/backups/panel/' + family); child = base / 'original'; file = child / 'original.backup'
            self.assertEqual((base.stat().st_ino, base.stat().st_mode & 0o777), (root_inode, 0o700))
            self.assertEqual((child.stat().st_ino, child.stat().st_mode & 0o777), (child_inode, 0o700))
            self.assertEqual((file.stat().st_ino, file.stat().st_mode & 0o777, file.read_bytes()), (file_inode, 0o600, raw))

    def test_new_private_backup_families_refuse_links_and_foreign_entries(self):
        for family in ('sites', 'mariadb', 'recovery-exports'):
            for boundary in ('ancestor', 'leaf', 'writable', 'file'):
                with self.subTest(family=family, boundary=boundary), tempfile.TemporaryDirectory(dir=self.root) as temporary:
                    root = pathlib.Path(temporary); guard = g.Guard(root, os.getuid(), self.runner, self.proc)
                    parent = root / 'var/backups'; parent.mkdir(parents=True)
                    if boundary == 'ancestor':
                        original = parent / 'original-panel'; original.mkdir(); leaf = original / family; leaf.mkdir()
                        (parent / 'panel').symlink_to('original-panel')
                    else:
                        (parent / 'panel').mkdir(); leaf = parent / 'panel' / family
                        if boundary == 'leaf':
                            original = parent / 'panel' / ('original-' + family); original.mkdir(); leaf.symlink_to(original.name); leaf = original
                        elif boundary == 'file': leaf.write_bytes(b'foreign original')
                        else: leaf.mkdir(); leaf.parent.chmod(0o777)
                    before = leaf.lstat()
                    with self.assertRaises((OSError, ValueError)): guard.private_backup_root(family)
                    after = leaf.lstat(); self.assertEqual((before.st_ino, before.st_mode), (after.st_ino, after.st_mode))
                    if boundary == 'file': self.assertEqual(leaf.read_bytes(), b'foreign original')
        with self.assertRaisesRegex(ValueError, 'invalid backup family'): self.guard.private_backup_root('../foreign')

    def test_recovery_export_root_preserves_existing_private_material_and_refuses_wider_mode(self):
        base = self.guard.path('/var/backups/panel/recovery-exports')
        self.guard.private_backup_root('recovery-exports')
        child = base / 'existing'; child.write_bytes(b'original cipher'); child.chmod(0o600)
        before = (base.stat().st_ino, child.stat().st_ino, child.read_bytes())
        self.guard.private_backup_root('recovery-exports')
        self.assertEqual(before, (base.stat().st_ino, child.stat().st_ino, child.read_bytes()))
        base.chmod(0o755)
        with self.assertRaisesRegex(ValueError, 'not repaired'): self.guard.private_backup_root('recovery-exports')
        self.assertEqual(base.stat().st_mode & 0o777, 0o755)

    def test_command_failure_retains_restoring_receipt(self):
        self.begin(); self.dead_owner()
        def failed(*args): return types.SimpleNamespace(returncode=1,stdout='',stderr='real systemctl failure')
        self.guard.runner=failed
        with self.assertRaisesRegex(ValueError,'command failed'): self.guard.recover()
        self.assertEqual(self.guard.load()['state'],'restoring')

class ExecutorOwnershipPreservationTests(unittest.TestCase):
    def test_real_installer_chown_preserves_private_child_identity(self):
        script = pathlib.Path(__file__).with_name('install.sh').read_text()
        commands = [shlex.split(line.strip()) for line in script.splitlines()
                    if line.strip().startswith('chown ') and line.strip().endswith(' /var/lib/panel-executor')]
        self.assertEqual(len(commands), 1)
        with tempfile.TemporaryDirectory() as temporary:
            parent = pathlib.Path(temporary)
            child = parent / 'recovery-imports' / 'original'
            child.mkdir(parents=True, mode=0o700)
            archive = child / 'collection.prset.age'
            archive.write_bytes(b'original ciphertext')
            archive.chmod(0o600)
            before = archive.stat()
            command = commands[0]
            command[command.index('root:panel')] = f'{os.getuid()}:{os.getgid()}'
            command[-1] = str(parent)
            subprocess.run(command, check=True, capture_output=True)
            after = archive.stat()
            self.assertEqual((before.st_ino, before.st_dev, before.st_mtime_ns, before.st_ctime_ns,
                              before.st_uid, before.st_gid, before.st_mode),
                             (after.st_ino, after.st_dev, after.st_mtime_ns, after.st_ctime_ns,
                              after.st_uid, after.st_gid, after.st_mode))
            self.assertEqual(archive.read_bytes(), b'original ciphertext')

if __name__ == '__main__': unittest.main()
