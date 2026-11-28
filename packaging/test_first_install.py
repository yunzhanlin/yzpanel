import importlib.util
import contextlib
import io
import json
import os
import pathlib
import sqlite3
import tempfile
import unittest
import urllib.error
from unittest import mock

spec = importlib.util.spec_from_file_location('first_install', pathlib.Path(__file__).with_name('first-install.py'))
first = importlib.util.module_from_spec(spec)
spec.loader.exec_module(first)


class FirstInstallTests(unittest.TestCase):
    def test_interactive_guidance_uses_reachable_private_root_and_custom_ssh_port(self):
        self.record()
        first.main()
        class Terminal(io.StringIO):
            def isatty(self): return True
        output = Terminal()
        original = self.output.read_bytes()
        with contextlib.redirect_stdout(output), mock.patch.dict(os.environ, {'SSH_CONNECTION': '192.0.2.1 54321 198.51.100.1 2882'}):
            first.print_login_guidance()
        text = output.getvalue()
        self.assertIn('http://127.0.0.1:19100/', text)
        self.assertIn('http://127.0.0.1:19110/', text)
        self.assertNotIn('http://127.0.0.1:19100/' + self.entry, text)
        self.assertNotIn('http://127.0.0.1:19110/' + self.entry, text)
        self.assertIn('ssh -p 2882 -N -L 127.0.0.1:19110:127.0.0.1:19100', text)
        self.assertIn('/' + self.entry + '/', text)
        self.assertNotIn(json.loads(original)['password'], text)
        self.assertEqual(self.output.read_bytes(), original)

    def test_noninteractive_guidance_never_reads_or_prints_private_details(self):
        value = self.record()
        output = io.StringIO()
        with contextlib.redirect_stdout(output), mock.patch.object(first, 'panel_state', side_effect=AssertionError('CI must not read entry')):
            first.print_login_guidance()
        self.assertIn('sudo cat /etc/panel/first-login.json', output.getvalue())
        for secret in [self.entry, value['password']]:
            self.assertNotIn(secret, output.getvalue())

    def test_guidance_does_not_guess_or_interpolate_untrusted_ssh_port(self):
        class Terminal(io.StringIO):
            def isatty(self): return True
        for connection in ['', 'a b c 0', 'a b c 65536', 'a b c 22;whoami', 'a b c ٢٢']:
            with self.subTest(connection=connection):
                output = Terminal()
                with contextlib.redirect_stdout(output), mock.patch.dict(os.environ, {'SSH_CONNECTION': connection}), mock.patch.object(first, 'panel_state', return_value=(['admin'], self.entry)):
                    first.print_login_guidance()
                self.assertIn('ssh -p SSH_PORT ', output.getvalue())
                self.assertNotIn('whoami', output.getvalue())

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temp.name).resolve()
        self.entry = 'A1b2C3d4E5'
        self.output = self.root / 'first-login.json'
        self.db = self.root / 'panel.db'
        self.token = self.root / 'bootstrap-token'
        self.token.write_text('a' * 64)
        with sqlite3.connect(self.db) as db:
            db.execute('CREATE TABLE users(username TEXT)')
            db.execute('CREATE TABLE panel_access(id INTEGER, http_entry TEXT)')
            db.execute('INSERT INTO panel_access VALUES(1,?)', (self.entry,))
        self.patches = [mock.patch.object(first, key, value) for key, value in
                        [('ROOT', self.root), ('OWNER_UID', os.geteuid()), ('OUTPUT', self.output), ('DB', self.db), ('TOKEN', self.token)]]
        for patch in self.patches:
            patch.start()
        self.open = mock.patch.object(first.urllib.request, 'urlopen', self.initialize)
        self.open.start()
        self.requests = 0

    def tearDown(self):
        self.open.stop()
        for patch in reversed(self.patches):
            patch.stop()
        self.temp.cleanup()

    def initialize(self, request, **kwargs):
        self.requests += 1
        self.assertEqual(json.loads(request.data)['password'], json.loads(self.output.read_text())['password'])
        with sqlite3.connect(self.db) as db:
            db.execute('INSERT INTO users VALUES(?)', (json.loads(request.data)['username'],))
        response = mock.MagicMock()
        response.__enter__.return_value.status = 201
        return response

    def record(self):
        value = {'username': 'admin', 'password': 'Asecure123Password', 'entry': self.entry}
        self.output.write_text(json.dumps(value))
        self.output.chmod(0o600)
        return value

    def test_complete_private_record_precedes_initialization_and_retry_reuses_it(self):
        first.main()
        original = self.output.read_bytes()
        info = self.output.stat()
        self.assertEqual(info.st_mode & 0o777, 0o600)
        self.assertEqual(info.st_nlink, 1)
        self.assertEqual(len(json.loads(original)['password']), 28)
        self.token.unlink()
        first.main()
        self.assertEqual(self.output.read_bytes(), original)
        self.assertEqual(self.output.stat().st_ino, info.st_ino)
        self.assertEqual(self.requests, 1)

    def test_failure_before_publication_never_leaves_partial_final_record(self):
        with mock.patch.object(first.os, 'link', side_effect=OSError('interrupted before publish')):
            with self.assertRaises(OSError):
                first.main()
        self.assertFalse(self.output.exists())
        self.assertEqual(self.requests, 0)
        self.assertEqual(list(self.root.glob('.first-login-*.tmp')), [])
        first.main()
        self.assertEqual(self.requests, 1)

    def test_failure_after_publication_before_post_preserves_exact_credentials(self):
        with mock.patch.object(first.urllib.request, 'urlopen', side_effect=urllib.error.URLError('interrupted')):
            with self.assertRaises(urllib.error.URLError):
                first.main()
        original = self.output.read_bytes()
        first.main()
        self.assertEqual(self.output.read_bytes(), original)

    def test_unknown_post_result_with_committed_admin_does_not_retry_or_rotate(self):
        def uncertain(request, **kwargs):
            self.initialize(request, **kwargs)
            self.token.unlink()
            raise urllib.error.URLError('response lost after commit')
        with mock.patch.object(first.urllib.request, 'urlopen', uncertain):
            with self.assertRaises(urllib.error.URLError):
                first.main()
        original = self.output.read_bytes()
        first.main()
        self.assertEqual(self.requests, 1)
        self.assertEqual(self.output.read_bytes(), original)

    def test_own_alias_from_kill_after_atomic_link_is_recovered(self):
        value = self.record()
        alias = self.root / ('.first-login-' + 'b' * 32 + '.tmp')
        os.link(self.output, alias)
        first.main()
        self.assertFalse(alias.exists())
        self.assertEqual(self.output.stat().st_nlink, 1)
        self.assertEqual(json.loads(self.output.read_text()), value)

    def test_foreign_hard_link_is_preserved_and_not_used(self):
        self.record()
        alias = self.root / 'foreign-secret'
        os.link(self.output, alias)
        with self.assertRaisesRegex(RuntimeError, 'unsafe'):
            first.main()
        self.assertTrue(alias.exists())
        self.assertEqual(self.requests, 0)

    def test_symlink_is_never_followed(self):
        destination = self.root / 'operator-file'
        destination.write_text('keep')
        self.output.symlink_to(destination)
        with self.assertRaises(OSError):
            first.main()
        self.assertEqual(destination.read_text(), 'keep')
        self.assertEqual(self.requests, 0)

    def test_readable_or_writable_by_other_users_is_rejected(self):
        for mode in (0o644, 0o640, 0o666):
            with self.subTest(mode=mode):
                self.record()
                self.output.chmod(mode)
                with self.assertRaisesRegex(RuntimeError, 'unsafe'):
                    first.main()
        self.assertEqual(self.requests, 0)

    def test_corrupt_record_is_not_replaced_or_sent(self):
        self.output.write_text('{partial')
        self.output.chmod(0o600)
        with self.assertRaises(json.JSONDecodeError):
            first.main()
        self.assertEqual(self.output.read_text(), '{partial')
        self.assertEqual(self.requests, 0)

    def test_entry_and_password_mismatch_fail_before_request(self):
        for key, value in [('entry', 'wrong12345'), ('password', 'short'), ('username', '!!')]:
            with self.subTest(key=key):
                credentials = self.record()
                credentials[key] = value
                self.output.write_text(json.dumps(credentials))
                with self.assertRaisesRegex(RuntimeError, 'do not match'):
                    first.main()
        self.assertEqual(self.requests, 0)

    def test_non_ascii_safety_entry_is_rejected(self):
        with sqlite3.connect(self.db) as db:
            db.execute('UPDATE panel_access SET http_entry=?', ('中文12345678',))
        with self.assertRaisesRegex(RuntimeError, 'valid panel entry'):
            first.main()
        self.assertFalse(self.output.exists())

    def test_missing_record_after_admin_commit_requires_recovery(self):
        with sqlite3.connect(self.db) as db:
            db.execute("INSERT INTO users VALUES('admin')")
        with self.assertRaises(FileNotFoundError):
            first.main()
        self.assertFalse(self.output.exists())
        self.assertEqual(self.requests, 0)

    def test_stored_admin_not_present_is_not_considered_success(self):
        self.record()
        with sqlite3.connect(self.db) as db:
            db.execute("INSERT INTO users VALUES('other')")
        with self.assertRaisesRegex(RuntimeError, 'not initialized'):
            first.main()
        self.assertEqual(self.requests, 0)

    def test_missing_database_is_not_created(self):
        self.db.unlink()
        with self.assertRaises(sqlite3.OperationalError):
            first.main()
        self.assertFalse(self.db.exists())

    def test_group_writable_parent_is_rejected_before_record(self):
        self.root.chmod(0o770)
        with self.assertRaisesRegex(RuntimeError, 'unsafe'):
            first.main()
        self.assertFalse(self.output.exists())
        self.root.chmod(0o700)

    def test_external_complete_record_wins_atomic_publication_without_replacement(self):
        original_link = os.link
        winning = None
        def race(source, target, **kwargs):
            nonlocal winning
            winning = self.record()
            original_link(source, target, **kwargs)
        with mock.patch.object(first.os, 'link', race):
            first.main()
        self.assertEqual(json.loads(self.output.read_text()), winning)

    def test_conflict_response_only_succeeds_when_admin_is_committed(self):
        def conflict(request, **kwargs):
            self.initialize(request, **kwargs)
            raise urllib.error.HTTPError(first.BASE, 409, 'initialized', {}, None)
        with mock.patch.object(first.urllib.request, 'urlopen', conflict):
            first.main()
        original = self.output.read_bytes()
        with sqlite3.connect(self.db) as db:
            db.execute('DELETE FROM users')
        with mock.patch.object(first.urllib.request, 'urlopen', side_effect=urllib.error.HTTPError(first.BASE, 409, 'unknown', {}, None)):
            with self.assertRaisesRegex(RuntimeError, 'failed'):
                first.main()
        self.assertEqual(self.output.read_bytes(), original)

    def test_nonroot_cannot_initialize(self):
        with mock.patch.object(first.os, 'geteuid', return_value=first.OWNER_UID + 1):
            with self.assertRaisesRegex(RuntimeError, 'requires root'):
                first.main()
        self.assertEqual(self.requests, 0)


if __name__ == '__main__':
    unittest.main()
