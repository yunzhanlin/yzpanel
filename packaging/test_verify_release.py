import hashlib
import pathlib
import subprocess
import tempfile
import unittest


VERIFY = pathlib.Path(__file__).with_name('verify-release.sh')


class InstalledReleaseVerificationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        files = {
            'RELEASE': 'PANEL_FORMAT=1\nPANEL_VERSION=0.1.0-dev.250\nPANEL_OS=linux\nPANEL_ARCH=amd64\n',
            'bin/panel': 'panel',
            'bin/panel-executor': 'executor',
            'config/nginx-panel.conf': 'managed nginx',
            'install.sh': 'old installer',
            'verify-release.sh': 'old verifier',
            'first-install.py': 'old first install',
            'web/assets/app.js': 'public web asset',
            'systemd/panel-terminal.service': 'public service definition',
        }
        checksums = []
        for name, body in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body)
            checksums.append(f'{hashlib.sha256(body.encode()).hexdigest()}  {name}')
        (self.root / 'SHA256SUMS').write_text('\n'.join(checksums) + '\n')
        # Model the public release, independently of the caller's private umask.
        for path in (self.root, *self.root.rglob('*')):
            path.chmod(0o755 if path.is_dir() or path.parent.name == 'bin' or path.name in ('install.sh','verify-release.sh','prune-releases.sh') else 0o644)

    def verify(self, *args):
        return subprocess.run(['bash', str(VERIFY), str(self.root), *args], capture_output=True, text=True)

    def test_pruned_installer_only_is_accepted_for_prior_release(self):
        for name in ('install.sh', 'verify-release.sh', 'first-install.py'):
            (self.root / name).unlink()
        self.assertNotEqual(self.verify().returncode, 0)
        self.assertEqual(self.verify('--allow-pruned-installers').returncode, 0)

    def test_missing_or_changed_runtime_still_rejected(self):
        (self.root / 'bin/panel').unlink()
        self.assertNotEqual(self.verify('--allow-pruned-installers').returncode, 0)
        (self.root / 'bin/panel').write_text('tampered')
        self.assertNotEqual(self.verify('--allow-pruned-installers').returncode, 0)

    def test_missing_essential_checksum_rejected(self):
        lines = (self.root / 'SHA256SUMS').read_text().splitlines()
        (self.root / 'SHA256SUMS').write_text('\n'.join(line for line in lines if not line.endswith('  bin/panel')) + '\n')
        self.assertNotEqual(self.verify('--allow-pruned-installers').returncode, 0)

    def test_inaccessible_release_directories_rejected_before_install(self):
        for name in ('.', 'bin', 'web', 'web/assets', 'systemd', 'config'):
            with self.subTest(directory=name):
                path = self.root / name
                path.chmod(0o700)
                try:
                    result = self.verify()
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('release directory permissions', result.stderr)
                finally:
                    path.chmod(0o755)

    def test_unreadable_or_writable_runtime_files_rejected(self):
        for name, mode in (('bin/panel-executor', 0o644), ('web/assets/app.js', 0o600),
                           ('config/nginx-panel.conf', 0o666)):
            with self.subTest(file=name, mode=mode):
                path = self.root / name
                original = path.stat().st_mode & 0o777
                path.chmod(mode)
                try:
                    self.assertNotEqual(self.verify().returncode, 0)
                finally:
                    path.chmod(original)

    def test_writable_or_linked_directory_rejected(self):
        path = self.root / 'web/assets'
        path.chmod(0o777)
        self.assertNotEqual(self.verify().returncode, 0)
        path.chmod(0o755)
        saved = self.root / 'web/saved'
        path.rename(saved)
        path.symlink_to(saved, target_is_directory=True)
        self.assertNotEqual(self.verify().returncode, 0)


if __name__ == '__main__':
    unittest.main()
