"""The real FTP compiler service must satisfy the existing native boundary."""
import configparser
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class FTPCompilerServiceTests(unittest.TestCase):
    def test_fixed_service_realizes_existing_compiler_kernel_contract(self):
        raw = (ROOT/'dev/panel-ftp-runtime-build.service').read_text()
        parser = configparser.ConfigParser(interpolation=None, strict=True)
        parser.read_string(raw)
        service = parser['Service']
        self.assertEqual(service['ExecStart'], '/opt/panel/bin/panel-executor --build-ftp-runtime')
        # An explicit User=root under systemd 255's PrivateDevices filter
        # loses the capability required to switch to panel-build.
        self.assertNotIn('User', service)
        self.assertEqual(service['PrivateDevices'], 'true')
        self.assertEqual(service['Slice'], 'system.slice')
        self.assertEqual(service['Type'], 'oneshot')
        self.assertEqual(service['KillMode'], 'control-group')
        self.assertEqual(service['CapabilityBoundingSet'], 'CAP_CHOWN CAP_DAC_READ_SEARCH CAP_KILL CAP_SETGID CAP_SETUID')
        self.assertEqual(service['AmbientCapabilities'], '')
        self.assertEqual(service['MemoryMax'], '640M')
        self.assertEqual(service['MemorySwapMax'], '0')
        self.assertEqual(service['TimeoutStartSec'], '10min')
        for name in ['NoNewPrivileges', 'ProtectControlGroups', 'ProtectHome', 'RestrictNamespaces']:
            self.assertEqual(service[name], 'true')
        self.assertEqual(service['ProtectSystem'], 'strict')
        self.assertEqual(service['ReadWritePaths'].split(), ['/var/cache/panel-runtime-build', '/opt/panel/app-modules', '/var/lib/panel-executor/build.lock'])
        self.assertNotIn('/var/lib/panel-executor', service['ReadWritePaths'].split())
        self.assertNotIn('Delegate=', raw)
        self.assertNotIn('ExecStartPre=', raw)

    def test_normal_and_development_delivery_include_fixed_worker(self):
        provision = (ROOT/'dev/provision-app.sh').read_text()
        self.assertIn('panel-app-dependencies@ panel-ftp-runtime-build panel-waf-engine-build@', provision)
        build = (ROOT/'packaging/build-release.sh').read_text()
        install = (ROOT/'packaging/install.sh').read_text()
        self.assertIn('cp "$BUILD_ROOT/dev/"*.service', build)
        self.assertIn('for unit in "$HERE/systemd/"*.service', install)
        self.assertIn('s#/opt/panel/bin/#/opt/panel/current/bin/#g', install)

    def test_package_installer_dispatches_fixed_service_before_validating_result(self):
        source = (ROOT/'internal/executor/app_ftp_runtime_linux.go').read_text()
        entry = source.split('func installPrivateFTPRuntime(ctx context.Context) error {', 1)[1].split('\n}\n', 1)[0]
        self.assertIn('"/usr/bin/systemctl", "start", "panel-ftp-runtime-build.service"', entry)
        # A source build may legitimately outlive the generic 20-second command
        # deadline. The parent dependency context and fixed worker still bound it.
        self.assertIn('RunCommandWithTimeout(ctx, 8*time.Minute, "/usr/bin/systemctl", "start", "panel-ftp-runtime-build.service")', entry)
        self.assertNotIn('RunCommand(ctx,', entry)
        self.assertNotIn('buildCommand(', entry)
        self.assertNotIn('installPrivateFTPRuntime(ctx)', entry)
        self.assertIn('return s.validateFTPRuntime()', entry)
        worker = source.split('func BuildPrivateFTPRuntime() error {', 1)[1].split('\n}\n', 1)[0]
        self.assertLess(worker.index('beginRuntimeCompilerScope()'), worker.index('buildPrivateFTPRuntime(ctx)'))
        self.assertIn('path != "/system.slice/panel-ftp-runtime-build.service"', worker)
        self.assertIn('8*time.Minute', worker.replace(' ', ''))

class FTPDaemonDeliveryTests(unittest.TestCase):
    def test_fixed_daemon_uses_validated_private_runtime_entry(self):
        parser = configparser.ConfigParser(interpolation=None, strict=True)
        parser.read_string((ROOT/'dev/panel-pure-ftpd.service').read_text())
        self.assertEqual(parser['Service']['User'], 'root')
        self.assertEqual(parser['Service']['ExecStart'], '/opt/panel/bin/panel-executor --serve-ftp')
        self.assertEqual(parser['Unit']['Requires'], 'panel-pure-ftpd-recover.service')
        self.assertIn('panel-pure-ftpd-recover.service', parser['Unit']['After'].split())
        self.assertEqual(parser['Service']['NoNewPrivileges'], 'true')
        self.assertEqual(parser['Service']['ProtectSystem'], 'strict')
        self.assertEqual(parser['Service']['RuntimeDirectory'], 'pure-ftpd')
        self.assertEqual(parser['Service']['RuntimeDirectoryMode'], '0700')
        self.assertEqual(parser['Service']['ReadWritePaths'].split(), ['/srv/panel/sites', '/run/pure-ftpd'])

    def test_exact_existing_recovery_entry_is_wired_before_daemon(self):
        parser = configparser.ConfigParser(interpolation=None, strict=True)
        parser.read_string((ROOT/'dev/panel-pure-ftpd-recover.service').read_text())
        self.assertEqual(parser['Service']['ExecStart'], '/opt/panel/bin/panel-executor --recover-ftp')
        self.assertEqual(parser['Service']['RemainAfterExit'], 'yes')
        self.assertEqual(parser['Unit']['Before'], 'panel-pure-ftpd.service')
        main = (ROOT/'cmd/executor/main.go').read_text()
        self.assertIn('validateFTPServiceArguments(os.Args[1:])', main)
        self.assertIn('executor.ServePureFTP()', main)
        self.assertIn('executor.RecoverPureFTP()', main)
        entry = main.split('if ftpServiceEntry {', 1)[1].split('\n\tftpBuildEntry :=', 1)[0]
        self.assertLess(entry.index('validateFTPServiceArguments('), entry.index('executor.ServePureFTP()'))
        self.assertLess(entry.index('upgradeguard.CheckStartup()'), entry.index('executor.ServePureFTP()'))
        self.assertIn('os.Geteuid() != 0', entry)


if __name__ == '__main__':
    unittest.main()
