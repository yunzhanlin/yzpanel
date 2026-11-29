"""Every delivered executor unit must name an entry accepted by the actual CLI."""
import pathlib
import re
import shlex
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class ExecutorUnitEntryTests(unittest.TestCase):
    def test_all_delivered_executor_selectors_are_registered(self):
        main = (ROOT / 'cmd/executor/main.go').read_text()
        registered = set(re.findall(r'flag\.(?:Bool|String|Int|Int64|Uint|Uint64|Duration|Float64)\("([a-z0-9-]+)"', main))
        self.assertGreater(len(registered), 140)
        checked = 0
        for unit in sorted((ROOT / 'dev').glob('*.service')):
            for line in unit.read_text().splitlines():
                key, separator, value = line.partition('=')
                if not separator or key not in {'ExecStart', 'ExecStartPre', 'ExecStartPost', 'ExecStop', 'ExecStopPost', 'ExecReload'}:
                    continue
                args = shlex.split(value)
                if not args or args[0].lstrip('-+!:@') != '/opt/panel/bin/panel-executor':
                    continue
                checked += 1
                for arg in args[1:]:
                    if arg == '--':
                        break
                    if arg.startswith('--'):
                        self.assertIn(arg[2:].split('=', 1)[0], registered, (unit.name, key, arg))
        self.assertGreater(checked, 50)

    def test_nfs_fixed_roles_use_existing_isolation_and_recovery(self):
        units = {}
        for name, entry in [('panel-nfs-server.service', '--serve-nfs-server'), ('panel-nfs-server-recover.service', '--recover-nfs-server')]:
            text = (ROOT / 'dev' / name).read_text()
            units[name] = text
            self.assertIn('ExecStart=/opt/panel/bin/panel-executor ' + entry + '\n', text)
            self.assertIn('User=root\n', text)
            self.assertIn('NoNewPrivileges=true\n', text)
        self.assertIn('PrivateMounts=true\n', units['panel-nfs-server.service'])
        self.assertIn('Requires=panel-nfs-server-recover.service\n', units['panel-nfs-server.service'])
        self.assertIn('Before=panel-nfs-server.service\n', units['panel-nfs-server-recover.service'])
        main = (ROOT / 'cmd/executor/main.go').read_text()
        entry = main.split('if nfsServiceEntry {', 1)[1].split('\n\tftpServiceEntry :=', 1)[0]
        for call in ['executor.ServeNFSServer()', 'executor.RecoverNFSServer()']:
            self.assertLess(entry.index('validateNFSServiceArguments('), entry.index(call))
            self.assertLess(entry.index('os.Geteuid() != 0'), entry.index(call))
            self.assertLess(entry.index('upgradeguard.CheckStartup()'), entry.index(call))

    def test_client_orders_after_own_server_without_starting_system_rpc(self):
        text = (ROOT / 'dev/panel-nfs@.service').read_text()
        directives = {}
        for line in text.splitlines():
            if line.startswith('#'):
                continue
            key, separator, value = line.partition('=')
            if separator:
                directives.setdefault(key, set()).update(value.split())
        self.assertIn('panel-nfs-server.service', directives.get('After', set()))
        for key in ['After', 'Before', 'Wants', 'Requires']:
            self.assertNotIn('nfs-server.service', directives.get(key, set()))
            self.assertNotIn('rpcbind.service', directives.get(key, set()))
        for key in ['Wants', 'Requires']:
            self.assertNotIn('panel-nfs-server.service', directives.get(key, set()))
        self.assertIn('network-online.target', directives['Wants'])


if __name__ == '__main__':
    unittest.main()
