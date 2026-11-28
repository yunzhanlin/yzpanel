import pathlib, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


class SSHRecoveryUnits(unittest.TestCase):
    def test_runtime_retry_cannot_order_itself_before_ssh_reload(self):
        timer=(ROOT/'dev/panel-ssh-recovery.timer').read_text()
        self.assertIn('Unit=panel-ssh-runtime-recovery.service',timer)
        runtime=(ROOT/'dev/panel-ssh-runtime-recovery.service').read_text()
        unit=runtime.split('[Service]',1)[0]
        self.assertNotIn('Before=',unit)
        self.assertNotIn('Requires=ssh',unit)
        self.assertNotIn('After=ssh',unit)
        boot=(ROOT/'dev/panel-ssh-recovery.service').read_text()
        self.assertIn('Before=ssh.service ssh.socket fail2ban.service panel-firewall.service shutdown.target',boot)
        self.assertIn('WantedBy=multi-user.target',boot)
        for key in ('ExecStart=/opt/panel/bin/panel-executor --recover-ssh-changes','NoNewPrivileges=true','ProtectSystem=strict','ReadWritePaths=/etc/ssh /etc/panel /etc/fail2ban /var/lib/panel-executor /run'):
            self.assertIn(key,runtime);self.assertIn(key,boot)


if __name__=='__main__':unittest.main()
