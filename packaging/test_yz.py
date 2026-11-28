import importlib.util
import io
import contextlib
import pathlib
import tempfile
import unittest
from unittest.mock import patch, Mock
spec=importlib.util.spec_from_file_location('yz',pathlib.Path(__file__).with_name('yz.py'));yz=importlib.util.module_from_spec(spec);spec.loader.exec_module(yz)

class ToolboxTests(unittest.TestCase):
 def access(self):return dict(domain='panel.example.test',port=19443,https_enabled=False,http_enabled=True,http_ip='192.0.2.1',http_port=27727,http_entry='ABCd123456',revision=3,allowed_cidrs=['192.0.2.0/24'])
 def test_menu_direct_aliases_and_no_business_service_commands(self):
  with patch.object(yz.os,'geteuid',return_value=0),patch.object(yz,'run') as run:yz.main(['5']);run.assert_called_once_with('password',False)
  with patch.object(yz.os,'geteuid',return_value=1):
   with self.assertRaises(SystemExit):yz.main(['status'])
  for action in ('start','stop','restart','reload'):
   with patch.object(yz,'info',return_value={'busy_reason':''}),patch.object(yz,'confirm',return_value=True),patch.object(yz,'command') as run:yz.service(action,False);args=run.call_args.args[0];self.assertNotIn('nginx.service',args);self.assertNotIn('mysql.service',args)
 def test_busy_and_cancel_never_change_services(self):
  with patch.object(yz,'info',return_value={'busy_reason':'active'}),patch.object(yz,'command') as run:
   with self.assertRaises(ValueError):yz.service('restart',True)
   run.assert_not_called()
  with patch.object(yz,'confirm',return_value=False),patch.object(yz,'command') as run:yz.service('start',False);run.assert_not_called()
 def test_port_change_uses_original_revision_and_guarded_api_once(self):
  client=Mock();original=self.access();client.call.side_effect=[original,{},dict(original,http_port=28888,revision=4)]
  with patch.object(yz,'api') as manager,patch('builtins.input',return_value='28888'),patch.object(yz,'confirm',return_value=True):
   manager.return_value.__enter__.return_value=client;yz.change_access('port',False)
  self.assertEqual(client.call.call_count,3)
  args=client.call.call_args.args;self.assertEqual(args[0],'/api/panel-access');self.assertEqual(args[1]['revision'],3);self.assertEqual(args[1]['http_entry'],original['http_entry']);self.assertEqual(args[2],'PUT');self.assertEqual(original['http_port'],27727)
 def test_transport_loss_is_not_reposted_and_session_is_revoked(self):
  client=Mock();client.call.side_effect=[self.access(),{},ValueError('lost reply')]
  with patch.object(yz,'api') as manager,patch('builtins.input',return_value='28888'),patch.object(yz,'confirm',return_value=True):
   manager.return_value.__enter__.return_value=client
   with self.assertRaises(ValueError):yz.change_access('port',False)
  self.assertEqual(client.call.call_count,3)
  with patch.object(yz,'local',side_effect=[{'token':'a'*64,'csrf':'b'*64},{}]) as local:
   c=yz.LocalAPI('admin');c.close();self.assertEqual(local.call_args.args,('revoke-session',));self.assertEqual(local.call_args.kwargs,{'value':'a'*64})
 def test_entry_randomness_and_cancel_no_mutation(self):
  client=Mock();original=self.access();client.call.side_effect=[original,{},dict(original,http_entry='changedABC')]
  with patch.object(yz,'api') as manager,patch.object(yz,'confirm',return_value=True):
   manager.return_value.__enter__.return_value=client;yz.change_access('entry',False)
  candidate=client.call.call_args.args[1];self.assertRegex(candidate['http_entry'],r'^[A-Za-z0-9]{10}$');self.assertNotEqual(candidate['http_entry'],original['http_entry'])
 def test_update_release_lock_during_revoke_does_not_mask_original_result(self):
  with patch.object(yz,'local',side_effect=[{'token':'a'*64,'csrf':'b'*64},__import__('subprocess').CalledProcessError(1,['local'])]) as local:
   client=yz.LocalAPI('admin');client.close();self.assertEqual(local.call_count,2)
 def test_existing_foreign_yz_command_not_overwritten(self):
  spec=importlib.util.spec_from_file_location('install',pathlib.Path(__file__).with_name('install-updater.py'));helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)
  with tempfile.TemporaryDirectory() as d:
   root=pathlib.Path(d);source=root/'source';(source/'updater').mkdir(parents=True)
   (source/'updater/release-signing.pub').write_bytes(pathlib.Path(__file__).with_name('release-signing.pub').read_bytes());(source/'updater/yz.py').write_text('# toolkit')
   (root/'usr/local/sbin').mkdir(parents=True);foreign=root/'usr/local/sbin/yz';foreign.write_text('foreign command')
   with self.assertRaises(ValueError):helper.install(root,source)
   self.assertEqual(foreign.read_text(),'foreign command')
 def test_noninteractive_never_prints_entry_and_passwords(self):
  out=io.StringIO()
  with patch.object(yz,'info',return_value={'usernames':['admin'],'access':self.access()}),contextlib.redirect_stdout(out):yz.show_info()
  self.assertNotIn('ABCd123456',out.getvalue())
  with patch.object(yz.sys.stdin,'isatty',return_value=False),patch.object(yz,'local') as local:
   with self.assertRaises(ValueError):yz.run('password',True)
   local.assert_not_called()
