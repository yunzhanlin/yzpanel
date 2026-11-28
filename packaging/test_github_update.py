import copy
import importlib.util
import io
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import types
import unittest
from unittest.mock import patch

HERE=pathlib.Path(__file__).parent
spec=importlib.util.spec_from_file_location('github_update',HERE/'github-update.py')
update=importlib.util.module_from_spec(spec);spec.loader.exec_module(update)


def release(version='0.1.0-dev.717-m750'):
    name='panel-'+version+'-linux-amd64.tar.gz';prefix='https://github.com/yunzhanlin/yzpanel/releases/download/v'+version+'/'
    return {'tag_name':'v'+version,'draft':False,'prerelease':True,'assets':[{'name':n,'size':size,'state':'uploaded','browser_download_url':prefix+n}for n,size in [(name,128),(name+'.manifest',200),(name+'.sig',64)]]}


class GitHubUpdateTests(unittest.TestCase):
    def test_distinct_asset_identity_latest_and_no_downgrade(self):
        current='0.1.0-dev.716-m749'
        data=[release('0.1.0-dev.999-m900'),release('0.1.0-dev.1000-m901'),release()]
        chosen=update.select_release(data,'amd64',current)
        self.assertEqual(chosen['version'],'0.1.0-dev.1000-m901');self.assertTrue(chosen['update_available'])
        self.assertFalse(update.select_release([release()],'amd64','0.1.0')['update_available'])
        for mutate in [lambda x:x['assets'][0].update(browser_download_url='https://evil.invalid/code'),lambda x:x['assets'][2].update(size=63),lambda x:x['assets'].append(copy.deepcopy(x['assets'][0]))]:
            bad=release();mutate(bad)
            with self.assertRaises(ValueError):update.select_release([bad],'amd64',current)
        with self.assertRaises(ValueError):update.select_release([release()],'arm64',current)
        draft=release();draft['draft']=True
        with self.assertRaises(ValueError):update.select_release([draft],'amd64',current)

    def test_fixed_https_and_download_bounds(self):
        for url in ['http://github.com/a','https://evil.invalid/a','https://user:secret@github.com/a','https://github.com:8443/a','https://github.com/a#fragment']:
            with self.assertRaises(ValueError):update.validate_https(url,update.DOWNLOAD_HOSTS)
        with tempfile.TemporaryDirectory()as directory:
            path=pathlib.Path(directory)/'asset'
            with patch.object(update,'open_release',return_value=io.BytesIO(b'12345')):
                with self.assertRaisesRegex(ValueError,'bounds'):update.fetch('https://github.com/a',path,4,10)
            path.unlink()
            with patch.object(update,'open_release',return_value=io.BytesIO(b'12')):
                with self.assertRaisesRegex(ValueError,'size mismatch'):update.fetch('https://github.com/a',path,4,10)

    def test_lost_dispatch_reply_keeps_original_and_never_redispatches(self):
        with tempfile.TemporaryDirectory()as directory:
            base=pathlib.Path(directory);store=base/'state';store.mkdir(mode=0o700);source=base/'source';source.mkdir();shutil.copy2(HERE/'github-update.py',source/'github-update.py');shutil.copy2(HERE/'signed-release.py',source/'signed-release.py');key=base/'public';shutil.copy2(HERE/'release-signing.pub',key)
            selected=update.select_release([release()],'amd64','0.1.0-dev.716-m749')
            with patch.object(update,'STORE',store),patch.object(update,'TRUST_KEY',key),patch.object(update,'__file__',str(source/'github-update.py')),patch.object(update,'safe_store'),patch.object(update,'check',return_value=selected)as check,patch.object(update.subprocess,'run',side_effect=OSError('reply lost'))as dispatch:
                with self.assertRaises(OSError):update.start()
                original=update.read_current_job();self.assertEqual(original['phase'],'accepted')
                raw=(store/original['id']/'state.json').read_bytes()
                again=update.start();self.assertTrue(again['reused_original']);self.assertEqual(again['job']['id'],original['id']);self.assertEqual(dispatch.call_count,1);self.assertEqual(check.call_count,1)
                self.assertEqual(raw,(store/original['id']/'state.json').read_bytes())

    def test_invalid_signature_never_reaches_preflight_or_install(self):
        with tempfile.TemporaryDirectory()as directory:
            base=pathlib.Path(directory);store=base/'state';store.mkdir(mode=0o700);job='a'*32;work=store/job;work.mkdir(mode=0o700)
            for n,p in [('runner.py',HERE/'github-update.py'),('signed-release.py',HERE/'signed-release.py'),('release-signing.pub',HERE/'release-signing.pub')]:shutil.copy2(p,work/n)
            selected=update.select_release([release()],'amd64','0.1.0-dev.716-m749')
            record={'id':job,'repository':update.REPOSITORY,'phase':'accepted','unit':'yzpanel-update-'+job+'.service','release':selected,'runner_sha256':update.sha(work/'runner.py'),'verifier_sha256':update.sha(work/'signed-release.py'),'key_sha256':update.sha(work/'release-signing.pub')};update.write_json(work/'state.json',record)
            def fetch(url,path,size,limit):path.write_bytes(b'x'*size)
            with patch.object(update,'STORE',store),patch.object(update,'safe_store'),patch.dict(os.environ,{'INVOCATION_ID':'b'*32}),patch.object(update.subprocess,'check_output',return_value=str(os.getpid())),patch.object(update,'installed_version',return_value=selected['current']),patch.object(update,'fetch',side_effect=fetch),patch.object(update.subprocess,'run',side_effect=subprocess.CalledProcessError(1,['verify']))as run:
                with self.assertRaises(subprocess.CalledProcessError):update.run(job)
                self.assertEqual(run.call_count,1);self.assertEqual(run.call_args.args[0][2],'verify');self.assertEqual(update.read_json(work/'state.json')['phase'],'failed')
                self.assertTrue((work/'installer.log').exists())

    def test_success_only_runs_update_mode_and_preserves_original_state(self):
        with tempfile.TemporaryDirectory()as directory:
            store=pathlib.Path(directory);job='c'*32;work=store/job;work.mkdir(mode=0o700)
            for n,p in [('runner.py',HERE/'github-update.py'),('signed-release.py',HERE/'signed-release.py'),('release-signing.pub',HERE/'release-signing.pub')]:shutil.copy2(p,work/n)
            selected=update.select_release([release()],'amd64','0.1.0-dev.716-m749')
            record={'id':job,'repository':update.REPOSITORY,'phase':'accepted','unit':'yzpanel-update-'+job+'.service','release':selected,'runner_sha256':update.sha(work/'runner.py'),'verifier_sha256':update.sha(work/'signed-release.py'),'key_sha256':update.sha(work/'release-signing.pub')};update.write_json(work/'state.json',record)
            def fetch(url,path,size,limit):path.write_bytes(b'x'*size)
            with patch.object(update,'STORE',store),patch.object(update,'safe_store'),patch.dict(os.environ,{'INVOCATION_ID':'d'*32}),patch.object(update.subprocess,'check_output',return_value=str(os.getpid())),patch.object(update,'installed_version',side_effect=[selected['current'],selected['current'],selected['version']]),patch.object(update,'fetch',side_effect=fetch),patch.object(update.subprocess,'run',return_value=types.SimpleNamespace(returncode=0))as run:
                result=update.run(job);self.assertEqual(result['phase'],'succeeded');self.assertEqual(run.call_count,3)
                commands=[c.args[0]for c in run.call_args_list];self.assertEqual(commands[0][2],'verify');self.assertIn('--updates-only',commands[1]);self.assertIn('--preflight-only',commands[1]);self.assertIn('--updates-only',commands[2])
                self.assertTrue((work/'state.json').exists());self.assertTrue((work/'installer.log').exists());self.assertTrue(all(not(work/n).exists()for n in selected['assets']))


    def test_web_request_reopens_original_after_success_without_network_or_dispatch(self):
        with tempfile.TemporaryDirectory() as directory:
            store=pathlib.Path(directory);job='d'*32;request='e'*32;work=store/job;work.mkdir(mode=0o700)
            selected=update.select_release([release()],'amd64','0.1.0-dev.716-m749')
            record={'id':job,'repository':update.REPOSITORY,'phase':'succeeded','release':selected}
            update.write_json(work/'state.json',record);update.write_json(store/('request-'+request+'.json'),{'id':job})
            raw=(work/'state.json').read_bytes()
            with patch.object(update,'STORE',store),patch.object(update,'safe_store'),patch.object(update,'installed_version',return_value=selected['version']),patch.object(update,'check',side_effect=AssertionError('network repeated')),patch.object(update.subprocess,'run',side_effect=AssertionError('dispatch repeated')):
                result=update.start(request,selected['version'],selected['current']);self.assertTrue(result['reused_original']);self.assertEqual(result['job']['id'],job)
                with self.assertRaisesRegex(ValueError,'payload changed'):update.start(request,'0.1.0-dev.718-m751',selected['current'])
            self.assertEqual(raw,(work/'state.json').read_bytes())

    def test_web_stale_checked_release_refuses_before_writing_any_job(self):
        with tempfile.TemporaryDirectory() as directory:
            store=pathlib.Path(directory);selected=update.select_release([release()],'amd64','0.1.0-dev.716-m749')
            with patch.object(update,'STORE',store),patch.object(update,'safe_store'),patch.object(update,'installed_version',return_value=selected['current']),patch.object(update,'check',return_value=selected):
                with self.assertRaisesRegex(ValueError,'checked release changed'):update.start('f'*32,'0.1.0-dev.718-m751',selected['current'])
            self.assertEqual(sorted(p.name for p in store.iterdir()),['lock'])


class InstallUpdaterTests(unittest.TestCase):
    def test_owned_command_idempotency_and_foreign_key_rejection(self):
        spec=importlib.util.spec_from_file_location('install_updater',HERE/'install-updater.py');helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)
        with tempfile.TemporaryDirectory()as directory:
            root=pathlib.Path(directory);source=root/'source';(source/'updater').mkdir(parents=True);shutil.copy2(HERE/'release-signing.pub',source/'updater/release-signing.pub')
            (root/'srv/panel/sites').mkdir(parents=True);sentinel=root/'srv/panel/sites/unchanged';sentinel.write_bytes(b'original website')
            helper.install(root,source);helper.install(root,source);self.assertEqual(sentinel.read_bytes(),b'original website');self.assertEqual((root/'usr/local/sbin/yzpanel-update').read_bytes(),helper.COMMAND_BYTES)
            key=root/'etc/panel/release-signing.pub';key.write_bytes(b'foreign key')
            with self.assertRaisesRegex(ValueError,'cannot be silently replaced'):helper.install(root,source)
            self.assertEqual(key.read_bytes(),b'foreign key')


if __name__=='__main__':unittest.main()
