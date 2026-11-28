import hashlib,importlib.util,io,json,pathlib,tempfile,unittest
from unittest.mock import patch
HERE=pathlib.Path(__file__).parent
spec=importlib.util.spec_from_file_location('online_install',HERE/'online-install.py');install=importlib.util.module_from_spec(spec);spec.loader.exec_module(install)
class OnlineInstallTests(unittest.TestCase):
 def test_bootstrap_identity_matches_published_verifier_and_key(self):
  self.assertEqual(hashlib.sha256(install.KEY).hexdigest(),install.KEY_SHA)
  self.assertEqual(hashlib.sha256((HERE/'signed-release.py').read_bytes()).hexdigest(),install.VERIFIER_SHA)
  shell=(HERE.parent/'install.sh').read_text();self.assertIn((HERE/'online-install.py').read_text(),shell)
 def test_signed_assets_only_and_natural_version_selection(self):
  def release(v):
   name='panel-'+v+'-linux-amd64.tar.gz';tag='v'+v
   return {'tag_name':tag,'assets':[{'name':n,'browser_download_url':'https://github.com/yunzhanlin/yzpanel/releases/download/'+tag+'/'+n,'size':size,'state':'uploaded'}for n,size in [(name,128),(name+'.sig',64),(name+'.manifest',158),('signed-release.py',200)]]}
  a=release('0.1.0-dev.999-m900');b=release('0.1.0-dev.1000-m901');self.assertEqual(install.choose([a,b],'amd64')[0],'0.1.0-dev.1000-m901')
  b['assets'][0]['browser_download_url']='https://evil.invalid/package'
  with self.assertRaises(ValueError):install.choose([b],'amd64')
  with self.assertRaises(ValueError):install.choose([a],'arm64')
 def test_https_and_truncated_download_refused(self):
  for url in ['http://github.com/a','https://user:password@github.com/a','https://evil.invalid/a']:
   with self.assertRaises(ValueError):install.https(url)
  class Client:
   def open(self,*a,**k):return io.BytesIO(b'ab')
  with tempfile.TemporaryDirectory()as d,patch.object(install,'client',return_value=Client()):
   with self.assertRaises(ValueError):install.fetch('https://github.com/a',pathlib.Path(d)/'asset',3,10)
 def test_public_entry_uses_normal_login_and_generated_entry_without_rotating(self):
  calls=[];entry='AbCd123456';access={'http_entry':entry,'revision':1}
  class Response(io.BytesIO):pass
  class Client:
   def open(self,req,**kwargs):
    path=req.full_url.split('/api',1)[1];body=json.loads(req.data)if req.data else None;calls.append((path,req.method,body))
    if path=='/login':result={'csrf':'fixture-csrf'}
    elif path=='/panel-access'and req.method=='PUT':access.update(body);result=access
    elif path=='/panel-access':result=access
    elif path=='/logout':result={}
    else:raise AssertionError(path)
    return Response(json.dumps(result).encode())
  credentials={'username':'yz_fixture','password':'only-a-fixture-password','entry':entry}
  with patch.object(install.Path,'read_text',return_value=json.dumps(credentials)),patch.object(install.urllib.request,'build_opener',return_value=Client()):url,out=install.public_entry('192.0.2.10',27727)
  self.assertEqual(url,'http://192.0.2.10:27727/'+entry+'/');self.assertEqual(out,credentials);self.assertEqual(access['http_entry'],entry);self.assertTrue(access['http_enabled']);self.assertFalse(access['https_enabled']);self.assertEqual([x[0]for x in calls],['/login','/panel-access','/panel-access','/panel-access','/logout'])
if __name__=='__main__':unittest.main()
