#!/usr/bin/env python3
"""Verify official MySQL binary archives before they enter the runtime catalog."""
import pathlib,urllib.request,urllib.parse,subprocess,json,hashlib,re,html,concurrent.futures,time,os
root=pathlib.Path(os.environ.get('PANEL_MYSQL_VERIFY_ROOT','/var/cache/panel-source-verification/mysql'));root.mkdir(parents=True,exist_ok=True)
only=os.environ.get('PANEL_MYSQL_VERIFY_ONLY','')
home=root/'gnupg';home.mkdir(mode=0o700,exist_ok=True)
http=urllib.request.build_opener(urllib.request.ProxyHandler({}))
def fetch(url,path):
 if not path.name.endswith('.part'):
  with http.open(url,timeout=90) as r:path.write_bytes(r.read(1024*1024))
  return
 # The CDN supports byte ranges. Each completed piece can be resumed and the
 # final archive still must pass the official detached signature and SHA-256.
 url=url.replace('https://dev.mysql.com/get/Downloads/','https://cdn.mysql.com/Downloads/')
 with http.open(urllib.request.Request(url,headers={'Range':'bytes=0-0'}),timeout=30) as r:
  assert r.status==206;size=int(r.headers['Content-Range'].split('/')[1])
 assert size<=1536*1024*1024
 start=path.stat().st_size if path.exists() else 0
 assert start<=size
 pieces=path.with_suffix('.pieces');pieces.mkdir(exist_ok=True)
 ranges=[(offset,min(offset+4*1024*1024,size)-1) for offset in range(start,size,4*1024*1024)]
 def piece(bounds):
  lo,hi=bounds;target=pieces/f'{lo}-{hi}'
  if target.exists() and target.stat().st_size==hi-lo+1:return target
  for attempt in range(5):
   try:
    req=urllib.request.Request(url,headers={'Range':f'bytes={lo}-{hi}'})
    with http.open(req,timeout=35) as r:
     assert r.status==206 and r.headers['Content-Range']==f'bytes {lo}-{hi}/{size}'
     data=r.read(hi-lo+2);assert len(data)==hi-lo+1
    target.write_bytes(data);return target
   except Exception:
    if attempt==4:raise
    time.sleep(attempt+1)
 with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
  for i,_ in enumerate(pool.map(piece,ranges),1):
   if i%16==0:print(path.name,'verified ranges',i,'/',len(ranges),flush=True)
 with path.open('ab') as out:
  for lo,hi in ranges:
   out.write((pieces/f'{lo}-{hi}').read_bytes())
 assert path.stat().st_size==size
with http.open('https://dev.mysql.com/doc/refman/8.4/en/checking-gpg-signature.html',timeout=45) as r:page=r.read().decode()
plain=html.unescape(re.sub('<[^>]*>','',page));key=re.search(r'-----BEGIN PGP PUBLIC KEY BLOCK-----.*?-----END PGP PUBLIC KEY BLOCK-----',plain,re.S).group(0)
key='\n'.join(line.strip() for line in key.splitlines())+'\n';keyfile=root/'official-build-key.asc';keyfile.write_text(key)
shown=subprocess.check_output(['gpg','--homedir',str(home),'--batch','--with-colons','--show-keys',str(keyfile)],text=True,stderr=subprocess.DEVNULL)
fingerprint=next(line.split(':')[9] for line in shown.splitlines() if line.startswith('fpr:'))
assert fingerprint=='BCA43417C3B485DD128EC6D4B7B3B788A8D3785C',fingerprint
subprocess.run(['gpg','--homedir',str(home),'--batch','--import',str(keyfile)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
manifest=[]
for version,series in [('8.4.11','8.4'),('8.0.46','8.0')]:
 for arch in ['arm64','amd64']:
  if only and only!=f'{version}:{arch}':continue
  platform='linux-glibc2.28-aarch64' if arch=='arm64' else ('linux-glibc2.28-x86_64-minimal' if series=='8.4' else 'linux-glibc2.28-x86_64')
  filename=f'mysql-{version}-{platform}.tar.xz';archive=root/filename
  url=f'https://dev.mysql.com/get/Downloads/MySQL-{series}/{filename}'
  sig=root/(filename+'.asc');fetch('https://dev.mysql.com/downloads/gpg/?'+urllib.parse.urlencode({'file':filename,'p':23}),sig)
  if not archive.exists():
   print('Downloading official archive:',filename,flush=True)
   part=root/(filename+'.part');fetch(url,part);part.replace(archive)
  result=subprocess.run(['gpg','--homedir',str(home),'--batch','--status-fd','1','--verify',str(sig),str(archive)],capture_output=True,text=True,check=True)
  signer=next(line.split()[2] for line in result.stdout.splitlines() if line.startswith('[GNUPG:] VALIDSIG '));assert signer==fingerprint
  digest=hashlib.sha256()
  with archive.open('rb') as f:
   while block:=f.read(1024*1024):digest.update(block)
  entry={'version':version,'series':series,'architecture':arch,'filename':filename,'url':url,'sha256':digest.hexdigest(),'bytes':archive.stat().st_size,'signer_fingerprint':signer}
  manifest.append(entry);print('VERIFIED',json.dumps(entry),flush=True)
  (root/'verified.json').write_text(json.dumps(manifest,indent=2))
