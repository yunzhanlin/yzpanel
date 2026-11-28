#!/usr/bin/env python3
"""Fetch nginx's official release signatures and keys into a dedicated VM cache."""
import pathlib, urllib.request, subprocess, json, hashlib
root=pathlib.Path('/var/cache/panel-source-verification/nginx');root.mkdir(parents=True,exist_ok=True)
home=root/'gnupg';home.mkdir(mode=0o700,exist_ok=True)
http=urllib.request.build_opener(urllib.request.ProxyHandler({}))
def fetch(url,path):
 with http.open(url,timeout=60) as r:path.write_bytes(r.read())
for key in ['arut','pluknet','sb','thresh']:
 path=root/(key+'.key');fetch('https://nginx.org/keys/'+key+'.key',path)
 subprocess.run(['gpg','--homedir',str(home),'--batch','--import',str(path)],check=True,stdout=subprocess.DEVNULL)
manifest=[]
for ver,channel in [('1.30.4','stable'),('1.31.5','mainline')]:
 url='https://nginx.org/download/nginx-'+ver+'.tar.gz';archive=root/('nginx-'+ver+'.tar.gz');sig=pathlib.Path(str(archive)+'.asc')
 fetch(url,archive);fetch(url+'.asc',sig)
 result=subprocess.run(['gpg','--homedir',str(home),'--batch','--status-fd','1','--verify',str(sig),str(archive)],capture_output=True,text=True,check=True)
 valid=next(line.split()[2] for line in result.stdout.splitlines() if line.startswith('[GNUPG:] VALIDSIG '))
 entry={'version':ver,'channel':channel,'url':url,'sha256':hashlib.sha256(archive.read_bytes()).hexdigest(),'signer_fingerprint':valid}
 manifest.append(entry);print(json.dumps(entry),flush=True)
(root/'verified.json').write_text(json.dumps(manifest,indent=2))
