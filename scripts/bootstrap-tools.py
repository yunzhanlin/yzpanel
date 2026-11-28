#!/usr/bin/env python3
"""Install isolated, checksum-verified development tools on the external SSD."""
import concurrent.futures, hashlib, json, os, pathlib, subprocess, urllib.request
BASE = pathlib.Path(os.environ.get('PANEL_DEV_HOME', '/Volumes/MacSSD/MacData/PanelDev'))
DOWNLOADS = BASE / 'downloads'
TOOLS = BASE / 'tools'
LIMA_VERSION = '2.2.0'
GO_VERSION = 'go1.27.1'
GO_SHA = 'ee215d57e0ec269c60cc9ceca68e6bda321ba9ee5afe24f4b0988703c2d87d12'

def fetch(url, name):
    dest = DOWNLOADS / name
    if not dest.exists():
        temp = dest.with_suffix(dest.suffix + '.part')
        with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent':'panel-dev-bootstrap'}), timeout=60) as src, temp.open('wb') as out:
            while chunk := src.read(1024 * 1024): out.write(chunk)
        temp.replace(dest)
    return dest

for p in [DOWNLOADS, TOOLS, BASE/'cache', BASE/'lima']: p.mkdir(parents=True, exist_ok=True)
release = f'https://github.com/lima-vm/lima/releases/download/v{LIMA_VERSION}/'
checks = fetch(release+'SHA256SUMS', 'lima-'+LIMA_VERSION+'-SHA256SUMS').read_text()
name = f'lima-{LIMA_VERSION}-Darwin-arm64.tar.gz'
sha = next(line.split()[0] for line in checks.splitlines() if line.split()[-1].lstrip('*') == name)
items = [(release+name,name,sha,TOOLS/'lima'), (f'https://go.dev/dl/{GO_VERSION}.darwin-arm64.tar.gz',f'{GO_VERSION}.darwin-arm64.tar.gz',GO_SHA,TOOLS)]
def install(item):
    url,name,expected,dest=item
    archive=fetch(url,name)
    actual=hashlib.sha256(archive.read_bytes()).hexdigest()
    if actual != expected: raise RuntimeError(f'Checksum mismatch: {name}')
    dest.mkdir(parents=True,exist_ok=True)
    subprocess.run(['tar','-xzf',str(archive),'-C',str(dest)],check=True)
    print('Verified and installed:',name,flush=True)
with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool: list(pool.map(install,items))
(BASE/'toolchain.json').write_text(json.dumps({'go':GO_VERSION,'lima':LIMA_VERSION,'artifacts':[{'file':x[1],'sha256':x[2]} for x in items]},indent=2)+'\n')
