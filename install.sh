#!/usr/bin/env bash
set -euo pipefail
umask 077
YES=0
SERVER_IP=''
PANEL_PORT=''
while (($#));do
 case "$1" in
  --yes) YES=1;shift;;
  --ip) SERVER_IP="${2:?server IPv4 required}";shift 2;;
  --port) PANEL_PORT="${2:?port required}";shift 2;;
  --help) echo 'Usage: sudo bash install.sh [--yes --ip SERVER_IP] [--port PORT]';exit 0;;
  *) echo 'Unknown installer option' >&2;exit 2;;
 esac
done
[[ $(id -u) == 0 && $(uname -s) == Linux ]] || { echo 'Run this installer as root on Debian 12.' >&2;exit 1; }
source /etc/os-release
[[ "$ID-${VERSION_ID:-}" == debian-12 ]] || { echo 'This preview installer is verified for Debian 12 only.' >&2;exit 1; }
for path in /etc/panel-release /opt/panel/current /var/lib/panel/panel.db /etc/panel /etc/nginx/nginx.conf /etc/apache2/apache2.conf /etc/httpd/conf/httpd.conf /etc/mysql/my.cnf /var/lib/mysql /var/www /www/wwwroot /www/server/panel /srv/panel/sites /srv/panel/mysql /srv/panel/mariadb;do
 if [[ -e "$path" || -L "$path" ]];then echo 'Existing panel or web/database environment detected. Use Settings > Check updates in the existing panel; no files changed.' >&2;exit 1;fi
done
if ((YES==0));then
 [[ -r /dev/tty ]] || { echo 'Interactive terminal required, or use --yes --ip SERVER_IP.' >&2;exit 1; }
 read -r -p 'Install yzpanel in /opt/panel on this clean server? [y/N] ' answer </dev/tty
 [[ "$answer" == y || "$answer" == Y ]] || exit 0
fi
if [[ -z "$SERVER_IP" ]];then
 SERVER_IP="$(hostname -I | awk '{print $1}')"
 if ((YES==0));then read -r -p "Server IPv4 [$SERVER_IP]: " answer </dev/tty;SERVER_IP="${answer:-$SERVER_IP}";fi
fi
[[ -n "$SERVER_IP" ]] || { echo 'Server IPv4 required: --ip SERVER_IP' >&2;exit 1; }
if ! command -v python3 >/dev/null || ! command -v openssl >/dev/null || [[ ! -s /etc/ssl/certs/ca-certificates.crt ]];then
 apt-get update
 apt-get install -y --no-install-recommends python3 openssl ca-certificates
fi
WORK="$(mktemp -d /var/lib/yzpanel-install.XXXXXXXX)"
chmod 0700 "$WORK"
python3 - "$WORK" "$SERVER_IP" "$PANEL_PORT" <<'YZPANEL_PYTHON'
#!/usr/bin/python3
"""Fresh-install bootstrap embedded in the public one-command installer."""
import hashlib
import http.cookiejar
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import socket
import subprocess
import sys
import urllib.parse
import urllib.request

REPO = 'yunzhanlin/yzpanel'
KEY = b'-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAQ37E/wSmzoSuVoSZiGSMAFyVkBFAMgGUNnXNU/JqhcY=\n-----END PUBLIC KEY-----\n'
KEY_SHA = '020caff21d9d7af7d4f14539b0a858fced9ce57087aa3dfc73ac49e882dda78f'
VERIFIER_SHA = 'f538ed24d556cb7313dd5a8e05df3eaf85a85f96a6beb7bd2e3cb2e7ca29bfd1'
HOSTS = {'api.github.com', 'github.com', 'release-assets.githubusercontent.com', 'objects.githubusercontent.com'}

def https(url):
    p=urllib.parse.urlsplit(url)
    if p.scheme!='https' or p.hostname not in HOSTS or p.username or p.password or p.port not in (None,443) or p.fragment:raise ValueError('unexpected installer download URL')

class Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        https(newurl);return super().redirect_request(req,fp,code,msg,headers,newurl)

def client():return urllib.request.build_opener(urllib.request.ProxyHandler({}),Redirect())

def fetch(url,path,size,limit):
    https(url);count=0
    with client().open(urllib.request.Request(url,headers={'User-Agent':'yzpanel-install'}),timeout=45)as response,path.open('xb')as out:
        while block:=response.read(1024*1024):
            count+=len(block)
            if count>limit or count>size:raise ValueError('installer asset exceeds limit')
            out.write(block)
        out.flush();os.fsync(out.fileno())
    if count!=size:raise ValueError('incomplete installer download')

def choose(data,arch):
    found=[]
    for r in data:
        match=re.fullmatch(r'v(\d+)\.(\d+)\.(\d+)(?:-dev\.(\d+)-m(\d+))?',r.get('tag_name',''))
        if not match or r.get('draft'):continue
        a,b,c,d,m=match.groups();version=r['tag_name'][1:];name='panel-'+version+'-linux-'+arch+'.tar.gz';wanted=[name,name+'.manifest',name+'.sig','signed-release.py'];assets={}
        for asset in r.get('assets',[]):
            n=asset.get('name')
            if n not in wanted:continue
            expected='https://github.com/'+REPO+'/releases/download/'+r['tag_name']+'/'+n
            if n in assets or asset.get('browser_download_url')!=expected or asset.get('state')!='uploaded':raise ValueError('invalid installer asset identity')
            size=asset.get('size');limit=500*1024*1024 if n==name else 131072 if n=='signed-release.py' else 512
            if type(size)is not int or not 0<size<=limit or n.endswith('.sig')and size!=64:raise ValueError('invalid installer asset size')
            assets[n]={'url':expected,'size':size,'limit':limit}
        if len(assets)==4:found.append(((int(a),int(b),int(c),int(d is None),int(d or 0),int(m or 0)),version,name,assets))
    if not found:raise ValueError('no complete signed release for this architecture')
    return max(found,key=lambda x:x[0])[1:]

def port_number(value):
    if value:
        p=int(value)
        if not 1024<=p<=65535 or p in {19100,19101,19102,19443}:raise ValueError('invalid panel port')
        with socket.socket()as s:s.bind(('0.0.0.0',p))
        return p
    for _ in range(100):
        p=20000+secrets.randbelow(40000)
        if p in {19100,19101,19102,19443}:continue
        try:
            with socket.socket()as s:s.bind(('0.0.0.0',p))
            return p
        except OSError:pass
    raise ValueError('no unused panel port')

def public_entry(ip,port):
    credentials=json.loads(Path('/etc/panel/first-login.json').read_text())
    jar=http.cookiejar.CookieJar();opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPCookieProcessor(jar));headers={'Origin':'http://127.0.0.1:19100','Content-Type':'application/json'}
    def api(path,method='GET',body=None):
        req=urllib.request.Request('http://127.0.0.1:19100/api'+path,method=method,headers=headers,data=None if body is None else json.dumps(body).encode())
        with opener.open(req,timeout=60)as res:return json.load(res)
    session=api('/login','POST',{'username':credentials['username'],'password':credentials['password']});headers['X-CSRF-Token']=session['csrf']
    access=api('/panel-access');entry=access['http_entry']
    if not re.fullmatch('[A-Za-z0-9]{8,10}',entry) or entry!=credentials['entry']:raise ValueError('generated entry does not match credentials')
    access.update(domain='',https_enabled=False,http_enabled=True,http_ip=ip,http_port=port,certificate_id='')
    api('/panel-access','PUT',access)
    actual=api('/panel-access')
    if not actual['http_enabled'] or actual['http_ip']!=ip or actual['http_port']!=port or actual['http_entry']!=entry:raise ValueError('public panel entry not confirmed')
    api('/logout','POST',{})
    return 'http://'+ip+':'+str(port)+'/'+entry+'/',credentials

def main():
    os.umask(0o077)
    work=Path(sys.argv[1]).resolve(strict=True);ip=str(ipaddress.IPv4Address(sys.argv[2]));port=port_number(sys.argv[3])
    if ipaddress.ip_address(ip).is_unspecified or ipaddress.ip_address(ip).is_loopback or ipaddress.ip_address(ip).is_multicast:raise ValueError('a server IPv4 address is required')
    if Path('/etc/panel-release').exists()or Path('/opt/panel/current').exists():raise ValueError('existing panel: update from panel settings')
    arch={'x86_64':'amd64','aarch64':'arm64'}.get(platform.machine());url='https://api.github.com/repos/'+REPO+'/releases?per_page=20'
    with client().open(urllib.request.Request(url,headers={'User-Agent':'yzpanel-install'}),timeout=45)as response:raw=response.read(2*1024*1024+1)
    if len(raw)>2*1024*1024:raise ValueError('release metadata exceeds limit')
    version,name,assets=choose(json.loads(raw),arch)
    print('Downloading yzpanel '+version,flush=True)
    for n,a in assets.items():fetch(a['url'],work/n,a['size'],a['limit'])
    if hashlib.sha256((work/'signed-release.py').read_bytes()).hexdigest()!=VERIFIER_SHA or hashlib.sha256(KEY).hexdigest()!=KEY_SHA:raise ValueError('installer verifier or trust key changed')
    (work/'release-signing.pub').write_bytes(KEY)
    args=['/usr/bin/python3',str(work/'signed-release.py')];key=['--public-key',str(work/'release-signing.pub')]
    print('Verifying signed installation package',flush=True)
    subprocess.run(args+['verify',str(work/name)]+key,check=True)
    print('Installing panel',flush=True)
    with(work/'install.log').open('xb')as log:subprocess.run(args+['install',str(work/name)]+key,check=True,stdout=log,stderr=subprocess.STDOUT)
    address,credentials=public_entry(ip,port)
    if sys.stdout.isatty():
        print('Installation complete. Panel: '+address,flush=True)
        print('Username: '+credentials['username']);print('Password: '+credentials['password'])
    else:print('Credentials: /etc/panel/first-login.json (root only)')
    print('Allow TCP port '+str(port)+' in your cloud security group.')
    for n in [*assets,'release-signing.pub']:
        (work/n).unlink()

if __name__=='__main__':
    try:main()
    except Exception as e:print('Installation stopped: '+str(e)+'; private receipt and log retained.',file=sys.stderr);sys.exit(1)

YZPANEL_PYTHON
# Preserve the private installer log/receipt; never print it or upload it.
