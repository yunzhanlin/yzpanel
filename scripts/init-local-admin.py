#!/usr/bin/env python3
"""Initialize the dedicated local development panel and keep credentials private."""
import json, os, pathlib, secrets, subprocess, urllib.request
base=pathlib.Path(os.environ.get('PANEL_DEV_HOME','/Volumes/MacSSD/MacData/PanelDev'))
url='http://127.0.0.1:19100'
http=urllib.request.build_opener(urllib.request.ProxyHandler({}))
with http.open(url+'/api/bootstrap',timeout=10) as r: status=json.load(r)
if status['initialized']:
    print('Administrator already initialized; existing credentials preserved.')
    raise SystemExit(0)
token=subprocess.check_output([str(base/'tools/lima/bin/limactl'),'shell','--workdir=/workspace','panel-dev','sudo','cat','/var/lib/panel/bootstrap-token'],text=True).strip()
password=secrets.token_urlsafe(24)
data=json.dumps({'username':'admin','password':password,'token':token}).encode()
req=urllib.request.Request(url+'/api/bootstrap',data=data,headers={'Content-Type':'application/json','Origin':url},method='POST')
with http.open(req,timeout=15) as r:
    if r.status!=201: raise RuntimeError('Unexpected initialization response')
private=base/'private';private.mkdir(mode=0o700,exist_ok=True)
for name,body in [
 ('access.json',json.dumps({'url':url,'username':'admin','password':password},indent=2)+'\n'),
 ('登录信息.md',f'# 本地开发面板登录信息\n\n地址：{url}\n\n用户名：`admin`\n\n密码：`{password}`\n\n此文件仅用于当前 Mac 上的独立开发环境，权限为 600。\n')]:
    fd=os.open(private/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w') as f:f.write(body)
print('Initialized administrator. Credentials saved in external SSD private/access.json and 登录信息.md (mode 600).')
