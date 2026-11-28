#!/usr/bin/env python3
"""Read-only deployment preflight. Never stop or replace a foreign listener."""
import json,os,pathlib,re,subprocess,sys
if os.geteuid()!=0:raise SystemExit('入口端口检查需要在开发 VM 内以 root 执行')
selection=pathlib.Path('/etc/panel/nginx/active.json');allowed={'/usr/sbin/nginx'}
if selection.exists():
 active=json.loads(selection.read_text())['id']
 if active!='nginx-system':
  if not re.fullmatch(r'nginx-[0-9]+\.[0-9]+\.[0-9]+',active):raise SystemExit('已登记 Nginx 版本标识无效')
  allowed.add('/opt/panel/runtimes/nginx/'+active.removeprefix('nginx-')+'/sbin/nginx')
result=subprocess.run(['ss','-H','-ltnp','( sport = :80 or sport = :443 )'],text=True,capture_output=True,check=True)
for line in result.stdout.splitlines():
 address=line.split()[3];pids=re.findall(r'pid=(\d+)',line)
 if not pids:raise SystemExit('无法确认端口 '+address+' 的监听进程，部署未执行')
 for pid in pids:
  try:exe=os.readlink('/proc/'+pid+'/exe')
  except FileNotFoundError:raise SystemExit('端口 '+address+' 的进程状态发生变化，请重试部署')
  if exe not in allowed:raise SystemExit('标准网站端口 '+address+' 已被其他程序占用，部署未执行（PID '+pid+'）')
print('标准网站端口检查通过：空闲或由已登记 Nginx 使用')
