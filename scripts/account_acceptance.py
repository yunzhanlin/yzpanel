"""Private authenticated MySQL account probes; never persist or print credentials."""
from panel_client import PanelClient,ROOT
import json
CLIENT=r'''
import sys,json,os,pwd,fcntl,subprocess,re
v=json.load(sys.stdin);c=v['credential'];u=pwd.getpwnam('panel-import');fd=os.memfd_create('panel-account-probe',os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
os.write(fd,('[client]\nuser='+c['username']+'\npassword='+c['password']+'\nprotocol=TCP\nhost=127.0.0.1\nport='+str(c['port'])+'\n').encode());os.fchown(fd,u.pw_uid,u.pw_gid);os.fchmod(fd,0o400);fcntl.fcntl(fd,fcntl.F_ADD_SEALS,fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_SEAL)
prefix='/opt/panel/runtimes/mysql/'+v['version']
def drop():os.setgroups([]);os.setgid(u.pw_gid);os.setuid(u.pw_uid)
r=subprocess.run([prefix+'/bin/mysql','--defaults-file=/proc/self/fd/'+str(fd),'--batch','--skip-column-names','--binary-mode','--local-infile=0','--skip-reconnect','--connect-timeout=5','--default-character-set=utf8mb4','--database='+v['database']],input=v['sql'],text=True,capture_output=True,pass_fds=(fd,),preexec_fn=drop,timeout=30,env={'PATH':'/usr/bin:/bin','HOME':'/nonexistent','MYSQL_HISTFILE':'/dev/null','LD_LIBRARY_PATH':prefix+'/lib/private:'+prefix+'/lib'})
os.close(fd);match=re.search(r'ERROR (\d+)',r.stderr);print(json.dumps({'rc':r.returncode,'output':r.stdout.strip(),'error_code':int(match.group(1)) if match else None,'client_user':'panel-import'}))
'''
class AccountAcceptance:
 def __init__(self):self.p=PanelClient()
 def account(self,id):return next(a for a in self.p.api('/databases/accounts') if a['id']==id)
 def credentials(self,id):return self.p.api('/databases/accounts/'+id+'/credentials',{})
 def probe(self,account,database,sql,credential=None):
  server=next(s for s in self.p.api('/databases')['servers'] if s['id']==account['server_id'])
  v={'credential':credential or self.credentials(account['id']),'version':server['release_id'].removeprefix('mysql-'),'database':database,'sql':sql}
  r=self.p.vm('sudo','python3','-c',CLIENT,input=json.dumps(v),check=False)
  if r.returncode:raise RuntimeError('private MySQL client probe failed: '+r.stderr[:200])
  return json.loads(r.stdout)
 def change(self,a,action,**values):
  body={'revision':a['revision'],'confirm_name':a['name'],**values};j=self.p.api('/databases/accounts/'+a['id']+'/'+action,body)['job_id'];self.p.wait(j,timeout=90);return self.account(a['id']),j
 def close(self):self.p.close()
