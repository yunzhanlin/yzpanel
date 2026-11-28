"""Private SQL-overwrite acceptance helpers. Secrets stay in memory and stdin."""
from panel_client import PanelClient,ROOT
from account_acceptance import CLIENT
import json,time,urllib.request,hashlib
class OverwriteAcceptance:
 def __init__(self):self.p=PanelClient()
 def database(self,id):return next(d for d in self.p.api('/databases')['databases'] if d['id']==id)
 def query(self,d,sql):
  r=self.p.vm('sudo','/opt/panel/bin/panel-executor','--database-cli',d['server_id'],'--','--batch','--skip-column-names',input=sql,check=False)
  if r.returncode:raise RuntimeError('Acceptance SQL failed: '+r.stderr[:120])
  return r.stdout.strip()
 def credentials(self,d):return self.p.api('/databases/items/'+d['id']+'/credentials',{})
 def probe(self,d,version,credential,sql):
  body={'credential':credential,'version':version,'database':d['name'],'sql':sql}
  r=self.p.vm('sudo','python3','-c',CLIENT,input=json.dumps(body),check=False)
  if r.returncode:raise RuntimeError('Private client probe failed')
  return json.loads(r.stdout)
 def denied(self,path,body=None,code=409):
  try:self.p.api(path,body);raise AssertionError('request should have been rejected')
  except RuntimeError as e:assert 'HTTP '+str(code) in str(e),str(e)
 def upload(self,d,sql):
  raw=sql.encode();v=self.p.api('/databases/items/'+d['id']+'/overwrite-upload',{'revision':d['revision'],'bytes':len(raw)})
  req=urllib.request.Request(self.p.base+'/api/databases/imports/'+v['id']+'/upload',data=raw,headers={'Content-Type':'application/octet-stream','X-CSRF-Token':self.p.csrf,'Origin':self.p.base})
  with self.p.http.open(req,timeout=60) as r:v=json.load(r)
  assert v['sha256']==hashlib.sha256(raw).hexdigest() and v['target_database_id']==d['id'] and v['target_revision']==d['revision']
  root=json.loads(self.p.vm('sudo','cat','/var/lib/panel-executor/mysql-imports/'+v['id']+'.json').stdout)
  assert root['target_database_id']==d['id'] and root['target_revision']==d['revision'] and root['sha256']==v['sha256']
  return v
 def start(self,v):
  job=self.p.api('/databases/imports/'+v['id']+'/start',{'confirm_name':v['name']})['job_id'];v['job_id']=job;return job
 def journal(self,job):
  r=self.p.vm('sudo','cat','/var/lib/panel-executor/mysql-overwrites/'+job+'.json',check=False)
  return None if r.returncode else json.loads(r.stdout)
 def phase(self,job,wanted,timeout=90):
  deadline=time.monotonic()+timeout
  while time.monotonic()<deadline:
   j=self.journal(job)
   if j and j['phase']==wanted:return j
   if j and j['phase'] in ['completed','rolled_back']:raise AssertionError('passed expected phase: '+j['phase'])
   time.sleep(.1)
  raise AssertionError('phase timeout: '+wanted)
 def ready(self,d,timeout=45):
  deadline=time.monotonic()+timeout
  while time.monotonic()<deadline:
   current=self.database(d['id'])
   if current['status']=='ready':return current
   time.sleep(1)
  raise AssertionError('database did not return to ready after recovery')
 def check(self,d,version,credential,expected='7,8\n2\n2'):
  result=self.probe(d,version,credential,'SELECT GROUP_CONCAT(id ORDER BY id) FROM replacement; CALL replacement_count(); SELECT COUNT(*) FROM replacement_view;\n')
  assert result['rc']==0 and result['output']==expected,result
  return result
 def private_sha(self,path):return self.p.vm('sudo','sha256sum',path).stdout.split()[0]
 def close(self):self.p.close()
