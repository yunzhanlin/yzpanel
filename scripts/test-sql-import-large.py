"""Import a real 33 MiB exported SQL dump to a new 8.4 database and compare all source table checksums."""
from panel_client import PanelClient,ROOT
import json,urllib.request,time
p=PanelClient();checkpoint=ROOT/'.local/sql-import-large-working.json'
def query(server,statement):
 r=p.vm('sudo','/opt/panel/bin/panel-executor','--database-cli',server,'--','--batch','--skip-column-names',input=statement,check=False)
 if r.returncode:raise RuntimeError('SQL acceptance query failed: '+r.stderr[:200])
 return r.stdout.strip()
try:
 b=next(b for b in json.loads((ROOT/'.local/database-download-acceptance.json').read_text())['samples'] if b['bytes']>32*1024*1024)
 data=p.api('/databases');source=next(d for d in data['databases'] if d['id']==b['database_id']);target=next(s for s in data['servers'] if s['release_id']=='mysql-8.4.11' and s['status']=='running')
 if checkpoint.exists():state=json.loads(checkpoint.read_text())
 else:
  state={'import':p.api('/databases/imports',{'server_id':target['id'],'name':'sql_large_'+str(int(time.time())),'bytes':b['bytes']}),'source':source,'backup':b};checkpoint.write_text(json.dumps(state))
 v=state['import']
 if not v.get('sha256'):
  with (ROOT/'.local/sql-exports'/(b['id']+'.sql')).open('rb') as f:
   req=urllib.request.Request(p.base+'/api/databases/imports/'+v['id']+'/upload',data=f,headers={'Content-Type':'application/octet-stream','Content-Length':str(b['bytes']),'Origin':p.base,'X-CSRF-Token':p.csrf})
   with p.http.open(req,timeout=120) as r:v=json.load(r)
  state['import']=v;checkpoint.write_text(json.dumps(state))
 assert v['sha256']==b['sha256']
 if not v.get('job_id'):v['job_id']=p.api('/databases/imports/'+v['id']+'/start',{'confirm_name':v['name']})['job_id'];checkpoint.write_text(json.dumps(state))
 p.wait(v['job_id'],timeout=180)
 checks=[]
 tables=query(source['server_id'],"SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_TYPE='BASE TABLE' AND TABLE_SCHEMA='"+source['name']+"' ORDER BY TABLE_NAME;\n").splitlines()
 for table in tables:
  def check(server,name):
   full='`'+name+'`.`'+table+'`';return {'rows':query(server,'SELECT COUNT(*) FROM '+full+';\n'),'checksum':query(server,'CHECKSUM TABLE '+full+' EXTENDED;\n').split('\t')[-1]}
  old=check(source['server_id'],source['name']);new=check(v['server_id'],v['name']);assert old==new,(table,old,new);checks.append({'table':table,**new})
 assert max(int(x['rows']) for x in checks)>=50001
 state['checks']=checks;(ROOT/'.local/sql-import-large-acceptance.json').write_text(json.dumps(state,ensure_ascii=False,indent=2));print('PASS 33 MiB streaming upload/import and source versus target table rows/checksums',flush=True)
finally:p.close()
