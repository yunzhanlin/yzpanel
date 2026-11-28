from panel_client import PanelClient,ROOT
import json,os
p=PanelClient();report=[]
report_path=ROOT/os.environ.get('PANEL_MYSQL_INSTALL_REPORT','.local/mysql-install-acceptance.json')
try:
 for release in ['mysql-8.4.11','mysql-8.0.46']:
  job=p.api('/runtimes/install',{'release_id':release})['job_id'];result=p.wait(job,timeout=1800)
  actual=next(x for x in p.api('/runtimes')['installed'] if x['id']==release)
  assert actual['status']=='installed',actual
  report.append({'release':release,'job':result,'actual':actual})
  report_path.write_text(json.dumps(report,ensure_ascii=False,indent=2))
 print('PASS: both exact MySQL releases installed and detected')
finally:p.close()
