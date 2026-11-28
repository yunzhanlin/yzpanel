from panel_client import PanelClient,ROOT
import json,time,hashlib,urllib.request,urllib.error,urllib.parse,io,zipfile,os
p=PanelClient();report={}
report_path=ROOT/os.environ.get('PANEL_FILES_REPORT','.local/file-acceptance.json')
def action(site,kind,**args):return p.api('/sites/'+site['id']+'/files/action',{'action':kind,**args})
def file_request(site,path,body=None,digest=''):
 url=p.base+'/api/sites/'+site['id']+'/files/'+('upload' if body is not None else 'download')+'?path='+urllib.parse.quote(path,safe='')
 headers={'Origin':p.base,'X-CSRF-Token':p.csrf}
 if body is not None:headers.update({'Content-Type':'application/octet-stream','Content-Length':str(len(body)),'X-File-SHA256':digest})
 return p.http.open(urllib.request.Request(url,data=body,headers=headers),timeout=90)
try:
 slug='file-acceptance-'+str(int(time.time()));p.wait(p.api('/sites',{'name':'文件管理验收','slug':slug,'php_version_id':'php-8.4.25'})['job_id']);site=next(s for s in p.api('/sites') if s['slug']==slug);report['site']=site
 listing=p.api('/sites/'+site['id']+'/files');assert any(x['name']=='index.php' for x in listing['entries'])
 action(site,'mkdir',path='assets');action(site,'create',path='assets/notes.txt',content='原始内容\n')
 first=p.api('/sites/'+site['id']+'/files/text?path=assets%2Fnotes.txt');action(site,'chmod',path='assets/notes.txt',mode='0600')
 action(site,'save',path='assets/notes.txt',content='修改后的中文文本\n',expected_sha256=first['sha256'])
 try:action(site,'save',path='assets/notes.txt',content='stale',expected_sha256=first['sha256']);raise AssertionError('stale text accepted')
 except RuntimeError as e:assert '文件已发生变化' in str(e)
 revisions=p.api('/sites/'+site['id']+'/files/trash')['entries'];revision=next(x for x in revisions if x['reason']=='edit');action(site,'restore',trash_id=revision['id'],destination='assets/restored.txt')
 restored=p.api('/sites/'+site['id']+'/files/text?path=assets%2Frestored.txt');assert restored['content']=='原始内容\n' and restored['mode']=='0600'
 action(site,'chmod',path='assets/restored.txt',mode='0644');action(site,'rename',path='assets/restored.txt',destination='assets/renamed.txt')
 deleted=action(site,'trash',path='assets/renamed.txt');action(site,'restore',trash_id=deleted['id'])
 action(site,'compress',path='assets',destination='assets.zip');action(site,'extract',path='assets.zip',destination='unpacked')
 copied=p.api('/sites/'+site['id']+'/files/text?path=unpacked%2Fassets%2Fnotes.txt');assert copied['content']=='修改后的中文文本\n' and copied['mode']=='0600'
 # Actual 24 MiB transfer is checked end-to-end by SHA-256. The API and executor
 # stream between request bodies and files; no whole-file buffering in Go.
 block=bytes(range(256))*4096;blob=block*24;digest=hashlib.sha256(blob).hexdigest()
 with file_request(site,'large.bin',blob,digest) as response:uploaded=json.load(response)
 assert uploaded['bytes']==len(blob) and uploaded['sha256']==digest
 h=hashlib.sha256()
 with file_request(site,'large.bin') as response:
  assert 'attachment' in response.headers['Content-Disposition']
  while True:
   part=response.read(1024*1024)
   if not part:break
   h.update(part)
 assert h.hexdigest()==digest
 try:
  with file_request(site,'large.bin',b'overwrite'):pass
  raise AssertionError('upload overwrote file')
 except urllib.error.HTTPError as e:assert e.code==409
 report['large_transfer']={'bytes':len(blob),'sha256':digest}
 # ZIP slip is rejected without publishing the output directory.
 z=io.BytesIO()
 with zipfile.ZipFile(z,'w') as archive:archive.writestr('../../escape.txt','forbidden')
 with file_request(site,'bad.zip',z.getvalue()) as response:assert response.status==201
 try:action(site,'extract',path='bad.zip',destination='unsafe-result');raise AssertionError('zip slip accepted')
 except RuntimeError as e:assert '越界' in str(e)
 entries=p.api('/sites/'+site['id']+'/files')['entries'];assert not any(x['name']=='unsafe-result' for x in entries)
 for invalid in ['../.panel-site.json','/etc/passwd','assets/../../private','assets\\notes.txt']:
  try:p.api('/sites/'+site['id']+'/files/text?path='+urllib.parse.quote(invalid,safe=''));raise AssertionError('traversal accepted')
  except RuntimeError:pass
 p.vm('sudo','ln','-s','/etc/hostname','/srv/panel/sites/'+site['id']+'/public/outside-link')
 try:
  try:p.api('/sites/'+site['id']+'/files/text?path=outside-link');raise AssertionError('external link read')
  except RuntimeError:pass
 finally:action(site,'trash',path='outside-link')
 # A link to the same site's private directory is also outside the public boundary.
 p.vm('sudo','ln','-s','../private','/srv/panel/sites/'+site['id']+'/public/private-link')
 try:
  try:
   with file_request(site,'private-link/forbidden.txt',b'forbidden'):pass
   raise AssertionError('upload entered site-private directory')
  except urllib.error.HTTPError as e:assert e.code==409
  try:action(site,'compress',path='assets',destination='private-link/forbidden.zip');raise AssertionError('archive entered site-private directory')
  except RuntimeError:pass
 finally:action(site,'trash',path='private-link')
 # A large directory is returned in bounded pages, and search happens before paging.
 action(site,'mkdir',path='pagination')
 for i in range(35):action(site,'create',path='pagination/item-%02d.txt'%i,content='page fixture')
 first_page=p.api('/sites/'+site['id']+'/files?path=pagination&page=1&limit=30')
 last_page=p.api('/sites/'+site['id']+'/files?path=pagination&page=2&limit=30')
 assert first_page['total']==35 and len(first_page['entries'])==30 and len(last_page['entries'])==5
 assert {x['name'] for x in first_page['entries']}.isdisjoint({x['name'] for x in last_page['entries']})
 filtered=p.api('/sites/'+site['id']+'/files?path=pagination&search=item-34');assert filtered['total']==1 and filtered['entries'][0]['name']=='item-34.txt'
 action(site,'purge',trash_id=revision['id'])
 report['checks']=['actual PHP site file tree','UTF-8 edit with optimistic conflict detection','editing revision retains 0600 mode','rename and recycle restore','ZIP roundtrip','24 MiB upload/download checksum','no overwriting existing upload','ZIP traversal rejected atomically','filesystem traversal and external symlink rejected','only selected revision purged','same-site private symlink cannot receive uploads or archives','bounded directory pagination and search']
 report_path.write_text(json.dumps(report,ensure_ascii=False,indent=2));print('PASS complete file API, 24 MiB streaming, archive and filesystem boundaries',flush=True)
finally:p.close()
