#!/usr/bin/env python3
"""Small local-only WebDAV fixture for Linux acceptance tests."""
import argparse, base64, http.server, os, pathlib, shutil, urllib.parse

parser=argparse.ArgumentParser();parser.add_argument('--root',required=True);parser.add_argument('--listen',default='127.0.0.1');parser.add_argument('--port',type=int,default=19091);parser.add_argument('--username',required=True);parser.add_argument('--password',required=True);args=parser.parse_args()
root=pathlib.Path(args.root).resolve();root.mkdir(parents=True,exist_ok=True);expected='Basic '+base64.b64encode(f'{args.username}:{args.password}'.encode()).decode()

class DAV(http.server.BaseHTTPRequestHandler):
 protocol_version='HTTP/1.1'
 def log_message(self,fmt,*values): pass
 def auth(self):
  if self.headers.get('Authorization')!=expected:self.send_response(401);self.send_header('WWW-Authenticate','Basic realm="panel-test"');self.send_header('Content-Length','0');self.end_headers();return False
  return True
 def target(self,value=None):
  raw=urllib.parse.urlparse(value or self.path).path
  parts=[urllib.parse.unquote(v) for v in raw.split('/') if v]
  if any(v in ('.','..') or '/' in v or '\\' in v for v in parts):raise ValueError('bad path')
  target=root.joinpath(*parts)
  if os.path.commonpath((root,target.resolve(strict=False)))!=str(root):raise ValueError('escape')
  return target
 def empty(self,status):self.send_response(status);self.send_header('Content-Length','0');self.end_headers()
 def do_PROPFIND(self):
  if not self.auth():return
  try: target=self.target()
  except ValueError:return self.empty(400)
  if not target.exists():return self.empty(404)
  body=b'<?xml version="1.0"?><multistatus xmlns="DAV:"></multistatus>'
  self.send_response(207);self.send_header('Content-Type','application/xml');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
 def do_MKCOL(self):
  if not self.auth():return
  try: target=self.target()
  except ValueError:return self.empty(400)
  existed=target.exists();target.mkdir(parents=True,exist_ok=True);self.empty(405 if existed else 201)
 def do_PUT(self):
  if not self.auth():return
  try: target=self.target()
  except ValueError:return self.empty(400)
  target.parent.mkdir(parents=True,exist_ok=True);part=target.with_name('.upload-'+target.name)
  remaining=int(self.headers.get('Content-Length','0'))
  with part.open('wb') as out:
   while remaining:
    chunk=self.rfile.read(min(262144,remaining))
    if not chunk:break
    out.write(chunk);remaining-=len(chunk)
   out.flush();os.fsync(out.fileno())
  if remaining:return self.empty(400)
  os.replace(part,target);self.empty(201)
 def do_GET(self):
  if not self.auth():return
  try: target=self.target()
  except ValueError:return self.empty(400)
  if not target.is_file():return self.empty(404)
  size=target.stat().st_size;self.send_response(200);self.send_header('Content-Length',str(size));self.end_headers()
  with target.open('rb') as source:shutil.copyfileobj(source,self.wfile)
 def do_MOVE(self):
  if not self.auth():return
  try: source=self.target();destination=self.target(self.headers.get('Destination',''))
  except ValueError:return self.empty(400)
  if not source.is_file():return self.empty(404)
  destination.parent.mkdir(parents=True,exist_ok=True);os.replace(source,destination);self.empty(201)

server=http.server.ThreadingHTTPServer((args.listen,args.port),DAV);server.serve_forever()
