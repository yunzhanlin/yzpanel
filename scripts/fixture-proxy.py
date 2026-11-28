"""Bounded local upstream for the dedicated VM's website acceptance test."""
from http.server import BaseHTTPRequestHandler,HTTPServer
import json
class Handler(BaseHTTPRequestHandler):
 def do_GET(self):
  body=json.dumps({'upstream':'panel-acceptance','path':self.path,'host':self.headers.get('Host')}).encode()
  self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Content-Length',str(len(body)));self.end_headers();self.wfile.write(body)
 def log_message(self,*args):pass
HTTPServer(('127.0.0.1',18088),Handler).serve_forever()
