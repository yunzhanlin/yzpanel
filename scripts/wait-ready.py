"""Wait for the host-facing panel after VM service restarts."""
import json,time,urllib.request,urllib.error
opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
for attempt in range(60):
 try:
  with opener.open('http://127.0.0.1:19100/api/ready',timeout=2) as r:
   if json.load(r).get('status')=='ok':
    print('Panel host endpoint ready: http://127.0.0.1:19100');break
 except (OSError,ValueError):pass
 time.sleep(1)
else:raise SystemExit('Panel host endpoint was not ready within 60 seconds')
