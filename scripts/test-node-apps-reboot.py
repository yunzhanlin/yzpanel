#!/usr/bin/env python3
"""Node.js app lifecycle, isolation, persistence and whole-VM reboot acceptance."""
from panel_client import PanelClient, ROOT, DEV
import json, os, socket, subprocess, time

INSTANCE=os.environ.get("PANEL_VM","panel-install-x86");LIMA=DEV/"tools/lima/bin/limactl";SSH_CONFIG=DEV/f"lima/{INSTANCE}/ssh.config"
report={"checks":[]};p=PanelClient();created=[];tunnel=None;site=None
try:
    sites=[s for s in p.api("/sites") if s["status"] not in ("provisioning","needs_attention")]
    if not sites: raise RuntimeError("no usable site")
    site=sites[0]
    for app in p.api("/node/apps")["apps"]:
        if app["name"].startswith("m21-node-"):p.api(f"/node/apps/{app['id']}",{"confirm_name":app["name"]},"DELETE")
    specs=[("m21-node-22","node-22.23.2",17022,"m21-node22.js"),("m21-node-24","node-24.21.0",17024,"m21-node24.js")]
    for name,release,port,entry in specs:
        app=p.api("/node/apps",{"name":name,"release_id":release,"site_id":site["id"],"entry":entry,"port":port,"starter":True})
        assert app["status"]=="running" and app["pid"]>1,app
        body=json.loads(p.vm("curl","-fsS","--max-time","3",f"http://127.0.0.1:{port}/probe").stdout)
        assert body["ok"] and body["service"]==name and body["node"]=="v"+release.removeprefix("node-")
        owner=p.vm("ps","-o","user=","-p",str(app["pid"])).stdout.strip();assert owner=="ps"+site["id"][:24],owner
        listener=p.vm("sudo","ss","-H","-ltn",f"sport = :{port}").stdout;assert "127.0.0.1:"+str(port) in listener and "0.0.0.0:"+str(port) not in listener
        created.append(app)
    report["checks"].append("both exact Node.js LTS versions served real HTTP as the selected site's isolated user on loopback")
    try:p.api("/node/apps",{"name":"m21-node-conflict","release_id":"node-24.21.0","site_id":site["id"],"entry":"conflict.js","port":17022,"starter":True});raise AssertionError("duplicate port accepted")
    except RuntimeError as e:assert "端口" in str(e)
    refs=p.api("/runtimes/node-22.23.2/references");assert refs["referenced"] and any(x["kind"]=="node_manifest" for x in refs["actual"])
    report["checks"].append("duplicate port was rejected and runtime retirement sees the Node.js project binding")
    first=created[0];p.api(f"/node/apps/{first['id']}/restart",{});assert json.loads(p.vm("curl","-fsS",f"http://127.0.0.1:{first['port']}/").stdout)["service"]==first["name"]
    assert "ready http://127.0.0.1:" in p.api(f"/node/apps/{first['id']}/logs")["content"]
    report["checks"].append("restart and bounded journal log checks passed")
    p.close();p=None
    env={**os.environ,"LIMA_HOME":str(DEV/"lima")};subprocess.run([str(LIMA),"stop",INSTANCE],check=True,env=env,capture_output=True,text=True,timeout=120);subprocess.run([str(LIMA),"start","--tty=false",INSTANCE],check=True,env=env,capture_output=True,text=True,timeout=180)
    tunnel=subprocess.Popen(["ssh","-F",str(SSH_CONFIG),"-o","ControlMaster=no","-o","ControlPath=none","-o","ExitOnForwardFailure=yes","-N","-L","127.0.0.1:19129:127.0.0.1:19100","lima-"+INSTANCE],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    for _ in range(100):
        sock=socket.socket();ok=sock.connect_ex(("127.0.0.1",19129))==0;sock.close()
        if ok:break
        if tunnel.poll() is not None:raise RuntimeError(tunnel.stderr.read().decode())
        time.sleep(.2)
    else:raise RuntimeError("SSH tunnel did not return")
    for _ in range(100):
        try:p=PanelClient();break
        except Exception:time.sleep(.3)
    if p is None:raise RuntimeError("panel did not return")
    current={a["name"]:a for a in p.api("/node/apps")["apps"]};assert all(current[name]["status"]=="running" for name,_,_,_ in specs)
    for name,release,port,entry in specs:assert json.loads(p.vm("curl","-fsS",f"http://127.0.0.1:{port}/reboot").stdout)["node"]=="v"+release.removeprefix("node-")
    services=p.vm("sudo","systemctl","is-active","panel","panel-executor",*["panel-node@"+a["id"] for a in created]).stdout.split();assert services==["active"]*4,services
    report["checks"].append("whole x86 VM reboot auto-started both apps with their original versions and ports")
    try:p.api(f"/node/apps/{created[0]['id']}",{"confirm_name":"wrong"},"DELETE");raise AssertionError("wrong confirmation accepted")
    except RuntimeError as e:assert "确认" in str(e)
    for app in created:
        p.api(f"/node/apps/{app['id']}",{"confirm_name":app["name"]},"DELETE")
        assert p.vm("sudo","test","!","-e",f"/etc/panel/node/{app['id']}").returncode==0
        entry=next(x[3] for x in specs if x[0]==app["name"]);path=f"/srv/panel/sites/{site['id']}/public/{entry}";assert p.vm("sudo","test","-f",path).returncode==0;p.vm("sudo","rm","-f",path)
    assert not p.api("/node/apps")["apps"]
    report["checks"].append("typed deletion removed service configuration while preserving project code until explicit cleanup")
    (ROOT/".local/m21-node-app-reboot-acceptance.json").write_text(json.dumps(report,ensure_ascii=False,indent=2));print(json.dumps({"ok":True,"checks":len(report["checks"])},ensure_ascii=False))
finally:
    if p:
        try:p.close()
        except Exception:pass
    if tunnel:
        tunnel.terminate()
        try:tunnel.wait(timeout=5)
        except subprocess.TimeoutExpired:tunnel.kill()
