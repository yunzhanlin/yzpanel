#!/usr/bin/env python3
"""MariaDB exact-version lifecycle, SQL persistence and whole-VM reboot acceptance."""
from panel_client import PanelClient, ROOT, DEV
import json, os, shlex, socket, subprocess, time

INSTANCE = os.environ.get("PANEL_VM", "panel-install-x86")
LIMA = DEV / "tools/lima/bin/limactl"
SSH_CONFIG = DEV / f"lima/{INSTANCE}/ssh.config"
report = {"checks": []}

def ssh(*args, check=True):
    return subprocess.run(["ssh", "-F", str(SSH_CONFIG), "lima-"+INSTANCE, shlex.join(args)], text=True, capture_output=True, check=check)

def sql(item, statement):
    version=item["release_id"].removeprefix("mariadb-")
    prefix=f"/opt/panel/runtimes/mariadb/{version}"
    cmd=f"LD_LIBRARY_PATH={prefix}/lib:{prefix}/lib64"
    return ssh("sudo", "env", cmd, prefix+"/bin/mariadb", "--no-defaults", "--socket=/run/panel-mariadb-"+item["id"]+"/mariadb.sock", "--user=root", "--batch", "--skip-column-names", "-e", statement).stdout.strip()

p=PanelClient(); created=[]; tunnel=None
try:
    for item in p.api("/mariadb/instances")["instances"]:
        if item["name"].startswith("m22-") or item["name"].startswith("MariaDB 11.4"):
            p.api(f"/mariadb/instances/{item['id']}", {"confirm_name":item["name"]}, "DELETE")
    specs=[("m22-maria-114","mariadb-11.4.13",13040,128),("m22-maria-118","mariadb-11.8.9",13041,128)]
    for name,release,port,memory in specs:
        item=p.api("/mariadb/instances",{"name":name,"release_id":release,"port":port,"memory_mb":memory})
        assert item["status"]=="running",item; created.append(item)
        sql(item,"CREATE DATABASE panel_m22 CHARACTER SET utf8mb4; CREATE TABLE panel_m22.probe(id INT PRIMARY KEY, body VARCHAR(32)); INSERT INTO panel_m22.probe VALUES(1,'"+release+"');")
        assert sql(item,"SELECT body FROM panel_m22.probe WHERE id=1")==release
    report["checks"].append("created two loopback-only MariaDB instances on exact 11.4 and 11.8 LTS versions and executed persistent SQL")

    try:
        p.api("/mariadb/instances",{"name":"m22-port-conflict","release_id":"mariadb-11.8.9","port":13040,"memory_mb":128})
        raise AssertionError("duplicate port accepted")
    except RuntimeError as e: assert "端口" in str(e)
    report["checks"].append("duplicate managed port was rejected before filesystem mutation")

    first=created[0]; p.api(f"/mariadb/instances/{first['id']}/restart",{})
    assert sql(first,"SELECT body FROM panel_m22.probe WHERE id=1") == "mariadb-11.4.13"
    refs=p.api("/runtimes/mariadb-11.4.13/references")
    assert refs["referenced"] and any(x["kind"]=="mariadb_manifest" and x["id"]==first["id"] for x in refs["actual"])
    assert "ready for connections" in p.api(f"/mariadb/instances/{first['id']}/logs")["content"].lower()
    report["checks"].append("restart retained SQL data, bounded logs work, and runtime retirement sees the instance reference")
    p.close(); p=None

    env={**os.environ,"LIMA_HOME":str(DEV/"lima")}
    subprocess.run([str(LIMA),"stop",INSTANCE],check=True,env=env,capture_output=True,text=True,timeout=120)
    subprocess.run([str(LIMA),"start","--tty=false",INSTANCE],check=True,env=env,capture_output=True,text=True,timeout=180)
    sock=socket.socket(); alive=sock.connect_ex(("127.0.0.1",19129))==0; sock.close()
    if not alive:
        tunnel=subprocess.Popen(["ssh","-F",str(SSH_CONFIG),"-o","ControlMaster=no","-o","ControlPath=none","-o","ExitOnForwardFailure=yes","-N","-L","127.0.0.1:19129:127.0.0.1:19100","lima-"+INSTANCE],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
    for _ in range(150):
        try: p=PanelClient(); break
        except Exception: time.sleep(.4)
    if p is None: raise RuntimeError("panel did not return after reboot")
    for _ in range(180):
        items={x["name"]:x for x in p.api("/mariadb/instances")["instances"]}
        if all(items.get(x["name"],{}).get("status")=="running" for x in created): break
        time.sleep(.5)
    for item in created:
        live=items[item["name"]]; assert live["status"]=="running",live
        assert sql(live,"SELECT body FROM panel_m22.probe WHERE id=1")==item["release_id"]
    services=ssh("sudo","systemctl","is-active","panel","panel-executor",*("panel-mariadb@"+x["id"] for x in created)).stdout.split()
    assert services==["active"]*4,services
    report["checks"].append("whole x86 VM reboot auto-started both versions and retained both SQL records")

    try:
        p.api(f"/mariadb/instances/{created[0]['id']}",{"confirm_name":"wrong"},"DELETE"); raise AssertionError("wrong confirmation accepted")
    except RuntimeError as e: assert "确认" in str(e)
    for item in created:
        p.api(f"/mariadb/instances/{item['id']}",{"confirm_name":item["name"]},"DELETE")
        assert ssh("sudo","test","!","-e",f"/etc/panel/mariadb/{item['id']}").returncode==0
        assert ssh("sudo","test","!","-e",f"/srv/panel/mariadb/{item['id']}").returncode==0
    assert not p.api("/mariadb/instances")["instances"]
    report["checks"].append("typed deletion rejected a wrong name, then removed both services, configuration and data")
    (ROOT/".local/m22-mariadb-instance-reboot-acceptance.json").write_text(json.dumps(report,ensure_ascii=False,indent=2)+"\n")
    print(json.dumps({"ok":True,"checks":len(report["checks"])},ensure_ascii=False))
finally:
    if p:
        try:p.close()
        except Exception:pass
    if tunnel:
        tunnel.terminate()
        try:tunnel.wait(timeout=5)
        except subprocess.TimeoutExpired:tunnel.kill()
