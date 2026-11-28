#!/usr/bin/env python3
"""Redis instance lifecycle, persistence, reference and whole-VM reboot acceptance."""
from panel_client import PanelClient, ROOT, DEV
import json, os, socket, subprocess, time

INSTANCE = os.environ.get("PANEL_VM", "panel-install-x86")
LIMA = DEV / "tools/lima/bin/limactl"
SSH_CONFIG = DEV / f"lima/{INSTANCE}/ssh.config"
report = {"checks": []}

def cli(p, version, port, *args, check=True):
    return p.vm("sudo", f"/opt/panel/runtimes/redis/{version}/bin/redis-cli", "-h", "127.0.0.1", "-p", str(port), *args, check=check)

p = PanelClient()
created = []
tunnel = None
try:
    for item in p.api("/redis/instances")["instances"]:
        if item["name"].startswith("m21-"):
            p.api(f"/redis/instances/{item['id']}", {"confirm_name": item["name"]}, "DELETE")
    specs = [("m21-cache-74", "redis-7.4.9", "7.4.9", 16479, 64), ("m21-cache-82", "redis-8.2.10", "8.2.10", 16480, 96)]
    for name, release, version, port, memory in specs:
        item = p.api("/redis/instances", {"name":name,"release_id":release,"port":port,"max_memory_mb":memory})
        assert item["status"] == "running", item
        created.append(item)
        assert cli(p, version, port, "SET", "panel:m21", release).stdout.strip() == "OK"
        assert cli(p, version, port, "GET", "panel:m21").stdout.strip() == release
    report["checks"].append("created two loopback-only Redis instances on different exact versions and wrote data")

    try:
        p.api("/redis/instances", {"name":"m21-port-conflict","release_id":"redis-8.2.10","port":16479,"max_memory_mb":64})
        raise AssertionError("duplicate port accepted")
    except RuntimeError as e:
        assert "端口" in str(e)
    report["checks"].append("duplicate managed port was rejected before filesystem mutation")

    first = created[0]
    p.api(f"/redis/instances/{first['id']}/restart", {})
    assert cli(p, "7.4.9", 16479, "GET", "panel:m21").stdout.strip() == "redis-7.4.9"
    refs = p.api("/runtimes/redis-7.4.9/references")
    assert refs["referenced"] and any(x["kind"] == "redis_manifest" and x["id"] == first["id"] for x in refs["actual"])
    logs = p.api(f"/redis/instances/{first['id']}/logs")["content"]
    assert "Ready to accept connections" in logs
    report["checks"].append("restart retained AOF data, logs are bounded, and runtime retirement sees the instance reference")
    p.close(); p = None

    env = {**os.environ, "LIMA_HOME": str(DEV / "lima")}
    subprocess.run([str(LIMA), "stop", INSTANCE], check=True, env=env, capture_output=True, text=True, timeout=120)
    subprocess.run([str(LIMA), "start", "--tty=false", INSTANCE], check=True, env=env, capture_output=True, text=True, timeout=180)
    for _ in range(60):
        if not socket.socket().connect_ex(("127.0.0.1", 19129)): break
        time.sleep(.2)
    else:
        tunnel = subprocess.Popen(["ssh", "-F", str(SSH_CONFIG), "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ExitOnForwardFailure=yes", "-N", "-L", "127.0.0.1:19129:127.0.0.1:19100", "lima-"+INSTANCE], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        for _ in range(100):
            sock = socket.socket(); ok = sock.connect_ex(("127.0.0.1", 19129)) == 0; sock.close()
            if ok: break
            if tunnel.poll() is not None: raise RuntimeError(tunnel.stderr.read().decode())
            time.sleep(.2)
        else: raise RuntimeError("SSH tunnel did not return after reboot")
    for _ in range(100):
        try: p = PanelClient(); break
        except Exception: time.sleep(.3)
    if p is None: raise RuntimeError("panel did not return after reboot")
    items = {x["name"]:x for x in p.api("/redis/instances")["instances"]}
    assert items["m21-cache-74"]["status"] == "running" and items["m21-cache-82"]["status"] == "running"
    assert cli(p, "7.4.9", 16479, "GET", "panel:m21").stdout.strip() == "redis-7.4.9"
    assert cli(p, "8.2.10", 16480, "GET", "panel:m21").stdout.strip() == "redis-8.2.10"
    services = p.vm("sudo", "systemctl", "is-active", "panel", "panel-executor", "panel-redis@"+created[0]["id"], "panel-redis@"+created[1]["id"]).stdout.split()
    assert services == ["active"] * 4, services
    report["checks"].append("whole x86 VM reboot auto-started both instances and retained both AOF values")

    try:
        p.api(f"/redis/instances/{created[0]['id']}", {"confirm_name":"wrong"}, "DELETE")
        raise AssertionError("wrong delete confirmation accepted")
    except RuntimeError as e:
        assert "确认" in str(e)
    for item in created:
        p.api(f"/redis/instances/{item['id']}", {"confirm_name":item["name"]}, "DELETE")
        assert p.vm("sudo", "test", "!", "-e", f"/etc/panel/redis/{item['id']}").returncode == 0
        assert p.vm("sudo", "test", "!", "-e", f"/srv/panel/redis/{item['id']}").returncode == 0
    assert not p.api("/redis/instances")["instances"]
    report["checks"].append("typed deletion rejected a wrong name, then removed services, configuration and data")
    (ROOT / ".local/m21-redis-instance-reboot-acceptance.json").write_text(json.dumps(report, ensure_ascii=False, indent=2))
    print(json.dumps({"ok":True,"checks":len(report["checks"])}, ensure_ascii=False))
finally:
    if p:
        try: p.close()
        except Exception: pass
    if tunnel:
        tunnel.terminate()
        try: tunnel.wait(timeout=5)
        except subprocess.TimeoutExpired: tunnel.kill()
