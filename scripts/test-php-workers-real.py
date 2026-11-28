#!/usr/bin/env python3
"""Real process acceptance; run only as root in the dedicated Debian QA VM."""
import json
import os
import pathlib
import pwd
import sqlite3
import subprocess
import time
import uuid
import traceback
from panel_client import PanelClient

if os.environ.get("PANEL_VM_LOCAL") != "1" or os.geteuid() != 0:
    raise SystemExit("Run as root only in an isolated VM")
p = PanelClient()
nonce = uuid.uuid4().hex[:10]
report = {"checks": [], "workers": [], "automatic_rebind": False}
sites = [next(s for s in p.api("/sites") if s["php_version_id"] == release and s["status"] == "running")
         for release in ("php-8.4.25", "php-8.2.33")]
created, files, cleanup_errors = [], [], []

def base(site): return "/sites/" + site["id"] + "/php-workers"
def unit(worker): return "panel-php-worker-" + worker["id"] + ".service"
def listed(site, worker): return next(v for v in worker_api(base(site))["workers"] if v["id"] == worker["id"])
def snapshot():
    con = sqlite3.connect("file:/var/lib/panel/panel.db?mode=ro", uri=True)
    rows = con.execute("SELECT id,php_version_id,status,settings_json,settings_revision FROM sites ORDER BY id").fetchall()
    con.close()
    return rows
def worker_api(path, body=None, method=None):
    result = p.api(path, body, method=method)
    if body is not None and "/php-workers" in path and result.get("state") in ("queued", "running"):
        deadline = time.monotonic() + 160
        while result["state"] in ("queued", "running") and time.monotonic() < deadline:
            time.sleep(.25)
            result = p.api(base(next(v for v in sites if v["id"] == result["site_id"])) + "/operations/" + result["id"] + "/status")
        if result["state"] != "succeeded": raise RuntimeError(result.get("error", "operation timed out"))
        return result.get("worker") or {"ok": True}
    return result

def expect_rejected(path, body, phrase, method=None):
    try: worker_api(path, body, method=method)
    except RuntimeError as e:
        assert phrase in str(e), str(e)
    else: raise AssertionError("unexpectedly accepted: " + path)

before = snapshot()
try:
    for index, site in enumerate(sites):
        account = pwd.getpwnam("ps" + site["id"][:24])
        root = pathlib.Path("/srv/panel/sites") / site["id"] / "public"
        entry = "m117-worker-" + nonce + ".php"
        output = "m117-probe-" + nonce + ".json"
        other = pathlib.Path("/srv/panel/sites") / sites[1-index]["id"] / "public" / ("m117-secret-" + nonce)
        other.write_text("private-other-site")
        other_user = pwd.getpwnam("ps" + sites[1-index]["id"][:24])
        os.chown(other, other_user.pw_uid, other_user.pw_gid); os.chmod(other, 0o600); files.append(other)
        source = '''<?php
$probe = ['php'=>PHP_VERSION, 'uid'=>posix_geteuid(), 'cwd'=>getcwd(), 'memory'=>ini_get('memory_limit'), 'args'=>array_slice($argv,1)];
$probe['system_write_denied'] = @file_put_contents('/etc/panel-m117-forbidden', 'forbidden') === false;
$probe['other_read_denied'] = @file_get_contents(OTHER) === false;
$probe['other_write_denied'] = @file_put_contents(OTHER, 'forbidden') === false;
$network = @fsockopen('127.0.0.1',19101,$errno,$message,2); $probe['network']=is_resource($network);
if ($network) fclose($network);
$probe['own_write'] = file_put_contents(__DIR__.'/OUTPUT', json_encode($probe)) !== false;
echo 'M117 worker '.json_encode($probe)."\\n";
while (true) { sleep(1); }
'''.replace("OTHER", json.dumps(str(other))).replace("OUTPUT", output)
        file = root / entry; file.write_text(source); os.chown(file,account.pw_uid,account.pw_gid); os.chmod(file,0o640); files.extend([file,root/output])
        body = {"name":"M117 queue " + str(index) + " " + nonce, "entry":entry,
                "arguments":["queue:work", "--sleep=3", "space value", "$HOME", "%n", ";", "$(id)", "", "-d", 'quote"value', "back\\slash"],
                "restart_policy":"always", "memory_mb":256, "tasks_max":64, "stop_seconds":5}
        expect_rejected(base(site), dict(body, entry="../outside.php"), "入口")
        link = root / ("m117-link-" + nonce + ".php"); link.symlink_to(file.name); files.append(link)
        expect_rejected(base(site),dict(body,entry=link.name),"受管路径类型异常")
        worker = worker_api(base(site),body); created.append((site,worker))
        assert worker["status"] == "running" and worker["observed_release_id"] == site["php_version_id"],worker
        probe = json.loads((root/output).read_text())
        assert probe["php"] == site["php_version_id"][4:] and probe["uid"] == account.pw_uid,probe
        assert probe["cwd"] == str(root) and probe["args"] == body["arguments"],probe
        assert probe["system_write_denied"] and probe["other_read_denied"] and probe["other_write_denied"] and probe["network"],probe
        assert "M117 worker" in worker_api(base(site)+"/"+worker["id"]+"/logs")["content"]
        config = pathlib.Path("/etc/panel/php-workers") / worker["id"]
        assert config.stat().st_mode & 0o077 == 0 and (config/"instance.json").stat().st_mode & 0o077 == 0
        props = subprocess.check_output(["systemctl","show",unit(worker),"-p","MemoryMax,TasksMax,User,NoNewPrivileges,CapabilityBoundingSet"],text=True)
        assert "MemoryMax=268435456" in props and "TasksMax=64" in props and "NoNewPrivileges=yes" in props and "CapabilityBoundingSet=\n" in props,props
        report["workers"].append({"site_id":site["id"],"worker_id":worker["id"],"probe":probe,"properties":props})
    report["checks"].append("two exact PHP versions, independent users, literal argv, site writes, cross-site and system denial, network and resource limits")
    site, worker = created[0]
    old = listed(site,worker); other_before = listed(*created[1])
    expect_rejected(base(sites[1])+"/"+worker["id"]+"/logs",None,"不存在")
    expect_rejected(base(sites[1])+"/"+worker["id"]+"/stop",{},"不存在")
    expect_rejected(base(site)+"/"+worker["id"],{"confirm_name":"wrong"},"确认",method="DELETE")
    restarted = worker_api(base(site)+"/"+worker["id"]+"/restart",{})
    assert restarted["status"] == "running" and restarted["invocation_id"] != old["invocation_id"]
    assert listed(*created[1])["invocation_id"] == other_before["invocation_id"]
    stopped = worker_api(base(site)+"/"+worker["id"]+"/stop",{})
    assert not stopped["enabled"] and stopped.get("pid",0) == 0 and stopped["status"] == "stopped",stopped
    started = worker_api(base(site)+"/"+worker["id"]+"/start",{})
    assert started["enabled"] and started["status"] == "running",started
    subprocess.run(["systemctl","kill","--signal=KILL","--kill-whom=main",unit(worker)],check=True)
    deadline=time.monotonic()+20
    while time.monotonic()<deadline:
        recovered=listed(site,worker)
        if recovered["status"]=="running" and recovered["invocation_id"]!=started["invocation_id"]: break
        time.sleep(.5)
    assert recovered["status"]=="running" and recovered["pid"]!=started["pid"],recovered
    report["checks"].append("start/stop/restart, crash automatic restart, other site unchanged, cross-site and delete-name protections")
    # A stale-PHP transition must fail before applying any website changes.
    job=p.api("/sites/"+site["id"]+"/php",{"release_id":"php-8.2.33"})
    failed=p.wait(job["job_id"],expected="failed",timeout=60)
    assert "自动重绑恢复尚未开放" in failed["error"],failed
    assert snapshot()==before,"blocked switch changed website state"
    assert listed(site,worker)["invocation_id"]==recovered["invocation_id"]
    report["checks"].append("version switch refused before mutation and old site status, version, settings and worker retained")
    report["ok"]=True
except BaseException:
    traceback.print_exc()
    raise
finally:
    for site,worker in reversed(created):
        try:
            worker_api(base(site)+"/"+worker["id"],{"confirm_name":worker["name"]},method="DELETE")
        except RuntimeError as cleanup_error:
            cleanup_errors.append(str(cleanup_error))
            print("cleanup failure:", cleanup_error, flush=True)
    for file in files: file.unlink(missing_ok=True)
    p.close()
assert not cleanup_errors, cleanup_errors
assert snapshot()==before,"test cleanup changed existing site data"
report["cleanup_verified"]=True
pathlib.Path(os.environ.get("PANEL_PHP_WORKER_REPORT","/tmp/m117-php-workers-real.json")).write_text(json.dumps(report,ensure_ascii=False,indent=2))
print(json.dumps({"ok":True,"checks":report["checks"],"cleanup_verified":True},ensure_ascii=False))
