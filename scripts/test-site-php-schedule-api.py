#!/usr/bin/env python3
"""Real API acceptance on an isolated panel, using an already installed PHP site."""
import json
import os
import pathlib
import pwd
import time
import uuid
from panel_client import PanelClient

if os.environ.get("PANEL_VM_LOCAL") != "1" or os.geteuid() != 0:
    raise SystemExit("Run as root on an isolated VM")
p = PanelClient()
schedule = None
nonce = uuid.uuid4().hex
report = {"checks": [], "panel_base": p.base}
site = next(s for s in p.api("/sites") if s.get("php_version_id") == "php-8.4.25" and s["status"] == "running")
script = "m112-api-" + nonce + ".php"
file = pathlib.Path("/srv/panel/sites") / site["id"] / "public" / script
account = pwd.getpwnam("ps" + site["id"][:24])
file.write_text('<?php echo "PHP=".PHP_VERSION." UID=".posix_geteuid()." CWD=".getcwd();')
os.chown(file, account.pw_uid, account.pw_gid)
os.chmod(file, 0o640)
try:
    body = {"name": "M112 网站 PHP API 验收 " + nonce[:8], "kind": "admin_script", "target_id": "0" * 32,
            "script_site_id": site["id"], "script": script, "timeout_seconds": 15,
            "schedule_type": "daily", "timezone": "Asia/Shanghai", "minute": 17, "hour": 4,
            "weekday": 1, "retention_count": 1, "enabled": False}
    schedule = p.api("/schedules", body)
    assert schedule["script_site_id"] == site["id"] and schedule["release_id"] == site["php_version_id"]
    report["checks"].append("create and list preserve site and exact PHP binding")
    run = p.api("/schedules/" + schedule["id"] + "/run", {})
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        result = next(r for r in p.api("/schedules/runs?limit=100")["runs"] if r["id"] == run["id"])
        if result["state"] in ("succeeded", "failed"):
            break
        time.sleep(.5)
    assert result["state"] == "succeeded", result
    assert "PHP=8.4.25" in result["log"] and "UID=" + str(account.pw_uid) in result["log"]
    report["checks"].append("real scheduler worker, executor and systemd execute exact PHP as site user")
    bad = dict(body, name=body["name"] + " invalid", script="../outside.php")
    try:
        p.api("/schedules", bad)
    except RuntimeError as exc:
        assert "相对 PHP 文件路径" in str(exc), exc
    else:
        raise AssertionError("traversal schedule accepted")
    report["checks"].append("API rejects parent traversal")
    report["run"] = result
    report["schedule_id"] = schedule["id"]
    report["site_id"] = site["id"]
finally:
    if schedule:
        p.api("/schedules/" + schedule["id"], {"revision": schedule["revision"], "confirm_name": schedule["name"]}, method="DELETE")
    file.unlink(missing_ok=True)
    p.close()
report["ok"] = True
pathlib.Path(os.environ.get("PANEL_PHP_API_REPORT", "/tmp/m112-debian12-php-schedule-api.json")).write_text(json.dumps(report, ensure_ascii=False, indent=2))
print(json.dumps({"ok": True, "checks": report["checks"]}, ensure_ascii=False), flush=True)
