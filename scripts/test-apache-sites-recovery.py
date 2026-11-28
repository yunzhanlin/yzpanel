#!/usr/bin/env python3
"""Force an Apache port conflict and prove the original Nginx site is restored."""
from panel_client import PanelClient, ROOT
import hashlib, json

p = PanelClient()
unit = "panel-apache-port-conflict"
try:
    site = None
    for item in p.api("/sites"):
        current = p.api(f"/sites/{item['id']}/settings")
        if item["status"] == "running" and item.get("php_version_id") and not current["settings"].get("tls") and current["settings"].get("mode", "files") == "files":
            site = current
            break
    assert site, "no suitable PHP site"
    original = json.loads(json.dumps(site["settings"]))
    config_path = f"/etc/panel/sites-enabled/{site['id']}.conf"
    before = p.vm("sudo", "cat", config_path).stdout
    before_hash = hashlib.sha256(before.encode()).hexdigest()
    p.vm("sudo", "systemd-run", "--unit", unit, "--property=Type=simple", "/usr/bin/python3", "-m", "http.server", "19080", "--bind", "127.0.0.1")
    for _ in range(20):
        if p.vm("curl", "-fsS", "http://127.0.0.1:19080/", check=False).returncode == 0:
            break
    else:
        raise AssertionError("conflict listener did not start")
    candidate = json.loads(json.dumps(original))
    candidate.update({"web_server": "apache", "mode": "files", "rewrite": "none", "rules": []})
    preview = p.api(f"/sites/{site['id']}/settings/preview", {"settings": candidate, "expected_revision": site["settings_revision"]})
    job_id = p.api(f"/sites/{site['id']}/settings", {"settings": candidate, "expected_revision": site["settings_revision"], "expected_config_sha": preview["config_sha"]})["job_id"]
    failed = p.wait(job_id, expected="failed", timeout=180)
    assert "Apache 服务启动失败" in failed["error"] or "HTTP 验证失败" in failed["error"], failed
    current = p.api(f"/sites/{site['id']}/settings")
    assert current["settings"].get("web_server", "nginx") == original.get("web_server", "nginx")
    assert current["status"] == site["status"] == "running"
    after = p.vm("sudo", "cat", config_path).stdout
    assert hashlib.sha256(after.encode()).hexdigest() == before_hash
    page = p.vm("curl", "-fsS", "-H", f"Host: {site['domain']}", "http://127.0.0.1:19101/").stdout
    assert page
    assert p.vm("sudo", "systemctl", "is-active", "panel-apache", check=False).returncode != 0
    assert p.vm("sudo", "systemctl", "is-enabled", "panel-apache", check=False).returncode != 0
    report = {
        "site": {"id": site["id"], "domain": site["domain"]},
        "checks": [
            "a real loopback port conflict made the Apache start fail",
            "the job reported failure instead of committing the candidate settings",
            "the successfully restored site retained its original running state",
            "the prior Nginx configuration SHA-256 was restored exactly",
            "the original website remained available",
            "Apache active and enabled states returned to inactive and disabled",
        ],
    }
    (ROOT / ".local/m24-apache-sites-recovery-acceptance.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({"ok": True, "checks": len(report["checks"]), "site": site["domain"]}, ensure_ascii=False))
finally:
    p.vm("sudo", "systemctl", "stop", unit, check=False)
    p.vm("sudo", "systemctl", "reset-failed", unit, check=False)
    p.close()
