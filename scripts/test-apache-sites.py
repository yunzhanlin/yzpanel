#!/usr/bin/env python3
"""Switch a real PHP website to Apache behind Nginx, verify, then restore it."""
from panel_client import PanelClient, ROOT
import json, time

p = PanelClient()
report = {"checks": []}

def wait(job, expected="succeeded"):
    return p.wait(job, expected, timeout=180)

def apply(site_id, settings):
    current = p.api(f"/sites/{site_id}/settings")
    preview = p.api(f"/sites/{site_id}/settings/preview", {
        "settings": settings,
        "expected_revision": current["settings_revision"],
    })
    job = p.api(f"/sites/{site_id}/settings", {
        "settings": settings,
        "expected_revision": current["settings_revision"],
        "expected_config_sha": preview["config_sha"],
    })["job_id"]
    return wait(job), preview

def curl(host, path, port):
    result = p.vm("curl", "-fsS", "-H", f"Host: {host}", f"http://127.0.0.1:{port}{path}")
    return result.stdout.strip()

site = None
original = None
probe = None
try:
    candidates = [item for item in p.api("/sites") if item["status"] == "running" and item.get("php_version_id")]
    for item in candidates:
        current = p.api(f"/sites/{item['id']}/settings")
        if not current["settings"].get("tls") and current["settings"].get("mode", "files") == "files":
            site = current
            break
    assert site, "no running non-TLS PHP site available"
    original = json.loads(json.dumps(site["settings"]))
    root = original.get("document_root", "").strip("/")
    probe_name = f"apache-panel-{int(time.time())}.php"
    probe = (root + "/" if root else "") + probe_name
    marker = f"apache-site-{time.time_ns()}"
    p.api(f"/sites/{site['id']}/files/action", {
        "action": "create",
        "path": probe,
        "content": "<?php header('Content-Type: application/json'); echo json_encode(['marker'=>'" + marker + "','php'=>PHP_VERSION,'server'=>$_SERVER['SERVER_SOFTWARE']]);",
    })
    candidate = json.loads(json.dumps(original))
    candidate.update({"web_server": "apache", "mode": "files", "rewrite": "none", "rules": []})
    result, preview = apply(site["id"], candidate)
    assert any("Apache 2.4.68" in step["message"] for step in result["steps"]), result
    report["checks"].append("site settings generated and started the shared Apache 2.4.68 service")
    path = "/" + probe_name
    ingress = json.loads(curl(site["domain"], path, 19101))
    direct = json.loads(curl(site["domain"], path, 19080))
    assert ingress["marker"] == marker and direct["marker"] == marker
    assert ingress["php"] == site["php_version_id"].removeprefix("php-")
    assert direct["server"].startswith("Apache/2.4.68"), direct
    report["checks"].append("Nginx ingress and direct loopback Apache both executed the bound PHP-FPM version")
    assert p.vm("sudo", "systemctl", "is-active", "panel-apache").stdout.strip() == "active"
    config = p.vm("sudo", "cat", "/etc/panel/apache/httpd.conf").stdout
    assert site["domain"] in config and "/run/panel-php-" in config and "127.0.0.1:19080" in config
    report["checks"].append("Apache listens only on loopback and the generated vhost targets the site PHP socket")
    refs = p.api("/runtimes/apache-2.4.68/references")
    assert any(item["kind"] == "apache_site" and item["id"] == site["id"] for item in refs["recorded"]), refs
    assert any(item["kind"] == "process" and item["name"] == "httpd" for item in refs["actual"]), refs
    report["checks"].append("runtime lifecycle reports both the recorded site binding and real Apache processes")
    restored, _ = apply(site["id"], original)
    assert curl(site["domain"], path, 19101)
    assert p.vm("sudo", "systemctl", "is-active", "panel-apache", check=False).returncode != 0
    report["checks"].append("switching the last site back to Nginx stopped Apache and kept the website available")
    p.api(f"/sites/{site['id']}/files/action", {"action": "trash", "path": probe})
    probe = None
    report["site"] = {"id": site["id"], "domain": site["domain"], "php_version_id": site["php_version_id"]}
    (ROOT / ".local/m24-apache-sites-acceptance.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({"ok": True, "checks": len(report["checks"]), "site": site["domain"]}, ensure_ascii=False))
finally:
    if site and original:
        try:
            current = p.api(f"/sites/{site['id']}/settings")
            if current["settings"].get("web_server") == "apache":
                apply(site["id"], original)
        except Exception:
            pass
    if site and probe:
        try:
            p.api(f"/sites/{site['id']}/files/action", {"action": "trash", "path": probe})
        except Exception:
            pass
    p.close()
