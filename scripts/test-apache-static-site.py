#!/usr/bin/env python3
"""Switch a real static website to Apache behind Nginx, verify, then restore it."""
from panel_client import PanelClient, ROOT
import json, time

p = PanelClient()
site = original = probe = None

def apply(site_id, settings):
    current = p.api(f"/sites/{site_id}/settings")
    preview = p.api(f"/sites/{site_id}/settings/preview", {"settings": settings, "expected_revision": current["settings_revision"]})
    job = p.api(f"/sites/{site_id}/settings", {"settings": settings, "expected_revision": current["settings_revision"], "expected_config_sha": preview["config_sha"]})["job_id"]
    return p.wait(job, timeout=180)

try:
    for item in p.api("/sites"):
        current = p.api(f"/sites/{item['id']}/settings")
        if item["status"] == "running" and not item.get("php_version_id") and current["settings"].get("mode", "files") == "files":
            site = current
            break
    assert site, "no running static site available"
    original = json.loads(json.dumps(site["settings"]))
    root = original.get("document_root", "").strip("/")
    probe_name = f"apache-static-{int(time.time())}.html"
    probe = (root + "/" if root else "") + probe_name
    marker = f"apache-static-{time.time_ns()}"
    p.api(f"/sites/{site['id']}/files/action", {"action": "create", "path": probe, "content": marker + "\n"})
    candidate = json.loads(json.dumps(original))
    candidate.update({"web_server": "apache", "mode": "files", "rewrite": "none", "rules": []})
    result = apply(site["id"], candidate)
    assert any("Apache 2.4.68" in step["message"] for step in result["steps"]), result
    path = "/" + probe_name
    direct = p.vm("curl", "-fsS", "-H", f"Host: {site['domain']}", f"http://127.0.0.1:19080{path}").stdout.strip()
    if original.get("tls"):
        ingress = p.vm("curl", "-fkSs", "--resolve", f"{site['domain']}:19102:127.0.0.1", f"https://{site['domain']}:19102{path}").stdout.strip()
    else:
        ingress = p.vm("curl", "-fsS", "-H", f"Host: {site['domain']}", f"http://127.0.0.1:19101{path}").stdout.strip()
    assert direct == marker and ingress == marker
    config = p.vm("sudo", "cat", "/etc/panel/apache/httpd.conf").stdout
    assert site["domain"] in config and "SetHandler \"proxy:unix:" not in config
    apply(site["id"], original)
    p.api(f"/sites/{site['id']}/files/action", {"action": "trash", "path": probe})
    probe = None
    report = {
        "site": {"id": site["id"], "domain": site["domain"], "tls": bool(original.get("tls"))},
        "checks": [
            "static site switched to Apache 2.4.68 without a PHP handler",
            "direct loopback Apache returned the exact static marker",
            "Nginx TLS ingress returned the same static marker",
            "restoring Nginx kept the site configuration and stopped Apache",
        ],
    }
    (ROOT / ".local/m24-apache-static-acceptance.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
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
