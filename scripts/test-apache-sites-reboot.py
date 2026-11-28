#!/usr/bin/env python3
"""Prepare or verify an Apache-backed site across a real machine reboot."""
from panel_client import PanelClient, ROOT
import argparse, json, time

STATE = ROOT / ".local/m24-apache-sites-reboot-state.json"
REPORT = ROOT / ".local/m24-apache-sites-reboot-acceptance.json"

parser = argparse.ArgumentParser()
parser.add_argument("phase", choices=("prepare", "verify-restore"))
args = parser.parse_args()
p = PanelClient()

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
    return p.wait(job, timeout=180)

def curl(host, path, port):
    return p.vm("curl", "-fsS", "-H", f"Host: {host}", f"http://127.0.0.1:{port}{path}").stdout.strip()

try:
    if args.phase == "prepare":
        candidates = [item for item in p.api("/sites") if item["status"] == "running" and item.get("php_version_id")]
        site = None
        for item in candidates:
            current = p.api(f"/sites/{item['id']}/settings")
            if not current["settings"].get("tls") and current["settings"].get("mode", "files") == "files":
                site = current
                break
        assert site, "no running non-TLS PHP site available"
        original = json.loads(json.dumps(site["settings"]))
        root = original.get("document_root", "").strip("/")
        probe_name = f"apache-reboot-{int(time.time())}.php"
        probe = (root + "/" if root else "") + probe_name
        marker = f"apache-reboot-{time.time_ns()}"
        p.api(f"/sites/{site['id']}/files/action", {
            "action": "create", "path": probe,
            "content": "<?php header('Content-Type: application/json'); echo json_encode(['marker'=>'" + marker + "','php'=>PHP_VERSION,'server'=>$_SERVER['SERVER_SOFTWARE']]);",
        })
        candidate = json.loads(json.dumps(original))
        candidate.update({"web_server": "apache", "mode": "files", "rewrite": "none", "rules": []})
        apply(site["id"], candidate)
        payload = json.loads(curl(site["domain"], "/" + probe_name, 19101))
        assert payload["marker"] == marker and payload["server"].startswith("Apache/2.4.68")
        assert p.vm("sudo", "systemctl", "is-active", "panel-apache").stdout.strip() == "active"
        assert p.vm("sudo", "systemctl", "is-enabled", "panel-apache").stdout.strip() == "enabled"
        STATE.write_text(json.dumps({
            "site": {"id": site["id"], "domain": site["domain"], "php_version_id": site["php_version_id"]},
            "original": original, "probe": probe, "probe_name": probe_name, "marker": marker,
            "prepared_at": int(time.time()),
        }, ensure_ascii=False, indent=2) + "\n")
        print(json.dumps({"ok": True, "phase": "prepare", "site": site["domain"]}, ensure_ascii=False))
    else:
        state = json.loads(STATE.read_text())
        site = state["site"]
        payload = json.loads(curl(site["domain"], "/" + state["probe_name"], 19101))
        assert payload["marker"] == state["marker"]
        assert payload["php"] == site["php_version_id"].removeprefix("php-")
        assert payload["server"].startswith("Apache/2.4.68")
        assert p.vm("sudo", "systemctl", "is-active", "panel-apache").stdout.strip() == "active"
        assert p.vm("sudo", "systemctl", "is-enabled", "panel-apache").stdout.strip() == "enabled"
        current = p.api(f"/sites/{site['id']}/settings")
        assert current["settings"].get("web_server") == "apache"
        apply(site["id"], state["original"])
        assert curl(site["domain"], "/" + state["probe_name"], 19101)
        assert p.vm("sudo", "systemctl", "is-active", "panel-apache", check=False).returncode != 0
        assert p.vm("sudo", "systemctl", "is-enabled", "panel-apache", check=False).returncode != 0
        p.api(f"/sites/{site['id']}/files/action", {"action": "trash", "path": state["probe"]})
        REPORT.write_text(json.dumps({
            "site": site,
            "checks": [
                "Apache service remained enabled and active after the x86 machine reboot",
                "Nginx ingress reached the same Apache 2.4.68 PHP probe after reboot",
                "the configured PHP-FPM version remained bound after reboot",
                "restoring the final site to Nginx disabled and stopped Apache",
            ],
            "verified_at": int(time.time()),
        }, ensure_ascii=False, indent=2) + "\n")
        STATE.unlink(missing_ok=True)
        print(json.dumps({"ok": True, "phase": "verify-restore", "checks": 4}, ensure_ascii=False))
finally:
    p.close()
