#!/usr/bin/env python3
"""Accept one site's WAF opt-out against a real disposable Linux installation."""

import json
import os
import pathlib
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor

from panel_client import PanelClient


def main():
    panel = PanelClient()
    report = {"checks": []}
    site = None
    waf_installed_by_test = False
    try:
        def events_for_site(minimum=0):
            deadline = time.monotonic() + 5
            while True:
                events = [item for item in panel.api("/software/nginx-waf/events")["events"] if item["site"] == site["domain"]]
                if len(events) >= minimum or time.monotonic() >= deadline:
                    return events
                time.sleep(0.1)

        software = panel.api("/software")
        waf = next(item for item in software["status"] if item["id"] == "nginx-waf")
        if waf["installed"]:
            raise RuntimeError("use a disposable host without an existing WAF installation")
        slug = "waf-qa-" + uuid.uuid4().hex[:8]
        job = panel.api("/sites", {"name": "WAF 单站开关验收", "slug": slug})["job_id"]
        panel.wait(job, timeout=240)
        site = next(item for item in panel.api("/sites") if item["slug"] == slug)
        attack = "/not-found?probe=%3Cscript%3E"
        normal = "/not-found?probe=ordinary"
        assert panel.page(site, normal)[0] == 404
        assert panel.page(site, attack)[0] == 404
        report["checks"].append("test site responds normally before WAF installation")

        settings = {"profile": "balanced", "rate_per_second": 20}
        panel.wait(panel.api("/software/nginx-waf/install", {"settings": settings})["job_id"], timeout=240)
        waf_installed_by_test = True
        installed = next(item for item in panel.api("/software")["status"] if item["id"] == "nginx-waf")
        assert installed["installed"] and installed["version"] == "1.1" and installed["healthy"]
        assert not [item for item in panel.api("/software/nginx-waf/events")["events"] if item["site"] == site["domain"]]
        assert panel.page(site, normal)[0] == 404
        assert panel.page(site, attack)[0] == 403
        matched = events_for_site(1)
        assert len(matched) == 1 and matched[0]["status"] == 403 and matched[0]["bad_args"] == "1", matched
        assert "probe=" not in json.dumps(matched) and "script" not in json.dumps(matched)
        report["checks"].append("installed WAF blocks XSS query, records only the blocked request and omits query content")

        def update(enabled):
            current = panel.api(f"/sites/{site['id']}/settings")
            candidate = {**current["settings"], "waf_enabled": enabled}
            preview = panel.api(f"/sites/{site['id']}/settings/preview", {
                "settings": candidate, "expected_revision": current["settings_revision"]
            })
            contains = "include /etc/panel/waf/server.d/*.conf;" in preview["candidate"]
            assert contains == enabled, "WAF preview does not reflect the site switch"
            result = panel.api(f"/sites/{site['id']}/settings", {
                "settings": candidate,
                "expected_revision": current["settings_revision"],
                "expected_config_sha": preview["config_sha"],
            })
            panel.wait(result["job_id"], timeout=240)
            actual = panel.api(f"/sites/{site['id']}/settings")
            assert actual["settings"]["waf_enabled"] == enabled
            return actual

        update(False)
        assert panel.page(site, attack)[0] == 404
        time.sleep(0.3)
        assert len(events_for_site()) == 1
        report["checks"].append("disabled site bypasses WAF while ordinary requests remain available")

        panel.wait(panel.api("/software/nginx-waf/configure", {"settings": {"profile": "strict", "rate_per_second": 20}})["job_id"], timeout=240)
        assert panel.page(site, attack)[0] == 404
        actual = panel.api(f"/sites/{site['id']}/config")["content"]
        assert "include /etc/panel/waf/server.d/*.conf;" not in actual
        report["checks"].append("global WAF reconfiguration preserves site opt-out")

        update(True)
        assert panel.page(site, attack)[0] == 403
        assert len(events_for_site(2)) == 2
        report["checks"].append("reenabled site blocks the same request again")

        panel.wait(panel.api("/software/nginx-waf/configure", {"settings": {"profile": "strict", "rate_per_second": 5}})["job_id"], timeout=240)
        gate = threading.Barrier(80)
        def burst_request(index):
            gate.wait(timeout=15)
            request = urllib.request.Request(
                f"http://127.0.0.1:19101/rate-qa-{index}", headers={"Host": site["domain"]}
            )
            try:
                with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=10) as response:
                    return response.status
            except urllib.error.HTTPError as error:
                return error.code
        with ThreadPoolExecutor(max_workers=80) as pool:
            statuses = list(pool.map(burst_request, range(80)))
        assert 429 in statuses, statuses
        rate_events = [item for item in events_for_site(3)
                       if item["status"] == 429 and item["rate"] == "REJECTED"]
        assert rate_events, "rate-limit rejection was not logged"
        report["checks"].append("concurrent ordinary requests trigger and log a genuine 429 rate-limit rejection")
        panel.wait(panel.api("/software/nginx-waf/uninstall", {"settings": {}})["job_id"], timeout=240)
        waf_installed_by_test = False
        assert panel.page(site, attack)[0] == 404
        report["checks"].append("WAF uninstall restores ordinary site response")
        report["site_archived"] = False
        report["ok"] = True
    finally:
        if waf_installed_by_test:
            try:
                panel.wait(panel.api("/software/nginx-waf/uninstall", {"settings": {}})["job_id"], timeout=240)
            except Exception as exc:
                report["waf_cleanup_error"] = str(exc)
        if site is not None:
            try:
                panel.wait(panel.api(f"/sites/{site['id']}", {"confirm_domain": site["domain"]}, method="DELETE")["job_id"], timeout=240)
                report["site_archived"] = True
            except Exception as exc:
                report["site_cleanup_error"] = str(exc)
        report["ok"] = bool(report.get("ok") and report.get("site_archived") and not report.get("waf_cleanup_error") and not report.get("site_cleanup_error"))
        report_path = pathlib.Path(os.environ.get("PANEL_WAF_SITE_REPORT", "/tmp/panel-waf-site-acceptance.json"))
        report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2))
        panel.close()
    if not report["ok"]:
        raise RuntimeError("test cleanup or verification failed")
    print("PASS site WAF opt-out and global reconfiguration", flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"FAIL {error}", file=sys.stderr)
        raise
