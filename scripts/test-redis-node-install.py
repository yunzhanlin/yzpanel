#!/usr/bin/env python3
"""Install and exercise every pinned Redis and Node.js runtime."""
from panel_client import PanelClient, ROOT
import json

p = PanelClient()
report = {"checks": [], "installed": []}
try:
    inventory = p.api("/runtimes")
    catalog = {item["family"]: item for item in inventory["catalog"]}
    assert [r["id"] for r in catalog["redis"]["releases"]] == ["redis-7.4.9", "redis-8.2.10"]
    assert [r["id"] for r in catalog["node"]["releases"]] == ["node-22.23.2", "node-24.21.0"]
    assert all(len(r["sha256"]) == 64 for family in ("redis", "node") for r in catalog[family]["releases"])
    report["checks"].append("API exposes two pinned Redis and two architecture-specific Node.js releases")

    for release in ("node-22.23.2", "node-24.21.0", "redis-7.4.9", "redis-8.2.10"):
        job = p.api("/runtimes/install", {"release_id": release})["job_id"]
        result = p.wait(job, timeout=3600)
        actual = next(x for x in p.api("/runtimes")["installed"] if x["id"] == release)
        assert actual["status"] == "installed", actual
        report["installed"].append({"release": release, "job_id": job, "steps": result["steps"], "actual": actual})
        (ROOT / ".local/m21-redis-node-install-acceptance.json").write_text(json.dumps(report, ensure_ascii=False, indent=2))

    for release in ("node-22.23.2", "node-24.21.0"):
        version = release.removeprefix("node-")
        prefix = f"/opt/panel/runtimes/node/{version}"
        node = p.vm("sudo", prefix + "/bin/node", "-e", "console.log(JSON.stringify({runtime:process.version,sum:6*7}))").stdout.strip()
        assert json.loads(node) == {"runtime": "v" + version, "sum": 42}, node
        npm = p.vm("sudo", "env", f"PATH={prefix}/bin:/usr/bin:/bin", prefix + "/bin/npm", "--version").stdout.strip()
        assert npm and p.vm("sudo", "test", "-L", prefix + "/bin/npm").returncode == 0
    report["checks"].append("both Node.js LTS versions execute JavaScript and their preserved npm links")

    for index, release in enumerate(("redis-7.4.9", "redis-8.2.10")):
        version = release.removeprefix("redis-")
        prefix = f"/opt/panel/runtimes/redis/{version}"
        port = 16379 + index
        unit = f"panel-m21-{version.replace('.', '-')}.service"
        p.vm("sudo", "systemd-run", "--unit=" + unit.removesuffix(".service"), "--property=RuntimeMaxSec=120", prefix + "/bin/redis-server", "--bind", "127.0.0.1", "--port", str(port), "--save", "", "--appendonly", "no", "--protected-mode", "yes", "--dir", "/tmp")
        pong = ""
        for _ in range(30):
            result = p.vm("sudo", prefix + "/bin/redis-cli", "-h", "127.0.0.1", "-p", str(port), "PING", check=False)
            if result.returncode == 0:
                pong = result.stdout.strip()
                break
            import time; time.sleep(.2)
        assert pong == "PONG", (release, pong)
        p.vm("sudo", "systemctl", "stop", unit, check=False)
        p.vm("sudo", "systemctl", "reset-failed", unit, check=False)
    report["checks"].append("both Redis versions start independently on loopback and answer PING")

    current = {x["id"]: x for x in p.api("/runtimes")["installed"]}
    assert all(current[r]["status"] == "installed" for r in ("node-22.23.2", "node-24.21.0", "redis-7.4.9", "redis-8.2.10"))
    report["checks"].append("executor inventory re-verifies all four exact versions")
    (ROOT / ".local/m21-redis-node-install-acceptance.json").write_text(json.dumps(report, ensure_ascii=False, indent=2))
    print(json.dumps({"ok": True, "checks": len(report["checks"]), "installed": 4}, ensure_ascii=False))
finally:
    p.close()
