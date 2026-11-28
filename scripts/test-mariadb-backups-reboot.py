#!/usr/bin/env python3
"""MariaDB backup catalog and restore acceptance across a whole x86 reboot."""
from panel_client import PanelClient, ROOT, DEV
import json, os, shlex, socket, subprocess, time

INSTANCE = os.environ.get("PANEL_VM", "panel-install-x86")
LIMA = DEV / "tools/lima/bin/limactl"
SSH_CONFIG = DEV / f"lima/{INSTANCE}/ssh.config"
REPORT = ROOT / ".local/m25-mariadb-backup-reboot-acceptance.json"


def ssh(*args):
    return subprocess.run(["ssh", "-F", str(SSH_CONFIG), "lima-" + INSTANCE, shlex.join(args)], text=True, capture_output=True, check=True)


def sql(client, item, credentials, statement):
    version = item["release_id"].removeprefix("mariadb-")
    prefix = f"/opt/panel/runtimes/mariadb/{version}"
    return client.vm("sudo", "env", f"LD_LIBRARY_PATH={prefix}/lib:{prefix}/lib64", prefix + "/bin/mariadb", "--no-defaults", "--protocol=tcp", "--host=127.0.0.1", f"--port={item['port']}", f"--user={credentials['username']}", "--password=" + credentials["password"], "--batch", "--skip-column-names", "-e", statement).stdout.strip()


p = PanelClient(); tunnel = None; instance = database = None
report = {"checks": []}
try:
    stamp = str(int(time.time()))
    boot_before = ssh("cat", "/proc/sys/kernel/random/boot_id").stdout.strip()
    instance = p.api("/mariadb/instances", {"name": "m25-backup-reboot-" + stamp, "release_id": "mariadb-11.8.9", "port": 13060, "memory_mb": 128})
    database = p.api(f"/mariadb/instances/{instance['id']}/databases", {"name": "reboot_" + stamp})
    credentials = p.api(f"/mariadb/databases/{database['id']}/credentials", {})
    sql(p, instance, credentials, f"CREATE TABLE `{database['name']}`.probe(id INT PRIMARY KEY,body VARCHAR(64)); INSERT INTO `{database['name']}`.probe VALUES(1,'before-reboot');")
    backup = p.api(f"/mariadb/databases/{database['id']}/backup", {})
    sql(p, instance, credentials, f"UPDATE `{database['name']}`.probe SET body='changed-after-backup' WHERE id=1;")
    p.close(); p = None
    env = {**os.environ, "LIMA_HOME": str(DEV / "lima")}
    subprocess.run([str(LIMA), "stop", INSTANCE], check=True, env=env, capture_output=True, text=True, timeout=120)
    subprocess.run([str(LIMA), "start", "--tty=false", INSTANCE], check=True, env=env, capture_output=True, text=True, timeout=180)
    boot_after = ssh("cat", "/proc/sys/kernel/random/boot_id").stdout.strip()
    assert boot_after != boot_before
    sock = socket.socket(); alive = sock.connect_ex(("127.0.0.1", 19129)) == 0; sock.close()
    if not alive:
        tunnel = subprocess.Popen(["ssh", "-F", str(SSH_CONFIG), "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "ExitOnForwardFailure=yes", "-N", "-L", "127.0.0.1:19129:127.0.0.1:19100", "lima-" + INSTANCE], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    for _ in range(150):
        try: p = PanelClient(); break
        except Exception: time.sleep(.4)
    if p is None: raise RuntimeError("panel did not return after reboot")
    for _ in range(180):
        live = next((x for x in p.api("/mariadb/instances")["instances"] if x["id"] == instance["id"]), None)
        if live and live["status"] == "running": break
        time.sleep(.5)
    assert live and live["status"] == "running"
    assert any(x["id"] == backup["id"] and x["sha256"] == backup["sha256"] for x in p.api("/mariadb/backups")["backups"])
    assert sql(p, live, credentials, f"SELECT body FROM `{database['name']}`.probe WHERE id=1;") == "changed-after-backup"
    report["checks"].append("a new boot id retained the database, current write, backup manifest and backup SHA-256")
    p.api(f"/mariadb/databases/{database['id']}/restore", {"backup_id": backup["id"], "confirm_name": database["name"]})
    assert sql(p, live, credentials, f"SELECT body FROM `{database['name']}`.probe WHERE id=1;") == "before-reboot"
    report["checks"].append("the retained backup restored its pre-reboot value after the whole-machine restart")
    for item in p.api("/mariadb/backups")["backups"]:
        if item["instance_id"] == instance["id"]: p.api(f"/mariadb/backups/{item['id']}", {"confirm_name": item["database_name"]}, "DELETE")
    p.api(f"/mariadb/databases/{database['id']}", {"confirm_name": database["name"]}, "DELETE"); database = None
    p.api(f"/mariadb/instances/{instance['id']}", {"confirm_name": instance["name"]}, "DELETE"); instance = None
    report["checks"].append("all retained and safety backups plus the temporary database and instance were cleaned")
    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({"ok": True, "checks": len(report["checks"]), "boot_changed": True}, ensure_ascii=False))
finally:
    if p:
        try:
            if instance:
                for item in p.api("/mariadb/backups")["backups"]:
                    if item["instance_id"] == instance["id"]: p.api(f"/mariadb/backups/{item['id']}", {"confirm_name": item["database_name"]}, "DELETE")
            if database: p.api(f"/mariadb/databases/{database['id']}", {"confirm_name": database["name"]}, "DELETE")
            if instance: p.api(f"/mariadb/instances/{instance['id']}", {"confirm_name": instance["name"]}, "DELETE")
            p.close()
        except Exception: pass
    if tunnel:
        tunnel.terminate()
        try: tunnel.wait(timeout=5)
        except subprocess.TimeoutExpired: tunnel.kill()
