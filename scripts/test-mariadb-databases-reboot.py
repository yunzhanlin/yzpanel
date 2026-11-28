#!/usr/bin/env python3
"""Managed MariaDB database and credential persistence across a whole x86 VM reboot."""
from panel_client import PanelClient, ROOT, DEV
import json, os, shlex, socket, subprocess, time

INSTANCE = os.environ.get("PANEL_VM", "panel-install-x86")
LIMA = DEV / "tools/lima/bin/limactl"
SSH_CONFIG = DEV / f"lima/{INSTANCE}/ssh.config"
REPORT = ROOT / ".local/m25-mariadb-database-reboot-acceptance.json"
report = {"checks": []}


def ssh(*args, check=True):
    return subprocess.run(
        ["ssh", "-F", str(SSH_CONFIG), "lima-" + INSTANCE, shlex.join(args)],
        text=True, capture_output=True, check=check,
    )


def sql(client, item, credentials, statement):
    version = item["release_id"].removeprefix("mariadb-")
    prefix = f"/opt/panel/runtimes/mariadb/{version}"
    return client.vm(
        "sudo", "env", f"LD_LIBRARY_PATH={prefix}/lib:{prefix}/lib64",
        prefix + "/bin/mariadb", "--no-defaults", "--protocol=tcp",
        "--host=127.0.0.1", f"--port={item['port']}",
        f"--user={credentials['username']}", "--password=" + credentials["password"],
        "--batch", "--skip-column-names", "-e", statement,
    ).stdout.strip()


p = PanelClient()
instance = database = credentials = None
tunnel = None
try:
    stamp = str(int(time.time()))
    boot_before = ssh("cat", "/proc/sys/kernel/random/boot_id").stdout.strip()
    instance = p.api("/mariadb/instances", {
        "name": "m25-reboot-" + stamp,
        "release_id": "mariadb-11.8.9", "port": 13057, "memory_mb": 128,
    })
    database = p.api(f"/mariadb/instances/{instance['id']}/databases", {"name": "persist_" + stamp})
    credentials = p.api(f"/mariadb/databases/{database['id']}/credentials", {})
    marker = "m25-reboot-" + str(time.time_ns())
    sql(p, instance, credentials, f"CREATE TABLE `{database['name']}`.probe(id INT PRIMARY KEY,body VARCHAR(64)); INSERT INTO `{database['name']}`.probe VALUES(1,'{marker}');")
    manifest = f"/etc/panel/mariadb/{instance['id']}/databases/{database['id']}.json"
    mode = ssh("sudo", "stat", "-c", "%a", manifest).stdout.strip()
    assert mode == "600", mode
    report["checks"].append("created a real managed database, stored a marker through its scoped account and kept the credential manifest mode at 0600")
    p.close()
    p = None

    env = {**os.environ, "LIMA_HOME": str(DEV / "lima")}
    subprocess.run([str(LIMA), "stop", INSTANCE], check=True, env=env, capture_output=True, text=True, timeout=120)
    subprocess.run([str(LIMA), "start", "--tty=false", INSTANCE], check=True, env=env, capture_output=True, text=True, timeout=180)
    boot_after = ssh("cat", "/proc/sys/kernel/random/boot_id").stdout.strip()
    assert boot_after and boot_after != boot_before, (boot_before, boot_after)

    sock = socket.socket()
    alive = sock.connect_ex(("127.0.0.1", 19129)) == 0
    sock.close()
    if not alive:
        tunnel = subprocess.Popen(
            ["ssh", "-F", str(SSH_CONFIG), "-o", "ControlMaster=no", "-o", "ControlPath=none",
             "-o", "ExitOnForwardFailure=yes", "-N", "-L", "127.0.0.1:19129:127.0.0.1:19100", "lima-" + INSTANCE],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
    for _ in range(150):
        try:
            p = PanelClient()
            break
        except Exception:
            time.sleep(.4)
    if p is None:
        raise RuntimeError("panel did not return after reboot")
    report["checks"].append("the x86 machine received a new boot id and the panel API returned through a fresh SSH tunnel")

    for _ in range(180):
        items = {item["id"]: item for item in p.api("/mariadb/instances")["instances"]}
        if items.get(instance["id"], {}).get("status") == "running":
            break
        time.sleep(.5)
    live = items[instance["id"]]
    assert live["status"] == "running", live
    listed = p.api("/mariadb/databases")["databases"]
    assert any(item == database for item in listed), listed
    restored_credentials = p.api(f"/mariadb/databases/{database['id']}/credentials", {})
    assert restored_credentials == credentials
    assert sql(p, live, restored_credentials, f"SELECT body FROM `{database['name']}`.probe WHERE id=1;") == marker
    services = ssh("sudo", "systemctl", "is-active", "panel", "panel-executor", "panel-mariadb@" + instance["id"]).stdout.split()
    assert services == ["active", "active", "active"], services
    report["checks"].append("the managed database manifest, exact credentials, SQL marker and MariaDB instance all survived the whole-machine reboot")

    p.api(f"/mariadb/databases/{database['id']}", {"confirm_name": database["name"]}, "DELETE")
    database = None
    p.api(f"/mariadb/instances/{instance['id']}", {"confirm_name": instance["name"]}, "DELETE")
    instance = None
    report["checks"].append("typed cleanup removed the database accounts, schema and temporary instance after reboot verification")
    REPORT.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({"ok": True, "checks": len(report["checks"]), "boot_changed": True}, ensure_ascii=False))
finally:
    if p:
        try:
            if database:
                p.api(f"/mariadb/databases/{database['id']}", {"confirm_name": database["name"]}, "DELETE")
            if instance:
                p.api(f"/mariadb/instances/{instance['id']}", {"confirm_name": instance["name"]}, "DELETE")
            p.close()
        except Exception:
            pass
    if tunnel:
        tunnel.terminate()
        try:
            tunnel.wait(timeout=5)
        except subprocess.TimeoutExpired:
            tunnel.kill()
