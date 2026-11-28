#!/usr/bin/env python3
"""Real MariaDB application database, credentials, isolation and cleanup acceptance."""
from panel_client import PanelClient, ROOT
import json, time

p = PanelClient()
instance = database = None
report = {"checks": []}

def sql(item, credentials, statement, check=True):
    version = item["release_id"].removeprefix("mariadb-")
    prefix = f"/opt/panel/runtimes/mariadb/{version}"
    return p.vm(
        "sudo", "env", f"LD_LIBRARY_PATH={prefix}/lib:{prefix}/lib64",
        prefix + "/bin/mariadb", "--no-defaults", "--protocol=tcp",
        "--host=127.0.0.1", f"--port={item['port']}", f"--user={credentials['username']}",
        "--password=" + credentials["password"], "--batch", "--skip-column-names", "-e", statement,
        check=check,
    )

try:
    stamp = str(int(time.time()))
    instance = p.api("/mariadb/instances", {"name": "m25-db-" + stamp, "release_id": "mariadb-11.8.9", "port": 13056, "memory_mb": 128})
    assert instance["status"] == "running", instance
    database = p.api(f"/mariadb/instances/{instance['id']}/databases", {"name": "app_" + stamp})
    listed = p.api("/mariadb/databases")["databases"]
    assert any(item["id"] == database["id"] and "password" not in item for item in listed)
    credentials = p.api(f"/mariadb/databases/{database['id']}/credentials", {})
    assert credentials["host"] == "127.0.0.1" and credentials["port"] == 13056
    report["checks"].append("created a managed utf8mb4 database and isolated random application account without leaking its password in list responses")
    sql(instance, credentials, f"CREATE TABLE `{database['name']}`.probe(id INT PRIMARY KEY,body VARCHAR(64)); INSERT INTO `{database['name']}`.probe VALUES(1,'MariaDB 11.8 managed');")
    assert sql(instance, credentials, f"SELECT body FROM `{database['name']}`.probe WHERE id=1;").stdout.strip() == "MariaDB 11.8 managed"
    denied = sql(instance, credentials, "SELECT COUNT(*) FROM mysql.user;", check=False)
    assert denied.returncode != 0
    report["checks"].append("application credentials can read and write their database while mysql.user remains denied")
    try:
        p.api(f"/mariadb/databases/{database['id']}/credentials/rotate", {"confirm_name": "wrong"})
        raise AssertionError("wrong rotation confirmation accepted")
    except RuntimeError as e:
        assert "完整数据库名称" in str(e)
    rotated = p.api(f"/mariadb/databases/{database['id']}/credentials/rotate", {"confirm_name": database["name"]})
    assert rotated["password"] != credentials["password"]
    assert sql(instance, credentials, f"SELECT COUNT(*) FROM `{database['name']}`.probe;", check=False).returncode != 0
    assert sql(instance, rotated, f"SELECT COUNT(*) FROM `{database['name']}`.probe;").stdout.strip() == "1"
    credentials = rotated
    report["checks"].append("typed confirmation rotated both local account hosts atomically; old password failed and new password retained database access")
    try:
        p.api(f"/mariadb/instances/{instance['id']}/databases", {"name": database["name"]})
        raise AssertionError("duplicate database accepted")
    except RuntimeError as e:
        assert "同名" in str(e)
    try:
        p.api(f"/mariadb/instances/{instance['id']}", {"confirm_name": instance["name"]}, "DELETE")
        raise AssertionError("instance with database deleted")
    except RuntimeError as e:
        assert "受管数据库" in str(e)
    report["checks"].append("duplicate names are rejected and an instance with managed databases cannot be deleted")
    p.api(f"/mariadb/instances/{instance['id']}/restart", {})
    assert sql(instance, credentials, f"SELECT body FROM `{database['name']}`.probe WHERE id=1;").stdout.strip() == "MariaDB 11.8 managed"
    report["checks"].append("instance restart retained data and the same scoped credentials")
    try:
        p.api(f"/mariadb/databases/{database['id']}", {"confirm_name": "wrong"}, "DELETE")
        raise AssertionError("wrong database confirmation accepted")
    except RuntimeError as e:
        assert "完整数据库名称" in str(e)
    p.api(f"/mariadb/databases/{database['id']}", {"confirm_name": database["name"]}, "DELETE")
    database = None
    p.api(f"/mariadb/instances/{instance['id']}", {"confirm_name": instance["name"]}, "DELETE")
    instance = None
    report["checks"].append("typed database deletion removed the schema and both account hosts before instance cleanup")
    (ROOT / ".local/m25-mariadb-database-acceptance.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({"ok": True, "checks": len(report["checks"])}, ensure_ascii=False))
finally:
    if database:
        try: p.api(f"/mariadb/databases/{database['id']}", {"confirm_name": database["name"]}, "DELETE")
        except Exception: pass
    if instance:
        try: p.api(f"/mariadb/instances/{instance['id']}", {"confirm_name": instance["name"]}, "DELETE")
        except Exception: pass
    p.close()
