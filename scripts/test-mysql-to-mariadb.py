#!/usr/bin/env python3
"""Real MySQL to MariaDB compatible-table migration acceptance."""
from panel_client import PanelClient, ROOT
import json, os, time

p = PanelClient()
instance = database = None
report = {"checks": []}
EXECUTOR = os.environ.get("PANEL_EXECUTOR", "/opt/panel/current/bin/panel-executor")


def mysql_sql(server, statement):
    return p.vm(
        "sudo", EXECUTOR, "--database-cli", server["id"], "--",
        "--batch", "--skip-column-names", "--default-character-set=utf8mb4",
        input=statement,
    ).stdout.strip()


def mariadb_sql(item, credentials, statement, check=True):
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
    state = p.api("/databases")
    server = next(item for item in state["servers"] if item["release_id"] == "mysql-8.4.11" and item["status"] == "running")
    source = next(item for item in state["databases"] if item["server_id"] == server["id"] and item["name"] == "panelxacceptance" and item["status"] == "ready")
    incompatible = next(item for item in state["databases"] if item["server_id"] == server["id"] and item["name"] == "panel_acceptance" and item["status"] == "ready")
    before = mysql_sql(server, "SELECT id FROM panelxacceptance.panel_probe ORDER BY id;")
    assert before == "99", before

    stamp = str(int(time.time()))
    instance = p.api("/mariadb/instances", {
        "name": "m25-migrate-" + stamp, "release_id": "mariadb-11.8.9", "port": 13058, "memory_mb": 128,
    })
    try:
        p.api(f"/mariadb/instances/{instance['id']}/migrations/mysql", {
            "source_database_id": incompatible["id"], "target_name": "reject_" + stamp,
            "confirm_name": incompatible["name"],
        })
        raise AssertionError("source with a view was accepted")
    except RuntimeError as e:
        assert "基础表" in str(e), e
    assert not p.api("/mariadb/databases")["databases"]
    report["checks"].append("compatibility preflight rejected a MySQL database containing a view before creating any target database")

    result = p.api(f"/mariadb/instances/{instance['id']}/migrations/mysql", {
        "source_database_id": source["id"], "target_name": "migrated_" + stamp,
        "confirm_name": source["name"],
    })
    database = result["database"]
    assert result["source"] == "mysql-8.4.11" and result["target"] == "mariadb-11.8.9"
    assert result["tables"] == 1 and result["rows"] == 1, result
    credentials = p.api(f"/mariadb/databases/{database['id']}/credentials", {})
    migrated = mariadb_sql(instance, credentials, f"SELECT id FROM `{database['name']}`.panel_probe ORDER BY id;").stdout.strip()
    assert migrated == before
    denied = mariadb_sql(instance, credentials, "SELECT COUNT(*) FROM mysql.user;", check=False)
    assert denied.returncode != 0
    report["checks"].append("MySQL 8.4 base-table data migrated to MariaDB 11.8 with matching row fingerprint and a newly scoped target account")

    assert mysql_sql(server, "SELECT id FROM panelxacceptance.panel_probe ORDER BY id;") == before
    assert any(item["id"] == source["id"] for item in p.api("/databases")["databases"])
    report["checks"].append("the MySQL source database and its original data remained available after target delivery")

    p.api(f"/mariadb/databases/{database['id']}", {"confirm_name": database["name"]}, "DELETE")
    database = None
    p.api(f"/mariadb/instances/{instance['id']}", {"confirm_name": instance["name"]}, "DELETE")
    instance = None
    report["checks"].append("typed cleanup removed the migrated target and temporary MariaDB instance")
    (ROOT / ".local/m25-mysql-to-mariadb-acceptance.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({"ok": True, "checks": len(report["checks"])}, ensure_ascii=False))
finally:
    if database:
        try:
            p.api(f"/mariadb/databases/{database['id']}", {"confirm_name": database["name"]}, "DELETE")
        except Exception:
            pass
    if instance:
        try:
            p.api(f"/mariadb/instances/{instance['id']}", {"confirm_name": instance["name"]}, "DELETE")
        except Exception:
            pass
    p.close()
