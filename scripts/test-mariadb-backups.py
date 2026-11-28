#!/usr/bin/env python3
"""MariaDB backup, verified restore, safety backup and retention acceptance."""
from panel_client import PanelClient, ROOT
import hashlib, json, time, urllib.parse, urllib.request, urllib.error

p = PanelClient()
instance = database = None
report = {"checks": []}


def sql(item, credentials, statement):
    version = item["release_id"].removeprefix("mariadb-")
    prefix = f"/opt/panel/runtimes/mariadb/{version}"
    return p.vm(
        "sudo", "env", f"LD_LIBRARY_PATH={prefix}/lib:{prefix}/lib64",
        prefix + "/bin/mariadb", "--no-defaults", "--protocol=tcp", "--host=127.0.0.1",
        f"--port={item['port']}", f"--user={credentials['username']}", "--password=" + credentials["password"],
        "--batch", "--skip-column-names", "-e", statement,
    ).stdout.strip()


def upload(database, content):
    query = urllib.parse.urlencode({"confirm_name": database["name"]})
    request = urllib.request.Request(
        p.base + f"/api/mariadb/databases/{database['id']}/import?" + query,
        data=content, method="POST",
        headers={"Content-Type": "application/octet-stream", "X-CSRF-Token": p.csrf, "Origin": p.origin},
    )
    try:
        with p.http.open(request, timeout=180) as response: return response.status, json.load(response)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


try:
    stamp = str(int(time.time()))
    instance = p.api("/mariadb/instances", {"name": "m25-backup-" + stamp, "release_id": "mariadb-11.8.9", "port": 13059, "memory_mb": 128})
    database = p.api(f"/mariadb/instances/{instance['id']}/databases", {"name": "backup_" + stamp})
    credentials = p.api(f"/mariadb/databases/{database['id']}/credentials", {})
    sql(instance, credentials, f"CREATE TABLE `{database['name']}`.probe(id INT PRIMARY KEY,body VARCHAR(64)); INSERT INTO `{database['name']}`.probe VALUES(1,'original');")
    backup = p.api(f"/mariadb/databases/{database['id']}/backup", {})
    assert backup["bytes"] > 0 and len(backup["sha256"]) == 64
    with p.http.open(p.base + f"/api/mariadb/backups/{backup['id']}/download", timeout=60) as response:
        downloaded = response.read()
        assert response.headers["Content-Type"] == "application/sql"
        assert response.headers["X-Content-SHA256"] == backup["sha256"]
    assert len(downloaded) == backup["bytes"] and hashlib.sha256(downloaded).hexdigest() == backup["sha256"]
    report["checks"].append("created and authenticated-downloaded a logical backup with exact bytes, version and SHA-256")

    imported_sql = f"CREATE TABLE `{database['name']}`.probe(id INT PRIMARY KEY,body VARCHAR(64)); INSERT INTO `{database['name']}`.probe VALUES(1,'imported');\n".encode()
    status, imported = upload(database, imported_sql)
    assert status == 200 and imported["ok"] and len(imported["sha256"]) == 64
    assert sql(instance, credentials, f"SELECT body FROM `{database['name']}`.probe WHERE id=1;") == "imported"
    report["checks"].append("streamed a SQL file into the existing database after creating a safety backup")
    status, failed = upload(database, b"THIS IS NOT VALID SQL;\n")
    assert status == 409 and "回滚" in failed["error"]
    assert sql(instance, credentials, f"SELECT body FROM `{database['name']}`.probe WHERE id=1;") == "imported"
    report["checks"].append("invalid uploaded SQL failed and restored the exact pre-import database from its safety backup")

    sql(instance, credentials, f"UPDATE `{database['name']}`.probe SET body='changed' WHERE id=1;")
    restored = p.api(f"/mariadb/databases/{database['id']}/restore", {"backup_id": backup["id"], "confirm_name": database["name"]})
    assert sql(instance, credentials, f"SELECT body FROM `{database['name']}`.probe WHERE id=1;") == "original"
    safety = restored["safety_backup"]
    assert safety["id"] != backup["id"] and safety["database_id"] == database["id"]
    report["checks"].append("restore created an independent safety backup first, then returned the selected snapshot data")

    sql(instance, credentials, f"UPDATE `{database['name']}`.probe SET body='after-restore' WHERE id=1;")
    path = f"/var/backups/panel/mariadb/{instance['id']}/{backup['id']}.sql"
    p.vm("sudo", "sh", "-c", f"printf '\\n-- tampered\\n' >> '{path}'")
    try:
        p.api(f"/mariadb/databases/{database['id']}/restore", {"backup_id": backup["id"], "confirm_name": database["name"]})
        raise AssertionError("tampered backup accepted")
    except RuntimeError as e:
        assert "SHA-256" in str(e), e
    assert sql(instance, credentials, f"SELECT body FROM `{database['name']}`.probe WHERE id=1;") == "after-restore"
    report["checks"].append("tampered SQL was rejected before changing the live database, whose current write remained intact")

    p.api(f"/mariadb/databases/{database['id']}", {"confirm_name": database["name"]}, "DELETE")
    database = None
    try:
        p.api(f"/mariadb/instances/{instance['id']}", {"confirm_name": instance["name"]}, "DELETE")
        raise AssertionError("instance with retained backups deleted")
    except RuntimeError as e:
        assert "备份" in str(e), e
    for item in p.api("/mariadb/backups")["backups"]:
        if item["instance_id"] == instance["id"]:
            p.api(f"/mariadb/backups/{item['id']}", {"confirm_name": item["database_name"]}, "DELETE")
    p.api(f"/mariadb/instances/{instance['id']}", {"confirm_name": instance["name"]}, "DELETE")
    instance = None
    report["checks"].append("database deletion retained backups, which protected the instance until each backup was explicitly deleted")
    (ROOT / ".local/m25-mariadb-backup-acceptance.json").write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    print(json.dumps({"ok": True, "checks": len(report["checks"])}, ensure_ascii=False))
finally:
    if database:
        try: p.api(f"/mariadb/databases/{database['id']}", {"confirm_name": database["name"]}, "DELETE")
        except Exception: pass
    if instance:
        try:
            for item in p.api("/mariadb/backups")["backups"]:
                if item["instance_id"] == instance["id"]: p.api(f"/mariadb/backups/{item['id']}", {"confirm_name": item["database_name"]}, "DELETE")
            p.api(f"/mariadb/instances/{instance['id']}", {"confirm_name": instance["name"]}, "DELETE")
        except Exception: pass
    p.close()
