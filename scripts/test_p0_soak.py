import datetime as dt
import hashlib
import importlib.util
import json
import pathlib
import sqlite3
import tempfile
import unittest


SCRIPT = pathlib.Path(__file__).with_name("check-p0-soak.py")
SPEC = importlib.util.spec_from_file_location("p0_soak", SCRIPT)
soak = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(soak)

SITE_ID = "a" * 32
SITE_PLAN = "b" * 32
MYSQL_PLANS = ("c" * 32, "d" * 32)


def website_artifact(number):
    return f"{500 + number:032x}"


class SoakGateTest(unittest.TestCase):
    def test_full_window_and_missing_daily_run_and_tamper(self):
        zone = dt.timezone(dt.timedelta(hours=8))
        now = int(dt.datetime(2026, 10, 4, 12, 0, tzinfo=zone).timestamp())
        start = now - 7 * 86400
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            db = base / "panel.db"
            backups = base / "sites"
            archive_dir = backups / SITE_ID
            archive_dir.mkdir(parents=True)
            con = sqlite3.connect(db)
            con.executescript("""
                CREATE TABLE monitor_samples(sampled_at INTEGER,state TEXT);
                CREATE TABLE monitor_services(expected_state TEXT,actual_state TEXT,checked_at INTEGER);
                CREATE TABLE monitor_alerts(state TEXT);
                CREATE TABLE schedules(id TEXT,name TEXT,kind TEXT,enabled INTEGER,schedule_type TEXT,timezone TEXT,hour INTEGER,minute INTEGER,created_at TEXT,next_run_at INTEGER,deleted_at INTEGER,target_id TEXT,weekday INTEGER DEFAULT 0,retention_count INTEGER DEFAULT 10,day_of_month INTEGER DEFAULT 0);
                CREATE TABLE schedule_runs(id TEXT,schedule_id TEXT,trigger TEXT,state TEXT,scheduled_for INTEGER,artifact_id TEXT);
                CREATE TABLE schedule_artifacts(schedule_id TEXT,run_id TEXT,artifact_id TEXT,kind TEXT);
                CREATE TABLE site_backups(id TEXT,site_id TEXT,bytes INTEGER,sha256 TEXT,files INTEGER);
            """)
            con.executemany("INSERT INTO monitor_samples VALUES(?,'ok')", ((at,) for at in range(start, now + 1, 15)))
            con.execute("INSERT INTO monitor_services VALUES('active','active',?)", (now,))
            con.execute("INSERT INTO schedules VALUES(?,?,?,?,?,?,?,?,?,?,?,?,0,10,0)", (
                SITE_PLAN, "daily backup", "site_backup", 1, "daily", "Asia/Shanghai", 11, 16,
                soak.iso(start - 60), now + 86400, 0, SITE_ID,
            ))
            due_dates = [dt.datetime(2026, 9, 27, 11, 16, tzinfo=zone) + dt.timedelta(days=n) for n in range(8)]
            due = [int(item.timestamp()) for item in due_dates if start <= item.timestamp() <= now - 300]
            self.assertEqual(len(due), 7)
            for index, at in enumerate(due):
                run_id = f"run{index}"
                artifact_id = website_artifact(index)
                archive = archive_dir / f"{artifact_id}.zip"
                archive.write_bytes(f"site-backup-{index}".encode())
                sha = hashlib.sha256(archive.read_bytes()).hexdigest()
                con.execute("INSERT INTO schedule_runs VALUES(?,?,'scheduled','succeeded',?,?)", (run_id, SITE_PLAN, at, artifact_id))
                con.execute("INSERT INTO schedule_artifacts VALUES(?,?,?,'site_backup')", (SITE_PLAN, run_id, artifact_id))
                con.execute("INSERT INTO site_backups VALUES(?,?,?,?,1)", (artifact_id, SITE_ID, archive.stat().st_size, sha))
            con.commit()
            passed = soak.check(db, backups, SITE_PLAN, now)
            self.assertTrue(passed["ok"])
            self.assertEqual(passed["backup"]["verified_artifact_count"], 7)
            self.check_two_mysql_series(base, db, backups, con, now, start, due)
            con.execute("DELETE FROM schedule_runs WHERE scheduled_for=?", (due[2],))
            con.commit()
            missing = soak.check(db, backups, SITE_PLAN, now)
            self.assertFalse(missing["ok"])
            self.assertIn("daily_backup_coverage_incomplete", missing["pending_or_failed"])
            con.execute("INSERT INTO schedule_runs VALUES('run2',?,'scheduled','succeeded',?,?)", (SITE_PLAN, due[2], website_artifact(2)))
            con.commit()
            old_archive = archive_dir / (website_artifact(2) + ".zip")
            old_archive.write_bytes(b"tampered-old-backup")
            tampered_old = soak.check(db, backups, SITE_PLAN, now)
            self.assertFalse(tampered_old["ok"])
            self.assertIn("scheduled_backup_artifact_unverified", tampered_old["pending_or_failed"])
            self.assertNotIn("latest_backup_artifact_unverified", tampered_old["pending_or_failed"])
            self.assertEqual(tampered_old["backup"]["verified_artifact_count"], 6)
            self.assertEqual(tampered_old["backup"]["unverified_artifact_due_at"], [soak.iso(due[2])])
            old_archive.unlink()
            missing_archive = soak.check(db, backups, SITE_PLAN, now)
            self.assertIn("scheduled_backup_artifact_unverified", missing_archive["pending_or_failed"])
            old_archive.write_bytes(b"site-backup-2")
            con.execute("UPDATE schedule_artifacts SET run_id='wrong-run' WHERE artifact_id=?", (website_artifact(2),))
            con.commit()
            wrong_run_link = soak.check(db, backups, SITE_PLAN, now)
            self.assertIn("scheduled_backup_artifact_unverified", wrong_run_link["pending_or_failed"])
            con.execute("UPDATE schedule_artifacts SET run_id='run2' WHERE artifact_id=?", (website_artifact(2),))
            con.commit()
            latest_archive = archive_dir / (website_artifact(6) + ".zip")
            latest_archive.write_bytes(b"tampered")
            tampered = soak.check(db, backups, SITE_PLAN, now)
            self.assertFalse(tampered["ok"])
            self.assertIn("latest_backup_artifact_unverified", tampered["pending_or_failed"])
            self.assertIn("scheduled_backup_artifact_unverified", tampered["pending_or_failed"])
            con.close()


    def check_two_mysql_series(self, base, db, sites, con, now, start, due):
        mysql = base / "mysql"
        con.executescript("""
            CREATE TABLE mysql_servers(id TEXT,release_id TEXT);
            CREATE TABLE mysql_databases(id TEXT,server_id TEXT,name TEXT);
            CREATE TABLE mysql_backups(id TEXT,database_id TEXT,server_id TEXT,version TEXT,
                bytes INTEGER,sha256 TEXT,provenance_json TEXT);
            CREATE TABLE schedule_mariadb_targets(schedule_id TEXT);
            CREATE TABLE schedule_remotes(schedule_id TEXT,remote_id TEXT);
        """)
        plans = MYSQL_PLANS
        for index, (plan, version) in enumerate(zip(plans, ("8.4.11", "8.0.46")), 1):
            database_id, server_id = (f"{n:032x}" for n in (index, index + 10))
            release_id = "mysql-" + version
            folder = mysql / server_id
            folder.mkdir(parents=True)
            con.execute("INSERT INTO mysql_servers VALUES(?,?)", (server_id, release_id))
            con.execute("INSERT INTO mysql_databases VALUES(?,?,'fixture')", (database_id, server_id))
            con.execute("INSERT INTO schedules VALUES(?,?,?,?,?,?,?,?,?,?,?,?,0,10,0)", (
                plan, plan, "database_backup", 1, "daily", "Asia/Shanghai", 11, 16,
                soak.iso(start - 60), now + 86400, 0, database_id,
            ))
            for offset, at in enumerate(due):
                artifact = f"{index * 100 + offset:032x}"
                run = f"{plan}-{offset}"
                archive = folder / (artifact + ".sql")
                raw = f"-- backup {version} at {at}\n".encode()
                archive.write_bytes(raw)
                provenance = {"engine": "mysql", "database_name": "fixture",
                              "server_version": version, "tool_release_id": release_id}
                manifest = {"id": artifact, "database_id": database_id, "server_id": server_id,
                            "version": version, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                            "provenance": provenance}
                archive.with_suffix(".json").write_text(json.dumps(manifest))
                con.execute("INSERT INTO schedule_runs VALUES(?,?,'scheduled','succeeded',?,?)", (run, plan, at, artifact))
                con.execute("INSERT INTO schedule_artifacts VALUES(?,?,?,'database_backup')", (plan, run, artifact))
                con.execute("INSERT INTO mysql_backups VALUES(?,?,?,?,?,?,?)", (
                    artifact, database_id, server_id, version, len(raw), manifest["sha256"], json.dumps(provenance),
                ))
                if index == 2 and offset == 2:
                    older_archive = archive
        con.commit()

        def run_check():
            return soak.check(db, sites, SITE_PLAN, now, plans, mysql)

        passed = run_check()
        self.assertTrue(passed["ok"], passed["pending_or_failed"])
        self.assertEqual([item["verified_artifact_count"] for item in passed["mysql_backups"]], [7, 7])
        self.check_candidate_binding(db, sites, mysql, con, now, start)
        with self.assertRaisesRegex(ValueError, "distinct MySQL plan IDs"):
            soak.check(db, sites, SITE_PLAN, now, (plans[0], plans[0]), mysql)

        raw = older_archive.read_bytes()
        older_archive.write_bytes(b"x" * len(raw))
        report = run_check()
        self.assertFalse(report["ok"])
        self.assertEqual(report["mysql_backups"][1]["verified_artifact_count"], 6)
        self.assertEqual(report["mysql_backups"][1]["unverified_artifact_due_at"], [soak.iso(due[2])])
        older_archive.write_bytes(raw)

        metadata = older_archive.with_suffix(".json")
        original = metadata.read_text()
        metadata.write_text(json.dumps({**json.loads(original), "server_id": "f" * 32}))
        self.assertFalse(run_check()["ok"])
        metadata.write_text(original)

        con.execute("UPDATE schedule_runs SET trigger='manual' WHERE id=?", (MYSQL_PLANS[1] + "-2",))
        con.commit()
        missing = run_check()
        self.assertFalse(missing["ok"])
        self.assertEqual(missing["mysql_backups"][1]["missing_due_at"], [soak.iso(due[2])])
        con.execute("UPDATE schedule_runs SET trigger='scheduled' WHERE id=?", (MYSQL_PLANS[1] + "-2",))
        con.execute("UPDATE mysql_backups SET database_id=? WHERE id=?", ("f" * 32, older_archive.stem))
        con.commit()
        wrong_db = run_check()
        self.assertFalse(wrong_db["ok"])
        self.assertEqual(wrong_db["mysql_backups"][1]["unverified_artifact_due_at"], [soak.iso(due[2])])


    def check_candidate_binding(self, db, sites, mysql, con, now, start):
        candidate = {"identity": {"release": "test-only"}, "started_at": start, "plans": []}
        for plan_id in (SITE_PLAN, *MYSQL_PLANS):
            row = con.execute("SELECT name,kind,target_id,created_at FROM schedules WHERE id=?", (plan_id,)).fetchone()
            name, kind, target_id, created_at = row
            plan = {"id": plan_id, "phase": "ready", "created_at": created_at, "spec": {
                "name": name, "kind": kind, "target_id": target_id, "enabled": True, "schedule_type": "daily",
                "timezone": "Asia/Shanghai", "hour": 11, "minute": 16, "weekday": 0, "retention_count": 10,
            }}
            if kind == "database_backup":
                plan["spec"]["database_engine"] = "mysql"
                plan["instance"], plan["release"] = con.execute(
                    "SELECT s.id,s.release_id FROM mysql_databases d JOIN mysql_servers s ON s.id=d.server_id WHERE d.id=?",
                    (target_id,),
                ).fetchone()
            candidate["plans"].append(plan)

        def check(state=candidate):
            return soak.check(db, sites, SITE_PLAN, now, MYSQL_PLANS, mysql, state)

        self.assertTrue(check()["ok"])
        early = check({**candidate, "started_at": start + 1})
        self.assertFalse(early["ok"])
        self.assertIn("candidate_observation_younger_than_seven_days", early["pending_or_failed"])
        with self.assertRaisesRegex(ValueError, "confirmed start"):
            check({**candidate, "started_at": None})

        con.execute("UPDATE schedules SET retention_count=9 WHERE id=?", (MYSQL_PLANS[1],))
        con.commit()
        with self.assertRaisesRegex(ValueError, "plan changed"):
            check()
        con.execute("UPDATE schedules SET retention_count=10 WHERE id=?", (MYSQL_PLANS[1],))
        con.execute("UPDATE mysql_servers SET release_id='mysql-8.0.47' WHERE id=?", (candidate["plans"][2]["instance"],))
        con.commit()
        with self.assertRaisesRegex(ValueError, "target changed"):
            check()
        con.execute("UPDATE mysql_servers SET release_id='mysql-8.0.46' WHERE id=?", (candidate["plans"][2]["instance"],))
        con.commit()
        self.assertTrue(check()["ok"])


if __name__ == "__main__":
    unittest.main()
