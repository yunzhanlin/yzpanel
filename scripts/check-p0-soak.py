#!/usr/bin/env python3
"""Read-only, evidence-based seven-day monitor and scheduled backup gate."""

import argparse
import datetime as dt
import json
import pathlib
import re
import sqlite3
import subprocess
import sys
import time

from p0_soak_candidate import ID, RETENTION, ZONE, digest, installed_identity, read_state, ready_plans


def iso(stamp):
    return dt.datetime.fromtimestamp(stamp, dt.timezone.utc).isoformat().replace("+00:00", "Z") if stamp else None


def daily_due(schedule, start, now):
    zone = dt.timezone(dt.timedelta(hours=8))
    day = dt.datetime.fromtimestamp(start, zone).date()
    last_day = dt.datetime.fromtimestamp(now, zone).date()
    due_times = []
    while day <= last_day:
        due = int(dt.datetime.combine(day, dt.time(schedule["hour"], schedule["minute"]), zone).timestamp())
        if start <= due <= now:
            due_times.append(due)
        day += dt.timedelta(days=1)
    return due_times


def mysql_archive_verified(artifact, target, archive_root):
    if artifact is None or not re.fullmatch("[0-9a-f]{32}", artifact["id"]):
        return False
    version = target["release_id"].removeprefix("mysql-")
    if artifact["version"] != version or not re.fullmatch("[0-9a-f]{64}", artifact["sha256"]):
        return False
    folder = archive_root / target["server_id"]
    archive = folder / (artifact["id"] + ".sql")
    metadata = archive.with_suffix(".json")
    if folder.is_symlink() or archive.is_symlink() or metadata.is_symlink():
        return False
    try:
        if archive.stat().st_size != artifact["bytes"] or not 0 < metadata.stat().st_size <= 16384:
            return False
        source = json.loads(artifact["provenance_json"])
        manifest = json.loads(metadata.read_bytes())
    except (OSError, ValueError):
        return False
    if not isinstance(source, dict) or not isinstance(manifest, dict):
        return False
    if (source.get("engine"), source.get("database_name"), source.get("server_version"), source.get("tool_release_id")) != (
        "mysql", target["database_name"], version, target["release_id"],
    ):
        return False
    for key in ("id", "database_id", "server_id", "version", "bytes", "sha256"):
        if manifest.get(key) != artifact[key]:
            return False
    try:
        return manifest.get("provenance") == source and digest(archive) == artifact["sha256"]
    except OSError:
        return False


def check_mysql_schedule(con, archive_root, schedule_id, start, now):
    target = con.execute(
        "SELECT s.id,s.name,s.enabled,s.kind,s.schedule_type,s.timezone,s.hour,s.minute,s.created_at,"
        "d.id AS database_id,d.name AS database_name,m.id AS server_id,m.release_id FROM schedules s "
        "JOIN mysql_databases d ON d.id=s.target_id JOIN mysql_servers m ON m.id=d.server_id "
        "LEFT JOIN schedule_mariadb_targets mt ON mt.schedule_id=s.id "
        "WHERE s.id=? AND s.deleted_at=0 AND mt.schedule_id IS NULL", (schedule_id,),
    ).fetchone()
    report = {"schedule_id": schedule_id, "verified_artifact_count": 0, "pending_or_failed": []}
    reasons = report["pending_or_failed"]
    if target is None or not re.fullmatch(r"mysql-[0-9]+\.[0-9]+\.[0-9]+", target["release_id"]):
        reasons.append("mysql_schedule_target_missing")
        return report
    report.update({key: target[key] for key in ("database_id", "database_name", "server_id", "release_id")})
    if not all(re.fullmatch("[0-9a-f]{32}", target[key]) for key in ("database_id", "server_id")):
        reasons.append("mysql_schedule_target_invalid")
        return report
    if (target["kind"], target["schedule_type"], target["timezone"], bool(target["enabled"])) != (
        "database_backup", "daily", "Asia/Shanghai", True,
    ):
        reasons.append("mysql_schedule_not_enabled_daily")
        return report
    created = dt.datetime.fromisoformat(target["created_at"].replace("Z", "+00:00")).timestamp()
    if created > start:
        reasons.append("mysql_schedule_younger_than_seven_days")
    due = daily_due(target, max(start, created), now)
    required_due = {stamp for stamp in due if stamp <= now - 300}
    runs = con.execute(
        "SELECT id,state,scheduled_for,artifact_id FROM schedule_runs "
        "WHERE schedule_id=? AND trigger='scheduled' AND scheduled_for>=? ORDER BY scheduled_for",
        (schedule_id, start),
    ).fetchall()
    seen_due, succeeded_due, unverified = set(), set(), []
    for run in runs:
        stamp = run["scheduled_for"]
        if stamp in seen_due or stamp not in due:
            reasons.append("mysql_unexpected_scheduled_run")
            break
        seen_due.add(stamp)
        if run["state"] != "succeeded":
            if stamp in required_due or run["state"] in ("failed", "skipped"):
                reasons.append("mysql_scheduled_backup_incomplete")
            continue
        succeeded_due.add(stamp)
        artifact = con.execute(
            "SELECT b.id,b.database_id,b.server_id,b.version,b.bytes,b.sha256,b.provenance_json "
            "FROM schedule_artifacts a JOIN mysql_backups b ON b.id=a.artifact_id "
            "WHERE a.schedule_id=? AND a.run_id=? AND a.artifact_id=? AND a.kind='database_backup' "
            "AND b.database_id=? AND b.server_id=?",
            (schedule_id, run["id"], run["artifact_id"], target["database_id"], target["server_id"]),
        ).fetchone()
        if mysql_archive_verified(artifact, target, archive_root):
            report["verified_artifact_count"] += 1
        else:
            unverified.append(iso(stamp))
    missing = required_due - succeeded_due
    if len(required_due) < 7 or missing:
        reasons.append("mysql_daily_backup_coverage_incomplete")
    if unverified:
        reasons.append("mysql_scheduled_backup_artifact_unverified")
    report.update(expected_due_count=len(required_due), scheduled_runs=len(runs),
                  missing_due_at=[iso(stamp) for stamp in sorted(missing)], unverified_artifact_due_at=unverified)
    report["pending_or_failed"] = list(dict.fromkeys(reasons))
    return report


def verify_candidate_plans(con, candidate):
    plans = ready_plans(candidate)
    for plan in plans:
        spec = plan["spec"]
        row = con.execute(
            "SELECT s.id,s.name,s.kind,s.target_id,s.enabled,s.schedule_type,s.timezone,s.hour,s.minute,"
            "s.weekday,s.retention_count,s.day_of_month,s.created_at,mt.schedule_id AS mariadb,"
            "sr.remote_id,d.server_id,m.release_id FROM schedules s "
            "LEFT JOIN schedule_mariadb_targets mt ON mt.schedule_id=s.id "
            "LEFT JOIN schedule_remotes sr ON sr.schedule_id=s.id "
            "LEFT JOIN mysql_databases d ON d.id=s.target_id AND s.kind='database_backup' "
            "LEFT JOIN mysql_servers m ON m.id=d.server_id WHERE s.id=? AND s.deleted_at=0", (plan["id"],),
        ).fetchone()
        fields = ("name", "kind", "target_id", "enabled", "schedule_type", "timezone", "hour", "minute",
                  "weekday", "retention_count")
        if row is None or any(row[field] != spec[field] for field in fields) or (
            row["created_at"], row["mariadb"], row["remote_id"], row["day_of_month"]
        ) != (plan["created_at"], None, None, 0):
            raise ValueError("a candidate backup plan changed or disappeared")
        if spec["kind"] == "database_backup" and (row["server_id"], row["release_id"], spec.get("database_engine")) != (
            plan["instance"], plan["release"], "mysql",
        ):
            raise ValueError("a candidate MySQL target changed version or instance")
        if not ID.fullmatch(spec["target_id"]) or (spec["enabled"], spec["schedule_type"],
            spec["timezone"], spec["retention_count"]) != (True, "daily", ZONE, RETENTION):
            raise ValueError("invalid candidate daily plan")


def check(db_path, backup_root, schedule_id, now, mysql_schedule_ids=(), mysql_backup_root=None, candidate=None):
    if mysql_schedule_ids and (len(mysql_schedule_ids) != 2 or len({schedule_id, *mysql_schedule_ids}) != 3):
        raise ValueError("provide exactly two distinct MySQL plan IDs and a separate website plan ID")
    if mysql_schedule_ids and mysql_backup_root is None:
        raise ValueError("MySQL backup root is required")
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    try:
        con.execute("BEGIN")
        if candidate is not None:
            site_plan, first, second = ready_plans(candidate)
            if (schedule_id, tuple(mysql_schedule_ids)) != (site_plan["id"], (first["id"], second["id"])):
                raise ValueError("candidate state and requested schedule IDs differ")
            started_at = candidate.get("started_at")
            if type(started_at) is not int or not 0 < started_at <= now:
                raise ValueError("candidate has no confirmed start time")
            verify_candidate_plans(con, candidate)
        start = now - 7 * 24 * 3600
        samples = con.execute(
            "SELECT sampled_at,state FROM monitor_samples WHERE sampled_at BETWEEN ? AND ? ORDER BY sampled_at",
            (start - 120, now),
        ).fetchall()
        in_window = [row for row in samples if row["sampled_at"] >= start]
        max_gap = max((b["sampled_at"] - a["sampled_at"] for a, b in zip(samples, samples[1:])), default=None)
        monitor = {
            "window_start": iso(start), "window_end": iso(now),
            "first_sample": iso(samples[0]["sampled_at"]) if samples else None,
            "last_sample": iso(samples[-1]["sampled_at"]) if samples else None,
            "sample_count": len(in_window),
            "failed_samples": sum(row["state"] == "failed" for row in in_window),
            "max_gap_seconds": max_gap,
        }
        services = con.execute("SELECT expected_state,actual_state,checked_at FROM monitor_services").fetchall()
        monitor["service_count"] = len(services)
        monitor["stale_services"] = sum(row["checked_at"] < now - 120 for row in services)
        monitor["mismatched_services"] = sum(row["actual_state"] != row["expected_state"] for row in services)
        monitor["active_alerts"] = con.execute("SELECT count(*) FROM monitor_alerts WHERE state='active'").fetchone()[0]
        schedule = con.execute(
            "SELECT id,name,kind,enabled,schedule_type,timezone,hour,minute,created_at,next_run_at "
            "FROM schedules WHERE id=? AND deleted_at=0", (schedule_id,)
        ).fetchone()
        if schedule is None:
            raise ValueError("active soak schedule missing")
        created = dt.datetime.fromisoformat(schedule["created_at"].replace("Z", "+00:00")).timestamp()
        runs = con.execute(
            "SELECT id,trigger,state,scheduled_for,artifact_id FROM schedule_runs WHERE schedule_id=? AND trigger='scheduled' AND scheduled_for>=? ORDER BY scheduled_for",
            (schedule_id, start),
        ).fetchall()
        successful = [row for row in runs if row["state"] == "succeeded"]
        site_target = site_plan["spec"]["target_id"] if candidate is not None else None
        zone = dt.timezone(dt.timedelta(hours=8))
        dates = {dt.datetime.fromtimestamp(row["scheduled_for"], zone).date().isoformat() for row in successful}
        expected_due = daily_due(schedule, max(start, created), now - 300)
        succeeded_at = {row["scheduled_for"] for row in successful}
        missing_due = [due for due in expected_due if due not in succeeded_at]
        backup = {
            "schedule_id": schedule_id, "name": schedule["name"], "created_at": schedule["created_at"],
            "enabled": bool(schedule["enabled"]), "next_run_at": iso(schedule["next_run_at"]),
            "scheduled_runs": len(runs), "successful_runs": len(successful),
            "failed_runs": sum(row["state"] in ("failed", "skipped") for row in runs),
            "success_days": sorted(dates), "expected_due_count": len(expected_due),
            "missing_due_at": [iso(due) for due in missing_due],
            "latest_artifact_sha256_verified": False,
            "verified_artifact_count": 0,
            "unverified_artifact_due_at": [],
        }
        for run in successful:
            artifact = con.execute(
                "SELECT b.id,b.site_id,b.bytes,b.sha256,b.files FROM schedule_artifacts a JOIN site_backups b ON b.id=a.artifact_id "
                "WHERE a.schedule_id=? AND a.run_id=? AND a.artifact_id=? AND a.kind='site_backup'",
                (schedule_id, run["id"], run["artifact_id"]),
            ).fetchone() if run["artifact_id"] else None
            verified = False
            if artifact is not None and (site_target is None or (
                artifact["site_id"] == site_target and ID.fullmatch(artifact["id"])
            )):
                archive = backup_root / artifact["site_id"] / (artifact["id"] + ".zip")
                if archive.is_file() and (site_target is None or not (archive.is_symlink() or archive.parent.is_symlink())):
                    verified = (
                        archive.stat().st_size == artifact["bytes"] and digest(archive) == artifact["sha256"]
                    )
            if verified:
                backup["verified_artifact_count"] += 1
            else:
                backup["unverified_artifact_due_at"].append(iso(run["scheduled_for"]))
            if run["id"] == successful[-1]["id"]:
                backup["latest_artifact_sha256_verified"] = verified
                if artifact is not None:
                    backup["latest_artifact_bytes"] = artifact["bytes"]
                    backup["latest_artifact_files"] = artifact["files"]
                    backup["latest_artifact_id"] = artifact["id"]
        reasons = []
        if candidate is not None:
            if started_at > start:
                reasons.append("candidate_observation_younger_than_seven_days")
            due_stamps = {row["scheduled_for"] for row in runs}
            all_due = set(daily_due(schedule, max(start, created), now))
            if len(due_stamps) != len(runs) or not due_stamps <= all_due:
                reasons.append("website_unexpected_scheduled_run")
        if not samples or samples[0]["sampled_at"] > start + 120:
            reasons.append("monitor_window_incomplete")
        if not samples or samples[-1]["sampled_at"] < now - 120:
            reasons.append("monitor_not_current")
        if max_gap is None or max_gap > 120:
            reasons.append("monitor_gap")
        if monitor["failed_samples"]:
            reasons.append("monitor_failure")
        if not services or monitor["stale_services"]:
            reasons.append("service_monitor_not_current")
        if monitor["mismatched_services"] or monitor["active_alerts"]:
            reasons.append("service_or_alert_unhealthy")
        if created > start:
            reasons.append("backup_schedule_younger_than_seven_days")
        if schedule["kind"] != "site_backup" or schedule["schedule_type"] != "daily" or schedule["timezone"] != "Asia/Shanghai" or not schedule["enabled"]:
            reasons.append("backup_schedule_not_enabled")
        if len(expected_due) < 7 or missing_due:
            reasons.append("daily_backup_coverage_incomplete")
        if backup["failed_runs"]:
            reasons.append("scheduled_backup_failed")
        if not backup["latest_artifact_sha256_verified"]:
            reasons.append("latest_backup_artifact_unverified")
        if backup["unverified_artifact_due_at"]:
            reasons.append("scheduled_backup_artifact_unverified")
        result = {"ok": not reasons, "as_of": iso(now), "monitor": monitor, "backup": backup, "pending_or_failed": reasons}
        if candidate is not None:
            result["candidate"] = candidate["identity"]
            result["candidate_started_at"] = iso(started_at)
        if mysql_schedule_ids:
            mysql = [check_mysql_schedule(con, mysql_backup_root, plan, start, now) for plan in mysql_schedule_ids]
            result["mysql_backups"] = mysql
            if any(item["pending_or_failed"] for item in mysql):
                reasons.append("mysql_backup_requirements_incomplete")
            else:
                series = {item["release_id"].rsplit(".", 1)[0] for item in mysql}
                if len(series) != 2 or len({item["server_id"] for item in mysql}) != 2:
                    reasons.append("mysql_plans_must_cover_two_distinct_series")
            result["ok"] = not reasons
        return result
    finally:
        con.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=pathlib.Path, default=pathlib.Path("/var/lib/panel/panel.db"))
    parser.add_argument("--backup-root", type=pathlib.Path, default=pathlib.Path("/var/backups/panel/sites"))
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--schedule-id", help="historical website plan without a candidate identity")
    source.add_argument("--candidate-state", type=pathlib.Path, help="state produced by start-p0-soak.py")
    parser.add_argument("--mysql-schedule-ids", nargs=2, metavar=("FIRST", "SECOND"),
                        help="require seven-day evidence for two daily MySQL plans on different series")
    parser.add_argument("--mysql-backup-root", type=pathlib.Path, default=pathlib.Path("/var/backups/panel/mysql"))
    parser.add_argument("--require-pass", action="store_true", help="return exit 1 until the gate passes")
    args = parser.parse_args()
    try:
        candidate = None
        schedule, mysql = args.schedule_id, args.mysql_schedule_ids or ()
        if args.candidate_state is not None:
            if args.mysql_schedule_ids:
                raise ValueError("candidate state already specifies the exact MySQL plans")
            candidate = read_state(args.candidate_state)
            site, first, second = ready_plans(candidate)
            schedule, mysql = site["id"], (first["id"], second["id"])
            if installed_identity() != candidate.get("identity"):
                raise ValueError("installed release, boot or running service identity changed")
        result = check(args.db, args.backup_root, schedule, int(time.time()), mysql, args.mysql_backup_root, candidate)
        if candidate is not None and installed_identity() != candidate["identity"]:
            raise ValueError("installed candidate changed during read-only verification")
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 2
    print(json.dumps(result, ensure_ascii=False, separators=(",", ":")))
    return 1 if args.require_pass and not result["ok"] else 0


if __name__ == "__main__":
    sys.exit(main())
