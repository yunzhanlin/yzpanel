import copy
import http.server
import importlib.util
import json
import os
import pathlib
import shutil
import socket
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("start_p0_soak", pathlib.Path(__file__).with_name("start-p0-soak.py"))
starter = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(starter)

SITE, DB84, DB80 = ("a" * 32, "b" * 32, "c" * 32)
SERVERS = [
    {"id": "d" * 32, "release_id": "mysql-8.4.11", "port": 13316, "status": "running"},
    {"id": "e" * 32, "release_id": "mysql-8.0.46", "port": 13317, "status": "running"},
]
IDENTITY = {"release": "0.1.0-dev.test", "boot": "boot", "programs": {"panel": "1" * 64, "panel-executor": "2" * 64}}


class ScheduleFixture(http.server.ThreadingHTTPServer):
    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.schedules = []
        self.posts = 0
        self.disconnect = None
        self.database_status = "ready"
        self.requests = 0


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_json(self, status, body, session=False):
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if session:
            self.send_header("Set-Cookie", "panel=qa; Path=/")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.server.requests += 1
        if self.headers.get("Cookie") != "panel=qa":
            return self.send_json(403, {})
        if self.path == "/0123456789/api/schedules":
            self.send_json(200, {"schedules": self.server.schedules})
        elif self.path == "/0123456789/api/sites":
            self.send_json(200, [{"id": SITE, "status": "running"}])
        elif self.path == "/0123456789/api/databases":
            self.send_json(200, {
                "servers": SERVERS,
                "databases": [{"id": target, "server_id": server["id"], "status": self.server.database_status}
                              for target, server in zip((DB84, DB80), SERVERS)],
                "actual": {"servers": [{**server, "authenticated": True, "service_state": "active",
                                        "version": server["release_id"].removeprefix("mysql-")} for server in SERVERS]},
            })
        else:
            self.send_json(404, {})

    def do_POST(self):
        self.server.requests += 1
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/0123456789/api/login":
            self.send_json(200, {"csrf": "fixture"}, session=True)
            return
        if self.headers.get("Cookie") != "panel=qa" or self.headers.get("X-CSRF-Token") != "fixture":
            return self.send_json(403, {})
        if self.path == "/0123456789/api/logout":
            return self.send_json(200, {})
        if self.path != "/0123456789/api/schedules":
            return self.send_json(404, {})
        fixture = self.server
        fixture.posts += 1
        row = {**body, "id": f"{fixture.posts:032x}", "created_at": "2026-11-12T00:00:00Z", "next_run_at": 1794443000}
        fault = fixture.disconnect if fixture.posts == 2 else None
        if fault != "before":
            fixture.schedules.append(row)
        if fault is not None:
            self.connection.shutdown(socket.SHUT_RDWR)
            self.connection.close()
            self.close_connection = True
            return
        self.send_json(201, row)


class StarterTest(unittest.TestCase):
    def setUp(self):
        fixture = ScheduleFixture()
        self.fixture = fixture
        thread = threading.Thread(target=fixture.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(fixture.server_close)
        self.addCleanup(fixture.shutdown)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = pathlib.Path(temporary.name) / "candidate.json"
        self.panel = starter.Panel(f"http://127.0.0.1:{fixture.server_port}",
                                   {"entry": "0123456789", "username": "fixture", "password": "fixture"})
        self.addCleanup(self.panel.close)
        self.targets = starter.targets(self.panel, (SITE, DB84, DB80))

    def register(self, identity=IDENTITY):
        with patch.object(starter, "installed_identity", return_value=identity):
            return starter.register(self.panel, self.path, identity, self.targets)

    def test_same_candidate_reopens_original_state_without_mutation(self):
        state = self.register()
        raw = self.path.read_bytes()
        self.assertEqual(self.register(), state)
        self.assertEqual(self.path.read_bytes(), raw)
        self.assertEqual(self.fixture.posts, 3)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual([plan["spec"].get("database_engine") for plan in state["plans"]], [None, "mysql", "mysql"])
        with self.assertRaisesRegex(ValueError, "another installed candidate"):
            self.register({**IDENTITY, "boot": "another boot"})
        self.assertEqual(self.fixture.posts, 3)
        self.assertEqual(self.path.read_bytes(), raw)

    def test_actual_lost_tcp_reply_reconciles_by_observing_original_plan(self):
        self.fixture.disconnect = "after"
        with self.assertRaises(OSError):
            self.register()
        pending = starter.read_state(self.path)
        self.assertNotIn("started_at", pending)
        self.assertEqual([plan["phase"] for plan in pending["plans"]], ["ready", "dispatched", "prepared"])
        state = self.register()
        self.assertEqual(self.fixture.posts, 3)
        self.assertEqual(state["plans"][1]["id"], "0" * 31 + "2")
        self.assertIn("started_at", state)

    def test_original_unknown_dispatch_is_never_resent(self):
        self.fixture.disconnect = "before"
        with self.assertRaises(OSError):
            self.register()
        raw = self.path.read_bytes()
        with self.assertRaisesRegex(ValueError, "no visible receipt"):
            self.register()
        self.assertEqual(self.fixture.posts, 2)
        self.assertEqual(len(self.fixture.schedules), 1)
        self.assertEqual(self.path.read_bytes(), raw)

    def test_rejects_drift_and_unready_mysql(self):
        self.register()
        self.fixture.schedules[1]["retention_count"] = 1
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.register()
        self.assertEqual(self.fixture.posts, 3)
        self.fixture.database_status = "stopped"
        with self.assertRaisesRegex(ValueError, "must be ready"):
            starter.targets(self.panel, (SITE, DB84, DB80))


    def test_rejects_the_entire_saved_request_before_any_schedule_read_or_post(self):
        original = {"format": 1, "identity": IDENTITY, "resources": self.targets,
                    "plans": starter.prepared_plans(self.targets, 1794443000)}
        changes = {
            "last plan retains only one archive": lambda s: s["plans"][2]["spec"].update(retention_count=1),
            "disabled": lambda s: s["plans"][2]["spec"].update(enabled=False),
            "integer enabled": lambda s: s["plans"][2]["spec"].update(enabled=1),
            "boolean weekday": lambda s: s["plans"][2]["spec"].update(weekday=False),
            "boolean hour": lambda s: s["plans"][2]["spec"].update(hour=True),
            "float retention": lambda s: s["plans"][2]["spec"].update(retention_count=10.0),
            "other timezone": lambda s: s["plans"][2]["spec"].update(timezone="UTC"),
            "wrong target": lambda s: s["plans"][2]["spec"].update(target_id=DB84),
            "extra remote": lambda s: s["plans"][2]["spec"].update(remote_id="f" * 32),
            "other engine": lambda s: s["plans"][2]["spec"].update(database_engine="redis"),
            "different plan release": lambda s: s["plans"][2].update(release="mysql-8.0.47"),
            "different plan instance": lambda s: s["plans"][2].update(instance="f" * 32),
            "unrelated name": lambda s: s["plans"][2]["spec"].update(name="another plan"),
            "reordered plans": lambda s: s["plans"].reverse(),
            "missing last plan": lambda s: s["plans"].pop(),
            "unknown phase": lambda s: s["plans"][2].update(phase="failed"),
            "hidden receipt": lambda s: s["plans"][2].update(id="f" * 32),
            "armed before confirmation": lambda s: s.update(started_at=1794443000),
            "boolean format": lambda s: s.update(format=True),
            "extra setting": lambda s: s.update(allow_unready=True),
        }
        requests = self.fixture.requests
        for label, change in changes.items():
            with self.subTest(label=label):
                state = copy.deepcopy(original)
                change(state)
                starter.save_state(self.path, state)
                raw, before = self.path.read_bytes(), self.path.stat()
                with self.assertRaises(ValueError):
                    self.register()
                self.assertEqual(self.fixture.posts, 0)
                self.assertEqual(self.fixture.requests, requests)
                self.assertEqual(self.path.read_bytes(), raw)
                after = self.path.stat()
                self.assertEqual((after.st_ino, after.st_mtime_ns), (before.st_ino, before.st_mtime_ns))

    def test_reopening_invalid_ready_receipts_never_resets_the_window(self):
        original = self.register()
        requests = self.fixture.requests
        changes = {
            "retention": lambda s: s["plans"][1]["spec"].update(retention_count=1),
            "duplicate receipt": lambda s: s["plans"][1].update(id=s["plans"][0]["id"]),
            "receipt without timezone": lambda s: s["plans"][1].update(created_at="2026-11-12T00:00:00"),
            "invalid receipt time": lambda s: s["plans"][1].update(created_at="unknown"),
            "boolean start": lambda s: s.update(started_at=True),
            "future start": lambda s: s.update(started_at=999999999999),
        }
        for label, change in changes.items():
            with self.subTest(label=label):
                state = copy.deepcopy(original)
                change(state)
                starter.save_state(self.path, state)
                raw = self.path.read_bytes()
                with self.assertRaises(ValueError):
                    self.register()
                self.assertEqual(self.fixture.posts, 3)
                self.assertEqual(self.fixture.requests, requests)
                self.assertEqual(self.path.read_bytes(), raw)

    def test_original_spacing_across_midnight_is_valid(self):
        when = starter.dt.datetime.fromisoformat("2026-11-27T23:53:00+08:00").timestamp()
        state = {"format": 1, "identity": IDENTITY, "resources": self.targets,
                 "plans": starter.prepared_plans(self.targets, when)}
        self.assertEqual([(p["spec"]["hour"], p["spec"]["minute"]) for p in state["plans"]],
                         [(23, 58), (0, 3), (0, 8)])
        starter.save_state(self.path, state)
        result = self.register()
        self.assertEqual([p["spec"] for p in result["plans"]], [p["spec"] for p in state["plans"]])
        self.assertEqual(self.fixture.posts, 3)


class RetiredStarterTest(unittest.TestCase):
    def test_legacy_command_never_reads_credentials_contacts_a_panel_or_rewrites_history(self):
        node = shutil.which("node")
        self.assertIsNotNone(node, "Node is required by the release checks")
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "scripts").mkdir()
            (root / ".local").mkdir()
            source = pathlib.Path(__file__).with_name("start-p0-soak.mjs")
            command = root / "scripts" / source.name
            shutil.copyfile(source, command)
            ledger = root / ".local/p0-soak-state.json"
            ledger.write_bytes(b'{"latest_candidate":{"release":"original"},"additional_soaks":[1,2]}\n')
            ledger.chmod(0o600)
            raw, before = ledger.read_bytes(), ledger.stat()
            fifo = root / "credentials-fifo"
            os.mkfifo(fifo, 0o600)
            receiver = ScheduleFixture()
            thread = threading.Thread(target=receiver.serve_forever, daemon=True)
            thread.start()
            try:
                env = {**os.environ, "PANEL_ACCESS_FILE": str(fifo),
                       "PANEL_BASE": f"http://127.0.0.1:{receiver.server_port}",
                       "PANEL_ORIGIN": f"http://127.0.0.1:{receiver.server_port}"}
                for args, expected in (([], 2), (["--help"], 0)):
                    with self.subTest(args=args):
                        result = subprocess.run([node, str(command), *args], cwd=root, env=env,
                                                capture_output=True, text=True, timeout=5)
                        self.assertEqual(result.returncode, expected, result.stderr)
                        self.assertIn("start-p0-soak.py --help", result.stdout + result.stderr)
                access = root / "fixture-access.json"
                access.write_text('{"username":"fixture","password":"fixture"}')
                env["PANEL_ACCESS_FILE"] = str(access)
                result = subprocess.run([node, str(command)], cwd=root, env=env,
                                        capture_output=True, text=True, timeout=5)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(receiver.requests, 0)
                self.assertEqual(ledger.read_bytes(), raw)
                after = ledger.stat()
                self.assertEqual((after.st_ino, after.st_mode, after.st_mtime_ns),
                                 (before.st_ino, before.st_mode, before.st_mtime_ns))
            finally:
                receiver.shutdown()
                receiver.server_close()


if __name__ == "__main__":
    unittest.main()
