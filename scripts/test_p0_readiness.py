"""Negative checks for mixing releases, losing receipts and hiding open P0 gates."""

import copy
import hashlib
import importlib.util
import json
import pathlib
import tempfile
import unittest


spec = importlib.util.spec_from_file_location("readiness", pathlib.Path(__file__).with_name("check-p0-readiness.py"))
readiness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(readiness)


class ReadinessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = pathlib.Path(self.temp.name)
        self.files = {"cmd/panel/main.go": {"sha256": "a" * 64, "bytes": 1, "mode": 420}}
        raw = json.dumps(self.files, sort_keys=True, separators=(",", ":")).encode()
        frozen = self.save("frozen.json", {"format": 1, "files": self.files, "inputs_sha256": hashlib.sha256(raw).hexdigest()})
        self.receipt = {"identity": {"release": "0.1.0-test"}, "passed": True, "counts": {"combinations": 80}}
        self.index = {
            "format": 1, "release": "0.1.0-test", "frozen_inputs": frozen,
            "receipts": {"matrix": {
                "file": self.save("receipt.json", self.receipt), "encoding": "json",
                "release_path": ["identity", "release"], "scope": "constructed test receipt only",
                "checks": [{"path": ["passed"], "equals": True}, {"path": ["counts", "combinations"], "equals": 80}],
            }},
            "gates": {k: {"state": "recorded", "remaining": "", "receipts": ["matrix"]} for k in readiness.GATES},
        }

    def save(self, name, value):
        raw = json.dumps(value).encode()
        (self.root / name).write_bytes(raw)
        return {"path": name, "sha256": hashlib.sha256(raw).hexdigest()}

    def check(self):
        return readiness.check(self.root, self.index, lambda _: copy.deepcopy(self.files))

    def test_old_release_cannot_close_current_gate(self):
        self.index["release"] = "0.1.0-next"
        with self.assertRaisesRegex(ValueError, "another release"):
            self.check()

    def test_source_changes_keep_original_receipts_but_block_release(self):
        self.files["web/src/App.vue"] = {"sha256": "b" * 64, "bytes": 2, "mode": 420}
        report = self.check()
        self.assertTrue(report["blocked"])
        self.assertEqual(report["source_drift"]["added"], ["web/src/App.vue"])
        self.assertIn("matrix", report["verified_receipts"])

    def test_pending_seven_days_cannot_disappear(self):
        self.index["gates"]["seven_day"] = {"state": "pending", "remaining": "natural seven-day window not started", "receipts": []}
        self.assertEqual(self.check()["open_gates"], ["seven_day"])
        del self.index["gates"]["seven_day"]
        with self.assertRaisesRegex(ValueError, "gate inventory"):
            self.check()

    def test_changed_or_missing_receipt_rejected(self):
        (self.root / "receipt.json").write_text("{}")
        with self.assertRaisesRegex(ValueError, "evidence changed"):
            self.check()
        (self.root / "receipt.json").unlink()
        with self.assertRaises(FileNotFoundError):
            self.check()

    def test_unknown_scope_or_missing_evidence_cannot_record_a_gate(self):
        self.index["gates"]["offsite_restore"]["receipts"] = ["not-known"]
        with self.assertRaisesRegex(ValueError, "unknown original"):
            self.check()
        self.index["gates"]["offsite_restore"]["receipts"] = []
        with self.assertRaisesRegex(ValueError, "lacks evidence"):
            self.check()

    def test_numeric_success_is_not_boolean_true(self):
        self.receipt["passed"] = 1
        self.index["receipts"]["matrix"]["file"] = self.save("receipt.json", self.receipt)
        with self.assertRaisesRegex(ValueError, "scope assertion"):
            self.check()

    def test_failed_original_command_cannot_be_unwrapped_as_success(self):
        self.index["receipts"]["matrix"]["encoding"] = "exec_stdout_json"
        self.index["receipts"]["matrix"]["file"] = self.save("wrapped.json", {"exit": 1, "stdout": json.dumps(self.receipt)})
        with self.assertRaisesRegex(ValueError, "did not exit successfully"):
            self.check()

    def test_wrapped_receipt_keeps_its_original_release_and_scope(self):
        self.index["receipts"]["matrix"]["encoding"] = "exec_stdout_json"
        self.index["receipts"]["matrix"]["file"] = self.save("wrapped.json", {"exit": 0, "stdout": json.dumps(self.receipt)})
        self.assertFalse(self.check()["blocked"])

    def test_link_and_parent_escape_rejected(self):
        (self.root / "linked.json").symlink_to(self.root / "receipt.json")
        for path in ("../receipt.json", "linked.json", "/tmp/receipt.json", "x/../receipt.json"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                readiness.read_file(self.root, path)

    def test_duplicate_status_or_release_fields_rejected(self):
        with self.assertRaisesRegex(ValueError, "duplicate JSON"):
            readiness.decode('{"passed":false,"passed":true}')


if __name__ == "__main__":
    unittest.main()
