"""Negative and real-inode regression checks for the external P0 map verifier."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
spec = importlib.util.spec_from_file_location("p0_target_map_checks", Path(__file__).with_name("test-p0-runtime-target.py"))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class LibraryMappingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.apps, self.records = self.root / "engines", self.root / "records"
        self.apps.mkdir(mode=0o700); self.records.mkdir(mode=0o700)
        self.old, self.new = "1" * 32, "2" * 32
        self.raw = b"original shared library bytes\x00\xff"
        self.sha = hashlib.sha256(self.raw).hexdigest()
        self.paths = {}
        self.originals = {}
        for job in [self.old, self.new]:
            parent = self.apps / job / "lib"
            parent.mkdir(parents=True, mode=0o755)
            path = parent / "libmodsecurity.so.3.0.17"
            path.write_bytes(self.raw); path.chmod(0o644)
            self.paths[job] = path
            self.originals[job] = {"format": 1, "job_id": job, "state": "ready", "architecture": "amd64",
                "prefix": str(self.apps / job), "engine_version": "3.0.17-yz2", "module_abi_validated": True,
                "library_sha256": self.sha, "source_sha256": {"modsecurity": "a" * 64},
                # A library alias does not assert the old Nginx binding is current.
                "nginx_sha256": ("b" if job == self.old else "c") * 64}
            self.save_record(job, self.originals[job])
        self.patches = [patch.object(probe, "APPS", self.apps), patch.object(probe, "ENGINE_RECORDS", self.records)]
        for item in self.patches: item.start()
        self.addCleanup(self.tmp.cleanup)
        for item in self.patches: self.addCleanup(item.stop)

    def save_record(self, job, value):
        path = self.records / (job + ".json")
        path.write_text(json.dumps(value)); path.chmod(0o600)

    def fields(self, job):
        path = self.paths[job]; info = path.stat()
        return ["000000-001000", "r-xp", "00000000", f"{os.major(info.st_dev):x}:{os.minor(info.st_dev):x}", str(info.st_ino), str(path)]

    def read(self, job=None, fields=None, owner=None):
        return probe.mapped_library(fields or self.fields(job or self.old), self.sha, self.new,
                                    owner=os.getuid() if owner is None else owner)

    def test_selected_library_exact_inode(self):
        result = self.read(self.new)
        self.assertEqual((result["source_job"], result["sha256"], result["inode"]),
                         (self.new, self.sha, self.paths[self.new].stat().st_ino))

    def test_identical_prior_owned_library_with_original_record(self):
        result = self.read()
        self.assertEqual(result["source_job"], self.old)
        self.assertEqual(result["path"], str(self.paths[self.old]))
        self.assertEqual(result["record_sha256"], hashlib.sha256((self.records / (self.old + ".json")).read_bytes()).hexdigest())

    def test_different_code_rejected_even_when_original_record_claims_same_digest(self):
        self.paths[self.old].write_bytes(b"different executable library")
        with self.assertRaisesRegex(ValueError, "program digest"):
            self.read()

    def test_wrong_device_inode_and_non_executable_mapping(self):
        for index, value in [(1, "r--p"), (3, "ffff:eeee"), (4, str(self.paths[self.old].stat().st_ino + 1))]:
            with self.subTest(index=index):
                fields = self.fields(self.old); fields[index] = value
                with self.assertRaises(ValueError): self.read(fields=fields)

    def test_unmanaged_and_deleted_paths(self):
        for path in ["/usr/lib/libmodsecurity.so.3.0.17", str(self.paths[self.old]) + " (deleted)", str(self.apps / "bad" / "lib/libmodsecurity.so.3.0.17")]:
            with self.subTest(path=path):
                fields = self.fields(self.old); fields[5] = path
                with self.assertRaises((ValueError, OSError)): self.read(fields=fields)

    def test_library_symlink_hardlink_and_writable_file(self):
        path = self.paths[self.old]; original = self.root / "original-lib"
        path.rename(original); path.symlink_to(original)
        with self.assertRaises(ValueError): self.read(fields=[*self.fields(self.new)[:5], str(path)])
        path.unlink(); original.rename(path)
        os.link(path, self.root / "extra-link")
        with self.assertRaisesRegex(ValueError, "ownership, type, links"): self.read()
        (self.root / "extra-link").unlink(); path.chmod(0o666)
        with self.assertRaises(ValueError): self.read()

    def test_owner_and_writable_parent(self):
        with self.assertRaises(ValueError): self.read(owner=os.getuid() + 1)
        self.paths[self.old].parent.chmod(0o777)
        with self.assertRaisesRegex(ValueError, "parent"): self.read()

    def test_record_contract_and_source(self):
        cases = [("format", True), ("format", 2), ("job_id", self.new), ("state", "building"),
                 ("module_abi_validated", False), ("module_abi_validated", 1), ("architecture", "arm64"),
                 ("prefix", str(self.apps / self.new)), ("engine_version", "3.0.16"),
                 ("library_sha256", "d" * 64), ("source_sha256", {"modsecurity": "e" * 64})]
        for field, value in cases:
            with self.subTest(field=field, value=value):
                changed = copy.deepcopy(self.originals[self.old]); changed[field] = value
                self.save_record(self.old, changed)
                with self.assertRaises(ValueError): self.read()
                self.save_record(self.old, self.originals[self.old])

    def test_record_must_be_private_and_without_duplicate_fields(self):
        path = self.records / (self.old + ".json"); path.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "private"): self.read()
        path.chmod(0o600)
        raw = path.read_text(); path.write_text(raw[:-1] + ',"state":"ready"}')
        with self.assertRaisesRegex(ValueError, "duplicate"): self.read()

    def test_record_cannot_be_symlink_or_missing(self):
        path = self.records / (self.old + ".json"); original = self.root / "original-record"
        path.rename(original); path.symlink_to(original)
        with self.assertRaises(ValueError): self.read()
        path.unlink()
        with self.assertRaises(OSError): self.read()

    def test_ordinary_inode_replacement_during_read_is_rejected(self):
        path = self.paths[self.old]; replacement = self.root / "replacement"
        replacement.write_bytes(self.raw); replacement.chmod(0o644)
        original_fstat = os.fstat; calls = 0
        def fstat(fd):
            nonlocal calls
            calls += 1
            if calls == 2: os.replace(replacement, path)
            return original_fstat(fd)
        with patch.object(probe.os, "fstat", side_effect=fstat):
            with self.assertRaisesRegex(ValueError, "changed during"):
                probe.owned_program_file(path, 1024, owner=os.getuid())


if __name__ == "__main__":
    unittest.main()
