#!/usr/bin/env python3
"""Read-only release evidence index. Never runs QA producers or starts a VM.

This checks a reviewed index and its original receipts, not the truth of a new
acceptance claim. Exit 2 means valid evidence with release work still open;
exit 1 means the index, a receipt, or its version binding cannot be verified.
"""

import argparse
import hashlib
import json
import pathlib
import re
import runpy
import stat


GATES = (
    "installation", "runtime_matrix", "fault_recovery", "security_software",
    "functional_workflows", "reference_ui", "seven_day", "offsite_restore",
    "formal_trust",
)
SHA = re.compile(r"[0-9a-f]{64}")
STATES = {"recorded", "partial", "pending"}


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def read_file(root, name, limit=32 * 1024 * 1024):
    if not isinstance(name, str) or not name or "\\" in name:
        raise ValueError("invalid evidence path")
    relative = pathlib.PurePosixPath(name)
    if relative.is_absolute() or relative.as_posix() != name or any(
        part in (".", "..") for part in relative.parts
    ):
        raise ValueError("evidence path must stay inside the project")
    current = root
    for part in relative.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(f"linked evidence path: {name}")
    info = current.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
        raise ValueError(f"evidence is not a bounded ordinary file: {name}")
    return current.read_bytes()


def decode(raw):
    return json.loads(raw, object_pairs_hook=unique_object)


def bound_json(root, binding):
    if (not isinstance(binding, dict) or set(binding) != {"path", "sha256"}
            or not isinstance(binding["sha256"], str) or not SHA.fullmatch(binding["sha256"])):
        raise ValueError("invalid file digest binding")
    raw = read_file(root, binding["path"])
    if hashlib.sha256(raw).hexdigest() != binding["sha256"]:
        raise ValueError(f"original evidence changed: {binding['path']}")
    return decode(raw)


def field(value, path):
    if not isinstance(path, list) or not path or any(not isinstance(k, str) for k in path):
        raise ValueError("invalid receipt field path")
    for key in path:
        if not isinstance(value, dict) or key not in value:
            raise ValueError(f"missing receipt field: {'.'.join(path)}")
        value = value[key]
    return value


def exact(left, right):
    # Python's True == 1 must not turn a numeric count into a passed boolean.
    return type(left) is type(right) and left == right


def check(root, index, describe_inputs):
    if not isinstance(index, dict) or index.get("format") != 1 or type(index.get("format")) is not int:
        raise ValueError("unsupported readiness index")
    release = index["release"]
    if not isinstance(release, str) or not re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z.+_-]{0,127}", release):
        raise ValueError("invalid release identity")
    frozen = bound_json(root, index["frozen_inputs"])
    if not isinstance(frozen, dict) or not isinstance(frozen.get("files"), dict):
        raise ValueError("invalid frozen input inventory")
    expected = frozen["files"]
    encoded = json.dumps(expected, sort_keys=True, separators=(",", ":")).encode()
    if frozen.get("format") != 1 or hashlib.sha256(encoded).hexdigest() != frozen["inputs_sha256"]:
        raise ValueError("frozen input inventory does not match its digest")
    current = describe_inputs(root)
    added = sorted(current.keys() - expected.keys())
    removed = sorted(expected.keys() - current.keys())
    changed = sorted(k for k in current.keys() & expected.keys() if current[k] != expected[k])

    receipts = index["receipts"]
    if not isinstance(receipts, dict) or not receipts:
        raise ValueError("original receipts are required")
    verified = {}
    for name, receipt in receipts.items():
        if not isinstance(name, str) or not name or not isinstance(receipt, dict):
            raise ValueError("invalid receipt name")
        payload = bound_json(root, receipt["file"])
        if receipt["encoding"] == "exec_stdout_json":
            if (not isinstance(payload, dict) or not exact(payload.get("exit"), 0)
                    or not isinstance(payload.get("stdout"), str)):
                raise ValueError(f"original checker did not exit successfully: {name}")
            payload = decode(payload["stdout"])
        elif receipt["encoding"] != "json":
            raise ValueError("unsupported original receipt encoding")
        if not exact(field(payload, receipt["release_path"]), release):
            raise ValueError(f"receipt belongs to another release: {name}")
        checks = receipt["checks"]
        if not isinstance(checks, list) or not checks:
            raise ValueError("receipt must retain explicit scope checks")
        for assertion in checks:
            if not exact(field(payload, assertion["path"]), assertion["equals"]):
                raise ValueError(f"original scope assertion differs: {name}")
        if not isinstance(receipt.get("scope"), str) or not receipt["scope"].strip():
            raise ValueError("receipt scope is required")
        verified[name] = {"path": receipt["file"]["path"], "scope": receipt["scope"]}

    gates = index["gates"]
    if not isinstance(gates, dict) or set(gates) != set(GATES):
        raise ValueError("full P0 gate inventory differs")
    open_gates = []
    for name in GATES:
        gate = gates[name]
        if (not isinstance(gate, dict) or not isinstance(gate["state"], str)
                or gate["state"] not in STATES or not isinstance(gate["remaining"], str)):
            raise ValueError(f"invalid gate state: {name}")
        references = gate["receipts"]
        if not isinstance(references, list) or any(k not in verified for k in references):
            raise ValueError(f"gate references unknown original receipts: {name}")
        if gate["state"] == "recorded" and (not references or gate["remaining"].strip()):
            raise ValueError(f"recorded gate lacks evidence or still has remaining work: {name}")
        if gate["state"] != "recorded":
            if not gate["remaining"].strip():
                raise ValueError(f"open gate must explain remaining work: {name}")
            open_gates.append(name)
    source_matches = not (added or removed or changed)
    return {
        "evidence_index_valid": True,
        "release": release,
        "scope": "local historical receipt/index validation only; no live guest check or new acceptance",
        "indexed_frozen_inputs_sha256": frozen["inputs_sha256"],
        "observed_worktree_inputs_sha256": hashlib.sha256(
            json.dumps(current, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest(),
        "observed_input_count": len(current),
        "source_matches_indexed_release": source_matches,
        "source_drift": {"added": added, "removed": removed, "changed": changed},
        "verified_receipts": verified,
        "gates": gates,
        "open_gates": open_gates,
        "blocked": bool(open_gates) or not source_matches,
        "release_approval": "requires final review of the original acceptance evidence",
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("index", help="project-relative reviewed JSON index")
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    try:
        root = args.root.resolve(strict=True)
        inventory = runpy.run_path(str(pathlib.Path(__file__).resolve().parents[1] / "packaging/freeze-source.py"))
        report = check(root, decode(read_file(root, args.index)), inventory["describe_inputs"])
        print(json.dumps(report, ensure_ascii=False, indent=2))
    except (OSError, ValueError, TypeError, KeyError) as exc:
        parser.exit(1, f"readiness index rejected: {exc}\n")
    raise SystemExit(2 if report["blocked"] else 0)


if __name__ == "__main__":
    main()
