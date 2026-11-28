#!/usr/bin/python3
"""Root-only, signed panel updates from the fixed public yzpanel repository."""
import argparse
import contextlib
import datetime
import fcntl
import hashlib
import json
import os
import pathlib
import platform
import re
import shutil
import stat
import subprocess
import sys
import urllib.parse
import urllib.request
import uuid

REPOSITORY = "yunzhanlin/yzpanel"
RELEASE_API = "https://api.github.com/repos/" + REPOSITORY + "/releases?per_page=20"
PUBLIC_KEY_SHA256 = "020caff21d9d7af7d4f14539b0a858fced9ce57087aa3dfc73ac49e882dda78f"
STORE = pathlib.Path("/var/lib/panel-updater")
CURRENT = pathlib.Path("/opt/panel/current")
TRUST_KEY = pathlib.Path("/etc/panel/release-signing.pub")
VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)(?:-dev\.(\d+)-m(\d+))?")
JOB_ID = re.compile(r"[a-f0-9]{32}")
DOWNLOAD_HOSTS = {"github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"}
ACTIVE = {"accepted", "downloading", "verifying", "preflight", "installing"}


def sha(path):
    h = hashlib.sha256()
    with pathlib.Path(path).open("rb") as source:
        for b in iter(lambda: source.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def version_key(value):
    match = VERSION.fullmatch(value)
    if not match:
        raise ValueError("unsupported panel release version")
    a, b, c, dev, milestone = match.groups()
    return int(a), int(b), int(c), int(dev is None), int(dev or 0), int(milestone or 0)


def architecture():
    value = {"x86_64": "amd64", "aarch64": "arm64"}.get(platform.machine())
    if not value:
        raise ValueError("unsupported architecture")
    return value


def installed_version():
    if not CURRENT.is_symlink() or CURRENT.resolve().parent != pathlib.Path("/opt/panel/releases") or not pathlib.Path("/etc/panel-release").is_file():
        raise ValueError("an existing panel is required; online update never performs a fresh installation")
    name = CURRENT.resolve(strict=True).name
    version_key(name)
    return name


def safe_regular(path, limit):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022 or info.st_nlink != 1 or info.st_size > limit:
        raise ValueError("unsafe updater input: " + path.name)
    return info


def safe_store():
    # Every ancestor must be controlled by root. The leaf is root-private.
    for p in reversed([STORE, *STORE.parents]):
        if p == STORE and not p.exists():
            p.mkdir(mode=0o700)
        info = p.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise ValueError("unsafe updater directory")
    if STORE.stat().st_mode & 0o077:
        raise ValueError("updater state must be private")


def write_json(path, data):
    # Caller holds the appropriate lock and uses fixed paths below STORE.
    temporary = path.with_name(path.name + ".new")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w") as out:
            json.dump(data, out, indent=2)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temporary, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        if temporary.exists():
            temporary.unlink()


@contextlib.contextmanager
def lock(path):
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_nlink != 1:
            raise ValueError("unsafe updater lock")
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def read_json(path):
    safe_regular(path, 32768)
    return json.loads(path.read_text())


def validate_https(url, hosts):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https" or parsed.hostname not in hosts or parsed.username or parsed.password or parsed.fragment or parsed.port not in (None, 443):
        raise ValueError("download left the fixed HTTPS release hosts")


class ReleaseRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_https(newurl, DOWNLOAD_HOSTS)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def open_release(url, metadata=False):
    validate_https(url, {"api.github.com"} if metadata else DOWNLOAD_HOSTS)
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}), ReleaseRedirect())
    response = client.open(urllib.request.Request(url, headers={"User-Agent": "yzpanel-updater", "Accept": "application/vnd.github+json" if metadata else "application/octet-stream"}), timeout=30)
    if metadata and response.geturl() != RELEASE_API:
        response.close()
        raise ValueError("repository metadata was redirected")
    return response


def select_release(data, arch, current):
    if not isinstance(data, list):
        raise ValueError("invalid GitHub release list")
    candidates = []
    for item in data:
        tag = item.get("tag_name", "")
        if item.get("draft") or not isinstance(tag, str) or not tag.startswith("v"):
            continue
        version = tag[1:]
        try:
            key = version_key(version)
        except ValueError:
            continue
        name = "panel-" + version + "-linux-" + arch + ".tar.gz"
        prefix = "https://github.com/" + REPOSITORY + "/releases/download/" + tag + "/"
        found = {}
        for asset in item.get("assets", []):
            n = asset.get("name")
            if n in (name, name + ".manifest", name + ".sig"):
                if n in found or asset.get("state") != "uploaded" or asset.get("browser_download_url") != prefix + n:
                    raise ValueError("invalid or duplicate fixed release asset")
                size = asset.get("size")
                limit = 500 * 1024 * 1024 if n == name else 512
                if not isinstance(size, int) or isinstance(size, bool) or not 0 < size <= limit or (n.endswith(".sig") and size != 64):
                    raise ValueError("invalid release asset size")
                found[n] = {"url": prefix + n, "bytes": size}
        if len(found) == 3:
            candidates.append((key, {"version": version, "tag": tag, "archive": name, "assets": found, "preview": bool(item.get("prerelease")), "repository": REPOSITORY}))
    if not candidates:
        raise ValueError("no complete signed release for this architecture")
    chosen = max(candidates, key=lambda x: x[0])[1]
    chosen["current"] = current
    chosen["update_available"] = version_key(chosen["version"]) > version_key(current)
    return chosen


def check():
    current = installed_version()
    with open_release(RELEASE_API, metadata=True) as response:
        raw = response.read(2 * 1024 * 1024 + 1)
    if len(raw) > 2 * 1024 * 1024:
        raise ValueError("release metadata exceeds limit")
    return select_release(json.loads(raw), architecture(), current)


def read_current_job():
    pointer = STORE / "current.json"
    if not pointer.exists() and not pointer.is_symlink():
        return None
    value = read_json(pointer)
    job = value.get("id", "")
    if not isinstance(job, str) or not JOB_ID.fullmatch(job):
        raise ValueError("invalid original update pointer")
    record = read_json(STORE / job / "state.json")
    if record.get("id") != job or record.get("repository") != REPOSITORY:
        raise ValueError("original update identity changed")
    return record


def status():
    safe_store()
    return {"current": installed_version(), "job": read_current_job()}


def request_status(request_id):
    if not JOB_ID.fullmatch(request_id):
        raise ValueError("invalid original request")
    safe_store()
    pointer = STORE / ("request-" + request_id + ".json")
    if not pointer.exists() and not pointer.is_symlink():
        return {"current": installed_version(), "job": None}
    value = read_json(pointer)
    job = value.get("id", "")
    if not JOB_ID.fullmatch(job):
        raise ValueError("invalid original request record")
    record = read_json(STORE / job / "state.json")
    if record.get("id") != job or record.get("repository") != REPOSITORY:
        raise ValueError("original request identity changed")
    return {"current": installed_version(), "job": record}


def start(request_id=None, expected_version=None, expected_current=None):
    safe_store()
    with lock(STORE / "lock"):
        if request_id:
            if not JOB_ID.fullmatch(request_id) or not expected_version or not expected_current:
                raise ValueError("a web update requires its original request and checked versions")
            original = request_status(request_id)
            if original["job"]:
                r = original["job"]["release"]
                if r["version"] != expected_version or r["current"] != expected_current:
                    raise ValueError("original request payload changed")
                return {"job": original["job"], "reused_original": True}
        elif expected_version or expected_current:
            raise ValueError("checked versions require an original request")
        old = read_current_job()
        # An absent unit / lost reply never grants permission to redispatch.
        if old and old["phase"] in ACTIVE:
            if request_id:
                if old["release"]["version"] != expected_version or old["release"]["current"] != expected_current:
                    raise ValueError("another panel update is already pending")
                write_json(STORE / ("request-" + request_id + ".json"), {"id": old["id"]})
            return {"job": old, "reused_original": True}
        selected = check()
        if request_id and (selected["version"] != expected_version or selected["current"] != expected_current):
            raise ValueError("checked release changed; check for updates again")
        if not selected["update_available"]:
            if request_id:
                raise ValueError("no newer panel release is available")
            return selected
        safe_regular(TRUST_KEY, 4096)
        if sha(TRUST_KEY) != PUBLIC_KEY_SHA256:
            raise ValueError("release trust key does not match the pinned public key")
        job = uuid.uuid4().hex
        directory = STORE / job
        directory.mkdir(mode=0o700)
        source = pathlib.Path(__file__).resolve(strict=True)
        verifier = source.parent / "signed-release.py"
        safe_regular(source, 131072)
        safe_regular(verifier, 131072)
        for original, name in [(source, "runner.py"), (verifier, "signed-release.py"), (TRUST_KEY, "release-signing.pub")]:
            with original.open("rb") as src, (directory / name).open("xb") as dst:
                shutil.copyfileobj(src, dst)
            (directory / name).chmod(0o600)
        state = {"id": job, "repository": REPOSITORY, "phase": "accepted", "release": selected, "created_at": now(), "updated_at": now(), "runner_sha256": sha(directory / "runner.py"), "verifier_sha256": sha(directory / "signed-release.py"), "key_sha256": sha(directory / "release-signing.pub"), "unit": "yzpanel-update-" + job + ".service", "business_data_operations": False}
        write_json(directory / "state.json", state)
        if request_id:
            write_json(STORE / ("request-" + request_id + ".json"), {"id": job})
        write_json(STORE / "current.json", {"id": job})
        command = ["systemd-run", "--no-block", "--unit=" + state["unit"], "--property=Type=oneshot", "--property=TimeoutStartSec=1800", "--property=CPUQuota=100%", "--property=MemoryHigh=256M", "--property=MemoryMax=512M", "--property=MemorySwapMax=0", "--property=TasksMax=128", "/usr/bin/python3", str(directory / "runner.py"), "run", job]
        result = subprocess.run(command, capture_output=True, text=True)
        write_json(directory / "dispatch.json", {"exit": result.returncode, "at": now()})
        if result.returncode:
            raise ValueError("dispatch result unconfirmed; inspect the original job with status; do not re-submit")
        return {"job": state, "reused_original": False}


def fetch(url, destination, expected_bytes, limit):
    with open_release(url) as response, destination.open("xb") as target:
        copied = 0
        while b := response.read(1024 * 1024):
            copied += len(b)
            if copied > limit or copied > expected_bytes:
                raise ValueError("release download exceeds fixed bounds")
            target.write(b)
        target.flush()
        os.fsync(target.fileno())
    if copied != expected_bytes:
        raise ValueError("release download size mismatch")


def run(job):
    if not JOB_ID.fullmatch(job):
        raise ValueError("invalid original job")
    safe_store()
    directory = STORE / job
    with lock(directory / "worker.lock"):
        record = read_json(directory / "state.json")
        if record.get("id") != job or record.get("repository") != REPOSITORY or record.get("phase") != "accepted":
            raise ValueError("original update has already dispatched; inspect status")
        invocation = os.environ.get("INVOCATION_ID", "")
        if not JOB_ID.fullmatch(invocation):
            raise ValueError("worker requires its original systemd invocation")
        pid = subprocess.check_output(["systemctl", "show", record["unit"], "-p", "MainPID", "--value"], text=True).strip()
        if pid != str(os.getpid()):
            raise ValueError("worker is not the original managed process")
        for name, field in [("runner.py", "runner_sha256"), ("signed-release.py", "verifier_sha256"), ("release-signing.pub", "key_sha256")]:
            safe_regular(directory / name, 131072)
            if sha(directory / name) != record[field]:
                raise ValueError("original updater program or key changed")
        if record["key_sha256"] != PUBLIC_KEY_SHA256:
            raise ValueError("original trust pin changed")

        def phase(value):
            record.update(phase=value, updated_at=now())
            write_json(directory / "state.json", record)

        try:
            selected = record["release"]
            if installed_version() != selected["current"]:
                raise ValueError("installed version changed before dispatch")
            record["invocation"] = invocation
            phase("downloading")
            for name, asset in selected["assets"].items():
                fetch(asset["url"], directory / name, asset["bytes"], 500 * 1024 * 1024 if name == selected["archive"] else 512)
            phase("verifying")
            archive = directory / selected["archive"]
            verifier = ["/usr/bin/python3", str(directory / "signed-release.py")]
            key_args = [str(archive), "--public-key", str(directory / "release-signing.pub")]
            with (directory / "installer.log").open("xb") as log:
                subprocess.run(verifier + ["verify"] + key_args, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=60)
                record["archive_sha256"] = sha(archive)
                phase("preflight")
                subprocess.run(verifier + ["install"] + key_args + ["--updates-only", "--preflight-only"], stdout=log, stderr=subprocess.STDOUT, check=True, timeout=180)
                if installed_version() != selected["current"]:
                    raise ValueError("installed version changed after preflight")
                phase("installing")
                subprocess.run(verifier + ["install"] + key_args + ["--updates-only"], stdout=log, stderr=subprocess.STDOUT, check=True, timeout=1500)
            if installed_version() != selected["version"]:
                raise ValueError("candidate did not become the current panel")
            phase("succeeded")
        except Exception:
            record["error"] = "update did not complete; original root-private receipt and installer log retained"
            phase("failed")
            raise
        # Cleanup must not relabel a completed installation as a failed update.
        for name in selected["assets"]:
            try:
                (directory / name).unlink()
            except OSError:
                record["transport_cleanup_pending"] = True
        if record.get("transport_cleanup_pending"):
            write_json(directory / "state.json", record)
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["check", "update", "status", "request", "run"])
    parser.add_argument("job", nargs="?")
    parser.add_argument("--request-id")
    parser.add_argument("--expected-version")
    parser.add_argument("--expected-current")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.exit(1, "root is required\n")
    os.umask(0o077)
    try:
        if args.action != "update" and (args.request_id or args.expected_version or args.expected_current):
            raise ValueError("unexpected update flags")
        if args.action == "request":
            value = request_status(args.job or "")
        elif args.action == "run":
            if not args.job:
                raise ValueError("original job required")
            value = run(args.job)
        else:
            if args.job:
                raise ValueError("unexpected argument")
            value = start(args.request_id, args.expected_version, args.expected_current) if args.action == "update" else {"check": check, "status": status}[args.action]()
        print(json.dumps(value, ensure_ascii=False, indent=2))
        return 0
    except Exception as error:
        print("yzpanel update refused: " + str(error), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
