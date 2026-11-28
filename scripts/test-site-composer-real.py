#!/usr/bin/env python3
"""Real Composer install and script PHP binding on an isolated Debian VM."""
import hashlib
import json
import os
import pathlib
import pwd
import subprocess
import time
import uuid
from panel_client import PanelClient

if os.environ.get("PANEL_VM_LOCAL") != "1" or os.geteuid() != 0:
    raise SystemExit("Run as root only on an isolated Linux VM")
composer = pathlib.Path(os.environ.get("PANEL_COMPOSER_PHAR", "/workspace/.local/composer/composer-2.10.3.phar"))
assert hashlib.sha256(composer.read_bytes()).hexdigest() == "7a2d379d5b8ffdaa028580ef26494c36d2feef4b178d3dd1473a4dbc5e17c8d6"
executor = os.environ.get("PANEL_EXECUTOR", "/opt/panel/current/bin/panel-executor")
old_executor = os.environ.get("PANEL_COMPOSER_OLD_EXECUTOR", "")
p = PanelClient()
site = None
report = {"checks": [], "environment": "isolated Debian 12 x86_64", "composer": "2.10.3", "phar_sha256": hashlib.sha256(composer.read_bytes()).hexdigest()}

def cli(*args, binary=None, check=True):
    return subprocess.run([binary or executor, "--site-cli", site["id"], "--", *args], text=True, capture_output=True, timeout=90, check=check)

def owned_file(name, contents):
    file = public / name
    file.write_text(contents)
    os.chown(file, account.pw_uid, account.pw_gid)
    os.chmod(file, 0o640)

try:
    slug = "m114-composer-" + uuid.uuid4().hex[:8]
    queued = p.api("/sites", {"name": "M114 Composer 版本绑定", "slug": slug, "php_version_id": "php-8.4.25"})
    site = next(s for s in p.api("/sites") if s["slug"] == slug)
    p.wait(queued["job_id"], timeout=60)
    public = pathlib.Path("/srv/panel/sites") / site["id"] / "public"
    account = pwd.getpwnam("ps" + site["id"][:24])
    owned_file("composer-probe.php", """<?php
$mode=$argv[1];
file_put_contents(__DIR__.'/composer-probe-'.$mode.'.json',json_encode(['php'=>PHP_VERSION,'uid'=>posix_geteuid(),'cwd'=>getcwd()]));
""")
    owned_file("composer.json", json.dumps({
        "name": "panel/composer-acceptance", "version": "1.0.0", "type": "project", "license": "MIT",
        "repositories": [{"packagist.org": False}, {"type": "package", "package": {"name": "panel/local-fixture", "version": "1.0.0", "type": "metapackage", "require": {"php": ">=8.2"}}}],
        "require": {"panel/local-fixture": "1.0.0"},
        "scripts": {"binding": ["@php composer-probe.php explicit", "php composer-probe.php path"]},
        "config": {"allow-plugins": False}
    }, indent=2))
    if old_executor:
        baseline = cli(str(composer), "run-script", "binding", "--no-interaction", "--no-plugins", binary=old_executor, check=False)
        report["baseline"] = {"exit_code": baseline.returncode, "output": baseline.stdout + baseline.stderr}
        assert baseline.returncode != 0, "baseline unexpectedly already resolves bare PHP"
    for release in ("php-8.4.25", "php-8.2.33", "php-8.4.25"):
        if release != "php-8.4.25" or report["checks"]:
            p.wait(p.api("/sites/" + site["id"] + "/php", {"release_id": release})["job_id"], timeout=60)
        result = cli(str(composer), "update", "--no-interaction", "--no-plugins", "--no-scripts", "--no-audit", "--no-progress")
        assert (public / "composer.lock").is_file() and (public / "vendor/autoload.php").is_file()
        platform = cli(str(composer), "check-platform-reqs", "--no-dev", "--no-interaction", "--no-plugins")
        for mode in ("explicit", "path"):
            (public / ("composer-probe-" + mode + ".json")).unlink(missing_ok=True)
        scripts = cli(str(composer), "run-script", "binding", "--no-interaction", "--no-plugins")
        probes = {mode: json.loads((public / ("composer-probe-" + mode + ".json")).read_text()) for mode in ("explicit", "path")}
        for probe in probes.values():
            assert probe == {"php": release[4:], "uid": account.pw_uid, "cwd": str(public)}, probe
        report["checks"].append({"release_id": release, "install": result.stdout + result.stderr, "platform": platform.stdout + platform.stderr, "scripts": scripts.stdout + scripts.stderr, "probes": probes})
finally:
    errors = []
    if site:
        try:
            p.wait(p.api("/sites/" + site["id"] + "/php", {"release_id": ""})["job_id"], timeout=60)
            p.wait(p.api("/sites/" + site["id"], {"confirm_domain": site["domain"]}, method="DELETE")["job_id"], timeout=60)
        except Exception as exc:
            errors.append(str(exc))
    report["cleanup_errors"] = errors
    report["verified_at"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    pathlib.Path(os.environ.get("PANEL_COMPOSER_REPORT", "/tmp/m114-debian12-composer.json")).write_text(json.dumps(report, ensure_ascii=False, indent=2))
    p.close()
if errors:
    raise SystemExit("cleanup failed: " + "; ".join(errors))
print(json.dumps({"ok": True, "versions": [c["release_id"] for c in report["checks"]], "script_modes": ["@php", "bare php"]}), flush=True)
