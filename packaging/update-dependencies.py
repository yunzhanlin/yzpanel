#!/usr/bin/env python3
"""Install only missing fixed dependencies during an existing panel update."""
import os
import re
import subprocess
import tempfile
from pathlib import Path


PACKAGES = (
    "ca-certificates curl nginx sqlite3 nftables openssh-server fail2ban "
    "python3-systemd acl unzip xz-utils build-essential autoconf pkg-config "
    "libxml2-dev libsqlite3-dev libssl-dev libcurl4-openssl-dev libonig-dev "
    "libzip-dev zlib1g-dev libpng-dev libicu-dev libpcre2-dev "
    "libapr1-dev libaprutil1-dev libnghttp2-dev bison flex re2c gpg gpg-agent "
    "libnuma1 libncurses6 libtinfo6 libyajl2"
).split()


def dependencies(platform):
    if platform not in {"debian-12", "debian-13", "ubuntu-22.04", "ubuntu-24.04", "ubuntu-26.04"}:
        raise ValueError("unsupported dependency platform")
    legacy = platform in {"debian-12", "ubuntu-22.04"}
    return PACKAGES + [
        "libaio1" if legacy else "libaio1t64",
        "libfreetype6-dev" if legacy else "libfreetype-dev",
        "libjpeg-turbo8-dev" if platform.startswith("ubuntu-") else "libjpeg62-turbo-dev",
    ]


def installed_packages(output):
    installed = {}
    for line in output.splitlines():
        fields = line.split("\t")
        if len(fields) != 3:
            raise ValueError("malformed installed package inventory")
        name, version, status = fields
        if status != "install ok installed":
            continue
        if not re.fullmatch(r"[a-z0-9][a-z0-9+.-]*(?::[a-z0-9]+)?", name) or not re.fullmatch(r"[A-Za-z0-9.+:~_-]+", version) or name in installed:
            raise ValueError("invalid or duplicate installed package identity")
        installed[name] = version
    return installed


def missing_dependencies(wanted, installed, architecture):
    present = {name.split(":", 1)[0] for name in installed if ":" not in name or name.endswith(":" + architecture)}
    return [name for name in wanted if name not in present]


def validate_plan(output, installed):
    present = {name.split(":", 1)[0] for name in installed}
    for line in output.splitlines():
        if line.startswith("Remv "):
            raise ValueError("dependency plan would remove an existing package")
        if line.startswith("Inst "):
            fields = line.split()
            if len(fields) < 3 or fields[1].split(":", 1)[0] in present or "[" in fields[2]:
                raise ValueError("dependency plan would replace an existing package")


def pin_inventory(installed):
    return "".join("Package: " + name + "\nPin: version " + version + "\nPin-Priority: 1001\n\n" for name, version in sorted(installed.items()))


def inventory():
    result = subprocess.run(["/usr/bin/dpkg-query", "-W", "-f=${binary:Package}\t${Version}\t${Status}\n"], capture_output=True, text=True, check=True)
    return installed_packages(result.stdout)


def install(platform, check_only=False):
    if os.geteuid() != 0:
        raise ValueError("dependency updater requires root")
    before = inventory()
    architecture = subprocess.check_output(["/usr/bin/dpkg", "--print-architecture"], text=True).strip()
    if architecture not in {"amd64", "arm64"}:
        raise ValueError("unsupported dependency architecture")
    missing = missing_dependencies(dependencies(platform), before, architecture)
    if not missing:
        print("all fixed dependencies present; existing package versions retained")
        return
    if check_only:
        raise ValueError("panel-only update refuses package installation; missing dependencies: " + ", ".join(missing))
    # Pin every installed package, including transitive dependencies. APT's
    # --no-upgrade alone protects only explicitly named packages.
    with tempfile.TemporaryDirectory(prefix="panel-update-deps-", dir="/var/lib") as directory:
        pins = Path(directory) / "preferences"
        pins.write_text(pin_inventory(before))
        pins.chmod(0o600)
        parts = Path(directory) / "preferences.d"
        parts.mkdir(mode=0o700)
        options = ["-o", "Dir::Etc::preferences=" + str(pins), "-o", "Dir::Etc::preferencesparts=" + str(parts), "--no-upgrade", "--no-remove", "--no-install-recommends"]
        env = {**os.environ, "LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive"}
        subprocess.run(["/usr/bin/apt-get", "update"], check=True, env=env)
        plan = subprocess.run(["/usr/bin/apt-get", "-s", *options, "install", *missing], capture_output=True, text=True, check=True, env=env)
        validate_plan(plan.stdout, before)
        subprocess.run(["/usr/bin/apt-get", "-y", *options, "install", *missing], check=True, env=env)
    after = inventory()
    if any(after.get(name) != version for name, version in before.items()) or missing_dependencies(dependencies(platform), after, architecture):
        raise ValueError("installed package identity changed or dependency remains missing")
    print("missing fixed dependencies installed; all existing versions retained")


if __name__ == "__main__":
    import sys
    if len(sys.argv) not in (2, 3) or (len(sys.argv) == 3 and sys.argv[2] != "--check-only"):
        raise SystemExit("usage: update-dependencies.py PLATFORM [--check-only]")
    install(sys.argv[1], check_only=len(sys.argv) == 3)
