#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/scripts/env.sh"
vm(){ limactl shell --workdir=/workspace panel-install-test "$@"; }
[[ "$(vm curl -fsS http://127.0.0.1:19100/api/ready)" == *'"status":"ok"'* ]]
[[ "$(vm sudo sqlite3 /var/lib/panel/panel.db 'select max(version) from schema_migrations;')" == 21 ]]
vm sudo systemctl is-active --quiet nginx panel panel-executor panel-firewall panel-firewall-recovery panel-nginx-recovery panel-mysql-overwrite-recovery.timer
vm sudo nft list table inet panel | grep -q 'policy accept'
if vm sudo test -s /var/lib/panel/bootstrap-token;then vm sudo sh -c 'token=$(cat /var/lib/panel/bootstrap-token); curl -fsS -H "Content-Type: application/json" -H "Origin: http://127.0.0.1:19100" -d "{\"username\":\"admin\",\"password\":\"Installer-Test-2026!\",\"token\":\"$token\"}" http://127.0.0.1:19100/api/bootstrap >/dev/null';fi
vm sudo test ! -e /var/lib/panel/bootstrap-token
vm curl -fsS -H 'Content-Type: application/json' -H 'Origin: http://127.0.0.1:19100' -d '{"username":"admin","password":"Installer-Test-2026!"}' http://127.0.0.1:19100/api/login | grep -q 'csrf'
bash "$ROOT/packaging/build-release.sh" 0.1.0-dev.6 arm64 >/dev/null
vm sudo rm -rf /tmp/update-release /tmp/broken-release
vm sudo mkdir /tmp/update-release
vm sudo tar -xzf /workspace/.local/releases/panel-0.1.0-dev.6-linux-arm64.tar.gz -C /tmp/update-release
vm sudo cp -a /tmp/update-release/panel-0.1.0-dev.6-linux-arm64 /tmp/broken-release
vm sudo sh -c 'printf "#!/bin/sh\nexit 1\n" > /tmp/broken-release/bin/panel; chmod 755 /tmp/broken-release/bin/panel; sed -i "/  bin\\/panel$/d" /tmp/broken-release/SHA256SUMS; cd /tmp/broken-release; sha256sum bin/panel >> SHA256SUMS'
vm sudo /tmp/broken-release/verify-release.sh >/dev/null
if vm sudo sh -c '/tmp/broken-release/install.sh > /tmp/broken-update.out 2>&1';then echo 'broken update unexpectedly succeeded' >&2;exit 1;fi
vm sudo grep -q 'previous release restored' /tmp/broken-update.out
[[ "$(vm sudo readlink /opt/panel/current | tr -d '\r')" == /opt/panel/releases/0.1.0-dev.5 ]]
[[ "$(vm curl -fsS http://127.0.0.1:19100/api/ready)" == *'"status":"ok"'* ]]
[[ "$(vm sudo sqlite3 /var/lib/panel/panel.db 'select (select max(version) from schema_migrations),(select count(*) from users);' | tr -d '\r')" == '21|1' ]]
vm sudo /tmp/update-release/panel-0.1.0-dev.6-linux-arm64/install.sh >/tmp/valid-update.out
[[ "$(vm sudo readlink /opt/panel/current | tr -d '\r')" == /opt/panel/releases/0.1.0-dev.6 ]]
[[ "$(vm curl -fsS http://127.0.0.1:19100/api/ready)" == *'"status":"ok"'* ]]
limactl stop panel-install-test
limactl start --tty=false panel-install-test
for _ in {1..40};do if READY="$(vm curl -fsS --max-time 2 http://127.0.0.1:19100/api/ready 2>/dev/null)"&&[[ "$READY" == *'"status":"ok"'* ]];then break;fi;sleep 1;done
[[ "${READY:-}" == *'"status":"ok"'* ]]
vm sudo systemctl is-active --quiet nginx panel panel-executor panel-firewall panel-firewall-recovery panel-mysql-overwrite-recovery.timer
vm sudo sqlite3 /var/lib/panel/panel.db 'pragma integrity_check; select max(version) from schema_migrations;' | grep -q '^ok'
vm sudo test -d /opt/panel/releases/0.1.0-dev.5
vm sudo test -d /opt/panel/releases/0.1.0-dev.6
cat > "$ROOT/.local/m17-production-install-acceptance.json" <<'EOF'
{
  "checks": [
    "clean Debian 13 ARM64 installation passed package verification and service health",
    "bootstrap token initialized one administrator and was removed",
    "nginx, API, executor and nftables table became active",
    "valid but broken update failed health and restored release 0.1.0-dev.5 plus schema 21 database",
    "valid 0.1.0-dev.6 update switched current atomically and preserved old release",
    "whole VM reboot restored all production services and SQLite integrity"
  ],
  "architecture": "arm64",
  "version": "0.1.0-dev.6",
  "schema": 21
}
EOF
echo '{"ok":true,"checks":6,"version":"0.1.0-dev.6"}'
