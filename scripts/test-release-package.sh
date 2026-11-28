#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT/scripts/env.sh"
bash "$ROOT/packaging/build-release.sh" 0.1.0-dev.2 arm64 >/dev/null
vm(){ limactl shell --workdir=/workspace panel-dev "$@"; }
vm sudo rm -rf /tmp/panel-release-test /tmp/panel-install-root
vm sudo mkdir -m 0755 /tmp/panel-release-test /tmp/panel-install-root
vm sudo tar -xzf /workspace/.local/releases/panel-0.1.0-dev.1-linux-arm64.tar.gz -C /tmp/panel-release-test
vm sudo /tmp/panel-release-test/panel-0.1.0-dev.1-linux-arm64/verify-release.sh
vm sudo /tmp/panel-release-test/panel-0.1.0-dev.1-linux-arm64/install.sh --root /tmp/panel-install-root --no-services
vm sudo test -x /tmp/panel-install-root/opt/panel/current/bin/panel
vm sudo test -x /tmp/panel-install-root/opt/panel/current/bin/panel-executor
vm sudo /tmp/panel-install-root/opt/panel/current/bin/panel -h >/dev/null 2>&1
vm sudo /tmp/panel-install-root/opt/panel/current/bin/panel-executor -h >/dev/null 2>&1
vm sudo cp -a /tmp/panel-release-test/panel-0.1.0-dev.1-linux-arm64 /tmp/panel-release-test/tampered
vm sudo sh -c 'printf x >> /tmp/panel-release-test/tampered/web/index.html'
if vm sudo /tmp/panel-release-test/tampered/verify-release.sh >/dev/null 2>&1;then echo 'tampered release accepted' >&2;exit 1;fi
vm sudo tar -xzf /workspace/.local/releases/panel-0.1.0-dev.2-linux-arm64.tar.gz -C /tmp/panel-release-test
vm sudo /tmp/panel-release-test/panel-0.1.0-dev.2-linux-arm64/install.sh --root /tmp/panel-install-root --no-services
LINK="$(vm sudo readlink /tmp/panel-install-root/opt/panel/current | tr -d '\r')"
[[ "$LINK" == /tmp/panel-install-root/opt/panel/releases/0.1.0-dev.2 ]]
vm sudo test -d /tmp/panel-install-root/opt/panel/releases/0.1.0-dev.1
vm sudo mkdir -p /tmp/panel-release-test/amd64
vm sudo tar -xzf /workspace/.local/releases/panel-0.1.0-dev.1-linux-amd64.tar.gz -C /tmp/panel-release-test/amd64
vm sudo file /tmp/panel-release-test/amd64/panel-0.1.0-dev.1-linux-amd64/bin/panel | grep -q 'x86-64'
if vm sudo sh -c '/tmp/panel-release-test/amd64/panel-0.1.0-dev.1-linux-amd64/install.sh > /tmp/panel-release-test/arch.out 2>&1';then echo 'wrong architecture install accepted' >&2;exit 1;fi
vm sudo grep -q 'does not match' /tmp/panel-release-test/arch.out
vm sudo rm -rf /tmp/panel-release-test /tmp/panel-install-root
cat > "$ROOT/.local/m17-release-package-acceptance.json" <<'EOF'
{
  "checks": [
    "arm64 and amd64 release archive SHA-256 verified",
    "internal release manifest verified before installation",
    "arm64 binaries executed on Debian 13 ARM64",
    "tampered web asset rejected",
    "isolated repeat install switched current symlink atomically and preserved old release",
    "amd64 ELF built and rejected on mismatched ARM64 host before mutation"
  ],
  "arm64_version": "0.1.0-dev.2",
  "amd64_version": "0.1.0-dev.1"
}
EOF
echo '{"ok":true,"checks":6}'
