#!/usr/bin/env bash
set -euo pipefail
# Keep every Python helper read-only with respect to the signed payload.
export PYTHONDONTWRITEBYTECODE=1
# The caller may use a restrictive root umask. Public executable and web
# directories must remain traversable by the unprivileged panel service.
# Credentials and private state below are created with explicit restrictive modes.
umask 022
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_ROOT=/
NO_SERVICES=0
PREFLIGHT_ONLY=0
UPDATES_ONLY=0
while (($#)); do case "$1" in --root) TARGET_ROOT="${2:?}";shift 2;;--no-services) NO_SERVICES=1;shift;;--preflight-only) PREFLIGHT_ONLY=1;shift;;--updates-only) UPDATES_ONLY=1;shift;;*) echo "unknown argument: $1" >&2;exit 2;;esac;done
"$HERE/verify-release.sh" "$HERE"
# Values were validated by verify-release.sh.
source "$HERE/RELEASE"
[[ "$(id -u)" == 0 ]] || { echo 'installer must run as root' >&2; exit 1; }
[[ -d "$TARGET_ROOT" && ! -L "$TARGET_ROOT" ]] || { echo 'target root must be an existing ordinary directory' >&2; exit 1; }
# Service commands and NSS operations target the running host, never a staging
# tree. An alternate root must explicitly select the no-services workflow.
if [[ "$TARGET_ROOT" != / ]] && ((NO_SERVICES==0)); then
  echo 'alternate roots require --no-services; no running-host changes made' >&2; exit 1
fi
if [[ "$TARGET_ROOT" == / ]] && ((NO_SERVICES)); then
  echo '--no-services requires an isolated alternate root; refusing a live-host pointer or database swap' >&2; exit 1
fi
if [[ "$TARGET_ROOT" == / ]]; then
  [[ -f /etc/os-release ]] || { echo 'os-release missing' >&2; exit 1; }
  source /etc/os-release
  case "${ID:-}-${VERSION_ID:-}" in
    debian-12|debian-13|ubuntu-22.04|ubuntu-24.04|ubuntu-26.04) ;;
    *) echo 'this release supports Debian 12/13 and Ubuntu 22.04/24.04/26.04 only' >&2; exit 1;;
  esac
  PANEL_PLATFORM="$ID-$VERSION_ID"
  MACHINE="$(dpkg --print-architecture)"
  [[ "$MACHINE" == "$PANEL_ARCH" ]] || { echo "release architecture $PANEL_ARCH does not match $MACHINE" >&2; exit 1; }
fi
prefix(){ printf '%s%s' "${TARGET_ROOT%/}" "$1"; }
python3 "$HERE/recovery-guard.py" --root "$TARGET_ROOT"
if ((NO_SERVICES==0)); then
  command -v python3 >/dev/null || { echo 'python3 is required for read-only install preflight; no host changes made' >&2; exit 1; }
  python3 "$HERE/waf-state-directory.py" check --root "$TARGET_ROOT"
  python3 "$HERE/native-build-directories.py" check --root "$TARGET_ROOT"
  python3 "$HERE/waf-build-directories.py" check --root "$TARGET_ROOT"
  # Only a real host has the fixed kernel mount namespace being protected.
  # Alternate --root trees are staging roots, not evidence of a host mount.
  # This candidate binary has already passed the release integrity verifier.
  if [[ "$TARGET_ROOT" == / ]]; then
    "$HERE/bin/panel-executor" --check-apache-body-cache-upgrade
  fi
fi
RELEASE_DIR="$(prefix "/opt/panel/releases/$PANEL_VERSION")"
CURRENT="$(prefix /opt/panel/current)"
MARKER="$(prefix /etc/panel-release)"
# A verified release also upgrades the original development layout. A missing
# production marker must NOT classify an existing development panel as fresh.
# The existing DEVELOPMENT transaction validates every identity, queue, marker,
# directory, dependency helper and original service state before any write.
# Do not create production metadata, provision NSS/APT or bypass that owner.
DEVELOPMENT_MARKER="$(prefix /opt/panel/DEVELOPMENT_RELEASE)"
if ((NO_SERVICES==0)) && [[ "$TARGET_ROOT" == / ]] &&
   [[ ! -e "$MARKER" && ! -L "$MARKER" && ! -e "$CURRENT" && ! -L "$CURRENT" ]] &&
   [[ -e "$DEVELOPMENT_MARKER" || -L "$DEVELOPMENT_MARKER" ]]; then
  DEVELOPMENT_ACTION=run
  if ((PREFLIGHT_ONLY)); then DEVELOPMENT_ACTION=check; fi
  exec python3 "$HERE/development-upgrade.py" "$DEVELOPMENT_ACTION" "$HERE"
fi
# End verified development-layout dispatch; ordinary production/fresh path.
FRESH=1;[[ -f "$MARKER" ]]&&FRESH=0
if ((FRESH)); then
  # No APT, account, service or filesystem mutation precedes this read-only
  # check. Existing backups are never permission-repaired by an installation.
  command -v python3 >/dev/null || { echo 'python3 is required for backup preflight; no host changes made' >&2; exit 1; }
  python3 "$HERE/backup-directories.py" check --root "$TARGET_ROOT"
fi
if ((UPDATES_ONLY));then
  ((FRESH==0)) && [[ -L "$CURRENT" && -d "$CURRENT" ]] || { echo 'online update requires an existing panel; fresh installation is forbidden' >&2;exit 1; }
  [[ ! -e "$(prefix /var/lib/panel-installer/first.json)" && ! -L "$(prefix /var/lib/panel-installer/first.json)" ]] || { echo 'unfinished first installation blocks panel-only update' >&2;exit 1; }
fi
PREVIOUS="";[[ -L "$CURRENT" ]]&&PREVIOUS="$(readlink "$CURRENT")"
# A partial first install may already have a marker. Its own durable receipt
# takes precedence over update/preflight detection and cannot rotate credentials.
if ((NO_SERVICES==0)) && ((PREFLIGHT_ONLY==0)) && [[ "$TARGET_ROOT" == / ]] && { ((FRESH)) || [[ -e /var/lib/panel-installer/first.json || -L /var/lib/panel-installer/first.json ]]; };then
  exec python3 "$HERE/fresh-install.py" install --source "$HERE" --version "$PANEL_VERSION" --arch "$PANEL_ARCH" --platform "$PANEL_PLATFORM"
fi
if ((FRESH)) && { ((NO_SERVICES==0)) || ((PREFLIGHT_ONLY)); };then
  for existing in /etc/nginx/nginx.conf /etc/systemd/system/panel.service /opt/panel/current /var/lib/panel/panel.db /etc/panel/firewall.nft /etc/fail2ban /var/lib/fail2ban /run/fail2ban /usr/bin/fail2ban-client /etc/systemd/system/fail2ban.service /etc/systemd/system/fail2ban.service.d /run/systemd/system/fail2ban.service /run/systemd/system/fail2ban.service.d /etc/init.d/fail2ban /usr/lib/systemd/system/fail2ban.service /lib/systemd/system/fail2ban.service;do
    candidate="$(prefix "$existing")"
    if [[ -e "$candidate" || -L "$candidate" ]];then
      echo "existing host configuration blocks first install: $existing; inspect and migrate it before retrying" >&2
      exit 1
    fi
  done
fi
if ((NO_SERVICES==0))&&((FRESH))&&[[ "$TARGET_ROOT" == / ]];then
  command -v ss >/dev/null || { echo 'ss is required for port preflight' >&2;exit 1; }
  for port in 80 443 19100 19101 19102 19443;do
    ss -H -ltn "sport = :$port" | grep -q . && { echo "port $port is already occupied" >&2;exit 1; } || true
  done
fi
if ((FRESH==0 && NO_SERVICES==0));then
  python3 "$HERE/upgrade-release.py" check "$HERE"
fi
if ((FRESH && NO_SERVICES==0));then
  python3 "$HERE/start-guard-install.py" check "$HERE"
fi
# Updating the panel is not authorization to upgrade host libraries. In
# particular, needrestart may restart live PHP workers after an APT library
# update. Check the existing dependency set before any upgrade-side writes,
# including preflight-only runs; missing packages require deliberate host prep.
check_upgrade_dependencies(){
  local package
  local missing=()
  for package in "$@"; do
    [[ "$(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null)" == installed ]] || missing+=("$package")
  done
  if ((${#missing[@]})); then
    printf '%s\n' "panel upgrade requires installed dependencies: ${missing[*]}; no APT or service changes made; prepare the host separately" >&2
    return 1
  fi
}
# Retry only acquisition, in independent APT processes with bounded backoff.
# In-process delayed retries in affected distribution APT can exhaust memory.
# An install/service mutation must never be passed to this helper or replayed.
fresh_apt_acquire(){
  local attempt status
  [[ "${1:-}" == apt-get ]] || return 2
  case "${2:-}" in
    update) ;;
    install) [[ " $* " == *' --download-only '* && " $* " != *' --no-download '* ]] || return 2;;
    *) return 2;;
  esac
  for attempt in 1 2 3; do
    if "$@"; then return 0; else status=$?; fi
    # A killed/crashed process is not a transient package acquisition error.
    ((status==100)) || return "$status"
    ((attempt<3)) || return "$status"
    printf 'APT acquisition attempt %s/3 failed (exit %s); retrying acquisition only after %ss\n' "$attempt" "$status" "$((attempt*2))" >&2
    sleep "$((attempt*2))"
  done
}
if ((NO_SERVICES==0)); then
  AIO_PACKAGE=libaio1t64
  JPEG_PACKAGE=libjpeg62-turbo-dev
  FREETYPE_PACKAGE=libfreetype-dev
  if [[ "$PANEL_PLATFORM" == debian-12 || "$PANEL_PLATFORM" == ubuntu-22.04 ]]; then
    AIO_PACKAGE=libaio1
    FREETYPE_PACKAGE=libfreetype6-dev
  fi
  [[ "$ID" == ubuntu ]] && JPEG_PACKAGE=libjpeg-turbo8-dev
  REQUIRED_PACKAGES=(ca-certificates curl nginx sqlite3 nftables openssh-server fail2ban python3-systemd acl unzip xz-utils build-essential autoconf pkg-config libxml2-dev libsqlite3-dev libssl-dev libcurl4-openssl-dev libonig-dev libzip-dev zlib1g-dev libpng-dev "$JPEG_PACKAGE" "$FREETYPE_PACKAGE" libicu-dev libpcre2-dev libapr1-dev libaprutil1-dev libnghttp2-dev bison flex re2c gpg gpg-agent "$AIO_PACKAGE" libnuma1 libncurses6 libtinfo6 libyajl2)
  if ((FRESH==0)); then
    check_upgrade_dependencies "${REQUIRED_PACKAGES[@]}"
    DEPENDENCY_ARGS=(--check-only)
    python3 "$HERE/update-dependencies.py" "$PANEL_PLATFORM" "${DEPENDENCY_ARGS[@]}"
  fi
fi
if ((PREFLIGHT_ONLY));then echo "panel $PANEL_VERSION preflight passed without changes";exit 0;fi
if ((FRESH==0 && NO_SERVICES==0));then
  # Every ordinary upgrade has one transaction owner. The fresh provisioning
  # path below must not mutate NSS, ingress, firewall or service enablement.
  exec python3 "$HERE/upgrade-release.py" run "$HERE"
fi
if ((NO_SERVICES==0)); then
  if ((FRESH)); then
    export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l
    # Debian APT 2.6.1/3.0.3 can accumulate an unbounded warning queue while
    # cycling delayed retries (Debian #1111554), exhausting a small server.
    # Apply these options only to this fresh install; never rewrite host APT
    # configuration, trust, sandbox, proxy or IPv4/IPv6 policy. A transient
    # failure is an error, not permission to use stale indexes or omit a dep.
    APT_ACQUIRE_OPTIONS=(-o Acquire::Retries=0 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30)
    fresh_apt_acquire apt-get update --error-on=any "${APT_ACQUIRE_OPTIONS[@]}"
    # Fetch and authenticate the complete set before dpkg/NSS/service writes.
    # The two ordered install commands below cannot download or retry dpkg.
    fresh_apt_acquire apt-get install -y --no-upgrade --no-install-recommends --download-only "${APT_ACQUIRE_OPTIONS[@]}" "${REQUIRED_PACKAGES[@]}"
    # Configure SSH protection before Fail2ban's package postinst can start it.
    # No live action-name migration, jail reload or existing-ban flush is used.
    FRESH_PREPARE_PACKAGES=()
    for package in "${REQUIRED_PACKAGES[@]}";do
      [[ "$package" == fail2ban ]] || FRESH_PREPARE_PACKAGES+=("$package")
    done
    apt-get install -y --no-upgrade --no-install-recommends --no-download "${APT_ACQUIRE_OPTIONS[@]}" "${FRESH_PREPARE_PACKAGES[@]}"
    mkdir -m 0755 /etc/fail2ban
    mkdir -m 0755 /etc/fail2ban/jail.d
    FRESH_SSH_PORTS="$(/usr/bin/python3 -I -B "$HERE/fresh-ssh-policy.py" configure)"
    apt-get install -y --no-upgrade --no-install-recommends --no-download "${APT_ACQUIRE_OPTIONS[@]}" fail2ban
  fi
  getent group panel >/dev/null || groupadd --system panel
  id panel >/dev/null 2>&1 || useradd --system --gid panel --home-dir /var/lib/panel --shell /usr/sbin/nologin panel
  id panel-build >/dev/null 2>&1 || useradd --system --home-dir /var/cache/panel-build --shell /usr/sbin/nologin panel-build
  id panel-import >/dev/null 2>&1 || useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin panel-import
  id panel-task >/dev/null 2>&1 || useradd --system --user-group --home-dir /var/lib/panel-tasks --shell /usr/sbin/nologin panel-task
  id panel-redis >/dev/null 2>&1 || useradd --system --user-group --home-dir /srv/panel/redis --shell /usr/sbin/nologin --comment panel-redis panel-redis
	  id panel-mariadb >/dev/null 2>&1 || useradd --system --user-group --home-dir /srv/panel/mariadb --shell /usr/sbin/nologin --comment panel-mariadb panel-mariadb
fi
if ((FRESH)); then python3 "$HERE/backup-directories.py" create --root "$TARGET_ROOT"; fi
mkdir -p "$(dirname "$RELEASE_DIR")" "$(prefix /opt/panel/runtimes)" "$(prefix /opt/panel/php-extensions)" "$(prefix /etc/panel/sites-enabled)" "$(prefix /etc/panel/mysql)" "$(prefix /etc/panel/redis)" "$(prefix /etc/panel/mariadb)" "$(prefix /etc/panel/node)" "$(prefix /etc/panel/compose)" "$(prefix /var/lib/panel)" "$(prefix /var/lib/panel-executor)" "$(prefix /var/lib/panel-executor/admin-scripts)" "$(prefix /var/lib/panel-executor/sftp-jobs)" "$(prefix /var/lib/panel-executor/sftp-users)" "$(prefix /var/lib/panel-executor/docker-jobs)" "$(prefix /var/lib/panel-tasks/jobs)" "$(prefix /var/lib/panel-tasks/work)" "$(prefix /var/lib/panel-build-deps)" "$(prefix /srv/panel/sites)" "$(prefix /srv/panel/mysql)" "$(prefix /srv/panel/redis)" "$(prefix /srv/panel/mariadb)" "$(prefix /srv/panel/sftp)" "$(prefix /var/cache/panel-build)" "$(prefix /var/cache/panel-nginx)" "$(prefix /var/log/apache2)"
chmod 0700 "$(prefix /var/lib/panel-executor/admin-scripts)"
install -d -m 0750 "$(prefix /etc/panel/security-apps)" "$(prefix /etc/panel/waf)" "$(prefix /etc/panel/waf/http.d)" "$(prefix /etc/panel/waf/server.d)"
command -v flock >/dev/null || { echo 'flock is required for release updates' >&2; exit 1; }
if ((NO_SERVICES==0)); then
  python3 "$HERE/waf-state-directory.py" create --root "$TARGET_ROOT"
  python3 "$HERE/native-build-directories.py" create --root "$TARGET_ROOT"
  python3 "$HERE/waf-build-directories.py" create --root "$TARGET_ROOT"
fi
exec 9>"$(prefix /opt/panel/releases/.release.lock)"
flock -x 9
install -d -m 0700 "$(prefix /etc/panel/sites-archive)" "$(prefix /srv/panel/sites/.archives)"
for sub in client proxy fastcgi uwsgi scgi;do mkdir -p "$(prefix "/var/cache/panel-nginx/$sub")";done
if ((NO_SERVICES==0));then
  chown -R www-data:www-data /var/cache/panel-nginx
  # Legacy compiler-owned cache is retained unchanged, never re-owned during
  # upgrade. New runtime/FTP builds use the preflighted Root-managed cache.
  dpkg-query -W -f='${binary:Package}\t${Version}\n' > /var/lib/panel-build-deps/debian-packages.tsv
  # Private children have producer-specific ownership (root jobs, signed
  # results, daemon receipts). Upgrade must not recursively rewrite them.
  chown root:panel /var/lib/panel-executor
  chmod 0750 /var/lib/panel-executor
  chown root:root /var/lib/panel-executor/sftp-jobs /var/lib/panel-executor/sftp-users /srv/panel/sftp
  chmod 0700 /var/lib/panel-executor/sftp-jobs /var/lib/panel-executor/sftp-users
  chown root:root /var/lib/panel-executor/docker-jobs
  chmod 0700 /var/lib/panel-executor/docker-jobs
  chown root:root /etc/panel/compose
  chmod 0700 /etc/panel/compose
  chmod 0755 /srv/panel/sftp
  touch /var/lib/panel-executor/runtime-lifecycle.lock
  chown root:root /var/lib/panel-executor/runtime-lifecycle.lock
  chmod 0600 /var/lib/panel-executor/runtime-lifecycle.lock
  chown -R root:panel-task /var/lib/panel-tasks
  chown -R panel-task:panel-task /var/lib/panel-tasks/work
fi
PREVIOUS="";[[ -L "$CURRENT" ]]&&PREVIOUS="$(readlink "$CURRENT")"
OLD_MARKER="";[[ -f "$MARKER" ]]&&OLD_MARKER="$(cat "$MARKER")"
if [[ "$PREVIOUS" == "$RELEASE_DIR" ]];then
  if ((NO_SERVICES));then echo "panel $PANEL_VERSION is already staged";exit 0;fi
  curl -q --noproxy 127.0.0.1 -fsS --max-time 3 http://127.0.0.1:19100/api/ready >/dev/null || { echo 'same version is installed but unhealthy; use a newer repair release' >&2;exit 1; }
  echo "panel $PANEL_VERSION is already installed and healthy"
  exit 0
fi
ROLLBACK_DB=""
rm -rf "$RELEASE_DIR.tmp"
mkdir -p "$RELEASE_DIR.tmp"
cp -a "$HERE/bin" "$HERE/web" "$HERE/systemd" "$HERE/config" "$HERE/RELEASE" "$HERE/SHA256SUMS" "$HERE/prune-releases.sh" "$HERE/managed-units.py" "$HERE/installer-guard.py" "$HERE/install.sh" "$HERE/verify-release.sh" "$HERE/first-install.py" "$HERE/fresh-install.py" "$HERE/recovery-guard.py" "$HERE/waf-state-directory.py" "$HERE/waf-build-directories.py" "$HERE/prune-releases.py" "$HERE/fresh-ssh-policy.py" "$HERE/native-build-directories.py" "$HERE/backup-directories.py" "$HERE/release-file-modes.py" "$HERE/upgrade-release.py" "$HERE/development-upgrade.py" "$HERE/start-guard-install.py" "$HERE/update-dependencies.py" "$HERE/updater" "$HERE/install-updater.py" "$RELEASE_DIR.tmp/"
for metadata in SOURCE_INPUTS.json BUILD_CHECKS.txt LICENSE THIRD_PARTY_NOTICES.txt update-dependencies.py; do
  [[ ! -f "$HERE/$metadata" ]] || cp -a "$HERE/$metadata" "$RELEASE_DIR.tmp/"
done
"$RELEASE_DIR.tmp/verify-release.sh" "$RELEASE_DIR.tmp"
# Copy/integrity failures must not stop the still healthy previous services.
if ((NO_SERVICES==0))&&[[ -f "$(prefix /var/lib/panel/panel.db)" ]];then
  ROLLBACK_DB="$(prefix "/var/backups/panel/system/pre-update-$PANEL_VERSION.db")"
  sqlite3 "$(prefix /var/lib/panel/panel.db)" ".backup '$ROLLBACK_DB'"
  chmod 0600 "$ROLLBACK_DB"
  systemctl stop panel panel-executor panel-terminal panel-terminal-root || true
fi
rm -rf "$RELEASE_DIR"
mv "$RELEASE_DIR.tmp" "$RELEASE_DIR"
ln -sfn "$RELEASE_DIR" "$CURRENT.new"
mv -Tf "$CURRENT.new" "$CURRENT"
printf 'version=%s\narch=%s\n' "$PANEL_VERSION" "$PANEL_ARCH" > "$MARKER"
if ((NO_SERVICES));then echo "isolated install ready: $CURRENT";exit 0;fi
chown -R panel:panel "$(prefix /var/lib/panel)"
chmod 0750 "$(prefix /var/lib/panel)"
# The WAF compiler has an independent root-managed cache. Do not grant its
# parent to panel-build or reuse the older runtime compiler cache as trust.
mkdir -p "$(prefix /opt/panel/app-modules)" "$(prefix /var/cache/panel-waf-build)" "$(prefix /var/cache/panel-waf-body)"
# Already checked/provisioned before the release symlink changed; never chmod
# or chown an existing foreign state directory during an update.
# Production units use the atomic current release symlink.
for unit in "$HERE/systemd/"*.service "$HERE/systemd/"*.timer "$HERE/systemd/"*.mount;do
  name="$(basename "$unit")"
  sed 's#/opt/panel/bin/#/opt/panel/current/bin/#g;s#/opt/panel/web#/opt/panel/current/web#g;s/development //g' "$unit" > "/etc/systemd/system/$name"
done
if ((FRESH));then
  python3 "$HERE/start-guard-install.py" install "$HERE"
  install -m 0644 "$HERE/config/nginx.conf" /etc/nginx/nginx.conf
  if [[ "$PANEL_PLATFORM" == ubuntu-22.04 ]]; then
    # Jammy's supported distribution Nginx is 1.18, predating
    # ssl_reject_handshake. Unknown SNI must never receive a site's certificate
    # or content: use a dedicated invalid self-signed certificate and close HTTP.
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=default.invalid -addext subjectAltName=DNS:default.invalid -keyout /etc/panel/default-ssl.key -out /etc/panel/default-ssl.crt >/dev/null 2>&1
    chmod 0600 /etc/panel/default-ssl.key
    chmod 0644 /etc/panel/default-ssl.crt
    sed 's#ssl_reject_handshake on;#ssl_certificate /etc/panel/default-ssl.crt; ssl_certificate_key /etc/panel/default-ssl.key; return 444;#g' "$HERE/config/nginx.conf" > /etc/nginx/nginx.conf
  fi
  install -d -m 0755 /etc/systemd/system/nginx.service.d
  sed 's#/opt/panel/bin/#/opt/panel/current/bin/#g' "$HERE/config/nginx-panel.conf" > /etc/systemd/system/nginx.service.d/panel.conf
  chmod 0644 /etc/systemd/system/nginx.service.d/panel.conf
  install -m 0640 -o root -g panel /dev/null /etc/panel/panel-access.conf
  cat > /etc/panel/firewall.nft <<'EOF'
# managed by panel; revision=1; enabled=false
table inet panel {
  chain input {
    type filter hook input priority filter; policy accept;
    iifname "lo" accept comment "panel rescue loopback"
    ct state established,related accept comment "panel established traffic"
    meta l4proto { icmp, ipv6-icmp } accept comment "panel network control"
    tcp dport { 22, 80, 443, 19443 } accept comment "panel fixed access ports"
  }
}
EOF
  chmod 0640 /etc/panel/firewall.nft
fi
enable_program_services(){
  systemctl enable panel-terminal panel-terminal-root panel-executor panel panel-nginx-recovery panel-firewall-recovery panel-firewall
  # An ordinary program upgrade is not permission to enable a deliberately
  # disabled website gateway. First-install provisioning is a separate action.
  if ((FRESH));then systemctl enable nginx;fi
}
restart_release_services(){
  if ((FRESH));then
    systemctl restart panel-terminal panel-terminal-root panel-executor panel nginx
  else
    # Existing Nginx configuration/binary and its master are not replaced by
    # this panel program update. Keep established traffic and service state.
    systemctl restart panel-terminal panel-terminal-root panel-executor panel
  fi
}
restart_previous_services(){
  # Upgrade rollback restores the previous panel pointer/database, not the
  # website gateway. Neither update nor rollback may restart that master.
  systemctl restart panel-terminal panel-terminal-root panel-executor panel
}

sync_fresh_install(){
  # Service readiness only proves that the kernel can read its current cache.
  # Flush the filesystems holding the installed programme, metadata, package
  # state, and startup configuration before reporting first-install success.
  sync -f -- "$RELEASE_DIR" "$MARKER" /etc/panel /etc/nginx /etc/fail2ban /etc/ssh \
    /etc/systemd/system /usr /var/lib/dpkg /var/lib/panel /var/lib/panel-executor \
    /var/lib/fail2ban /var/cache/panel-nginx /var/log/nginx /srv/panel
}
systemctl daemon-reload
FAILED=0
enable_program_services
if systemctl cat docker.service >/dev/null 2>&1; then
  systemctl enable panel-compose-recovery
else
  systemctl disable panel-compose-recovery >/dev/null 2>&1 || true
fi
systemctl enable --now panel-mysql-overwrite-recovery.timer || FAILED=1
install -d -m 0755 /run/panel-nginx
/usr/sbin/nginx -t || FAILED=1
systemctl restart panel-nginx-recovery panel-firewall-recovery panel-firewall || FAILED=1
restart_release_services || FAILED=1
if ((FRESH));then
  systemctl enable --now fail2ban || FAILED=1
  if ((FAILED==0));then
    # The owned policy predates package installation and first daemon start.
    # Verify the exact live readback without reloading or migrating any action.
    /usr/bin/python3 -I -B "$HERE/fresh-ssh-policy.py" activate "$FRESH_SSH_PORTS" || FAILED=1
  fi
fi
for _ in {1..30};do curl -q --noproxy 127.0.0.1 -fsS --max-time 2 http://127.0.0.1:19100/api/ready >/dev/null 2>&1&&break;sleep 1;done
curl -q --noproxy 127.0.0.1 -fsS --max-time 3 http://127.0.0.1:19100/api/ready >/dev/null||FAILED=1
# Compose recovery uses the initialized core database to admit mutations.
# A fresh host with Docker already installed must first start the API and
# finish its migrations. Keep the recovery and health failures fatal; never
# bypass its transaction checks or run it after another startup check failed.
if ((FAILED==0)) && systemctl cat docker.service >/dev/null 2>&1; then
  systemctl restart panel-compose-recovery || FAILED=1
fi
if ((FRESH))&&((FAILED==0));then
  python3 "$HERE/first-install.py" || FAILED=1
fi
if ((FRESH))&&((FAILED==0));then
  sync_fresh_install || FAILED=1
fi
if ((FAILED));then
  systemctl stop panel panel-executor panel-terminal panel-terminal-root || true
  if [[ -n "$PREVIOUS" ]];then ln -sfn "$PREVIOUS" "$CURRENT.new";mv -Tf "$CURRENT.new" "$CURRENT";fi
  if [[ -n "$OLD_MARKER" ]];then printf '%s\n' "$OLD_MARKER" > "$MARKER";else rm -f "$MARKER";fi
  if [[ -n "$ROLLBACK_DB" ]];then rm -f /var/lib/panel/panel.db-wal /var/lib/panel/panel.db-shm;install -m 0600 -o panel -g panel "$ROLLBACK_DB" /var/lib/panel/panel.db;fi
  if [[ -n "$PREVIOUS" ]];then restart_previous_services || true;else rm -f "$CURRENT";systemctl stop panel panel-executor panel-terminal panel-terminal-root nginx || true;fi
  echo 'install/update health check failed; previous release restored' >&2
  exit 1
fi
echo "panel $PANEL_VERSION installed successfully"
if ((FRESH));then
  echo 'First-login details (root only): sudo cat /etc/panel/first-login.json'
  if [[ -t 1 ]];then
    python3 - <<'PY'
import json
from pathlib import Path

record = json.loads(Path('/etc/panel/first-login.json').read_text())
entry = record['entry']
print(f'Local panel: http://127.0.0.1:19100/{entry}/')
print('Remote access: forward 127.0.0.1:19110 to server 127.0.0.1:19100 over SSH, then open')
print(f'  http://127.0.0.1:19110/{entry}/')
print('For direct IP:port access, enable the public HTTP entry in Panel Settings after login.')
PY
    printf 'SSH tunnel command: ssh -p %s -N -L 127.0.0.1:19110:127.0.0.1:19100 SSH_USER@SERVER_IP\n' "${FRESH_SSH_PORTS%%,*}"
  fi
fi
