#!/usr/bin/env bash
set -euo pipefail
# The caller may use a restrictive root umask. Public executable and web
# directories must remain traversable by the unprivileged panel service.
# Credentials and private state below are created with explicit restrictive modes.
umask 022
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ORIGINAL_ARGS=("$@")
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
python3 "$HERE/waf-state-directory.py" check --root "$TARGET_ROOT"
python3 "$HERE/waf-build-directories.py" check --root "$TARGET_ROOT"
RELEASE_DIR="$(prefix "/opt/panel/releases/$PANEL_VERSION")"
CURRENT="$(prefix /opt/panel/current)"
MARKER="$(prefix /etc/panel-release)"
FRESH=1;[[ -f "$MARKER" ]]&&FRESH=0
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
if ((FRESH==0)) && ((NO_SERVICES==0));then
  [[ -n "$PREVIOUS" && -d "$PREVIOUS" ]] || { echo 'previous installed release missing' >&2;exit 1; }
  "$HERE/verify-release.sh" "$PREVIOUS" --allow-pruned-installers
fi
if ((FRESH)) && { ((NO_SERVICES==0)) || ((PREFLIGHT_ONLY)); };then
  for existing in /etc/nginx/nginx.conf /etc/systemd/system/panel.service /opt/panel/current /var/lib/panel/panel.db /etc/panel/firewall.nft;do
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
if ((PREFLIGHT_ONLY));then
  if ((FRESH==0)) && ((NO_SERVICES==0)) && [[ "$TARGET_ROOT" == / ]];then
    python3 "$HERE/installer-guard.py" update-preflight
  fi
  echo "panel $PANEL_VERSION preflight passed without changes"
  exit 0
fi
# A dedicated kernel session lets recovery distinguish all package descendants
# from a dead installer, even after they are reparented to PID 1.
if ((NO_SERVICES==0)) && ((FRESH==0));then
  INSTALLER_SESSION="$(python3 -c 'import os; print(os.getsid(0))')"
  if [[ "$INSTALLER_SESSION" != "$$" ]];then exec setsid --wait bash "$HERE/install.sh" "${ORIGINAL_ARGS[@]}";fi
  python3 "$HERE/installer-guard.py" prepare-lock
  exec 9<>/opt/panel/releases/.release.lock
  flock -x 9
  python3 "$HERE/recovery-guard.py" --root "$TARGET_ROOT"
fi
# Capture website intent before apt maintainer scripts can start the service.
NGINX_BEFORE=""
NGINX_GUARD_READY=0
if ((NO_SERVICES==0)) && ((FRESH==0));then
  python3 "$HERE/installer-guard.py" recover --inherited-lock
  python3 "$HERE/installer-guard.py" bootstrap --inherited-lock
  NGINX_BEFORE="$(python3 "$HERE/installer-guard.py" begin --inherited-lock --owner "$$" --candidate "$PANEL_VERSION")"
  NGINX_GUARD_READY=1
fi
# The durable helper survives the verifier's temporary extraction directory.
# Later release/database interruption is retained for full transaction recovery.
trap 'if ((NGINX_GUARD_READY));then python3 /opt/panel/installer-recovery/website-guard.py abort --inherited-lock --owner "$$" || exit 1;fi' EXIT
if ((NO_SERVICES==0)); then
  export DEBIAN_FRONTEND=noninteractive
  AIO_PACKAGE=libaio1t64
  JPEG_PACKAGE=libjpeg62-turbo-dev
  [[ "$PANEL_PLATFORM" == debian-12 || "$PANEL_PLATFORM" == ubuntu-22.04 ]] && AIO_PACKAGE=libaio1
  [[ "$ID" == ubuntu ]] && JPEG_PACKAGE=libjpeg-turbo8-dev
  if ((FRESH)); then
    apt-get update
    apt-get install -y --no-install-recommends ca-certificates curl nginx sqlite3 nftables openssh-server fail2ban python3-systemd acl unzip xz-utils build-essential autoconf pkg-config libxml2-dev libsqlite3-dev libssl-dev libcurl4-openssl-dev libonig-dev libzip-dev zlib1g-dev libpng-dev "$JPEG_PACKAGE" libfreetype6-dev libicu-dev libpcre2-dev libapr1-dev libaprutil1-dev libnghttp2-dev bison flex re2c gpg gpg-agent "$AIO_PACKAGE" libnuma1 libncurses6 libtinfo6 libyajl2
  else
    DEPENDENCY_ARGS=();((UPDATES_ONLY==0)) || DEPENDENCY_ARGS+=(--check-only)
    python3 "$HERE/update-dependencies.py" "$PANEL_PLATFORM" "${DEPENDENCY_ARGS[@]}"
  fi
  getent group panel >/dev/null || groupadd --system panel
  id panel >/dev/null 2>&1 || useradd --system --gid panel --home-dir /var/lib/panel --shell /usr/sbin/nologin panel
  id panel-build >/dev/null 2>&1 || useradd --system --home-dir /var/cache/panel-build --shell /usr/sbin/nologin panel-build
  id panel-import >/dev/null 2>&1 || useradd --system --user-group --home-dir /nonexistent --shell /usr/sbin/nologin panel-import
  id panel-task >/dev/null 2>&1 || useradd --system --user-group --home-dir /var/lib/panel-tasks --shell /usr/sbin/nologin panel-task
  id panel-redis >/dev/null 2>&1 || useradd --system --user-group --home-dir /srv/panel/redis --shell /usr/sbin/nologin --comment panel-redis panel-redis
	  id panel-mariadb >/dev/null 2>&1 || useradd --system --user-group --home-dir /srv/panel/mariadb --shell /usr/sbin/nologin --comment panel-mariadb panel-mariadb
fi
install -d -m 0700 "$(prefix /var/lib/panel-updater)"
mkdir -p "$(prefix /var/log/panel-gateway)" "$(prefix /var/cache/panel-gateway)"
mkdir -p "$(dirname "$RELEASE_DIR")" "$(prefix /opt/panel/runtimes)" "$(prefix /opt/panel/php-extensions)" "$(prefix /etc/panel/sites-enabled)" "$(prefix /etc/panel/mysql)" "$(prefix /etc/panel/redis)" "$(prefix /etc/panel/mariadb)" "$(prefix /etc/panel/node)" "$(prefix /etc/panel/compose)" "$(prefix /var/lib/panel)" "$(prefix /var/lib/panel-executor)" "$(prefix /var/lib/panel-executor/admin-scripts)" "$(prefix /var/lib/panel-executor/sftp-jobs)" "$(prefix /var/lib/panel-executor/sftp-users)" "$(prefix /var/lib/panel-executor/docker-jobs)" "$(prefix /var/lib/panel-tasks/jobs)" "$(prefix /var/lib/panel-tasks/work)" "$(prefix /var/lib/panel-build-deps)" "$(prefix /var/backups/panel/system)" "$(prefix /var/backups/panel/mysql)" "$(prefix /var/backups/panel/mariadb)" "$(prefix /var/backups/panel/sites)" "$(prefix /srv/panel/sites)" "$(prefix /srv/panel/mysql)" "$(prefix /srv/panel/redis)" "$(prefix /srv/panel/mariadb)" "$(prefix /srv/panel/sftp)" "$(prefix /var/cache/panel-build)" "$(prefix /var/cache/panel-nginx)" "$(prefix /var/log/apache2)"
chmod 0700 "$(prefix /var/lib/panel-executor/admin-scripts)"
python3 "$HERE/waf-state-directory.py" create --root "$TARGET_ROOT"
python3 "$HERE/waf-build-directories.py" create --root "$TARGET_ROOT"
install -d -m 0750 "$(prefix /etc/panel/security-apps)" "$(prefix /etc/panel/waf)" "$(prefix /etc/panel/waf/http.d)" "$(prefix /etc/panel/waf/server.d)"
python3 "$HERE/installer-guard.py" intrusion-startup-parent --root "$TARGET_ROOT"
command -v flock >/dev/null || { echo 'flock is required for release updates' >&2; exit 1; }
if ((NO_SERVICES)) || ((FRESH));then
  exec 9>"$(prefix /opt/panel/releases/.release.lock)"
  flock -x 9
fi
install -d -m 0700 "$(prefix /etc/panel/sites-archive)" "$(prefix /srv/panel/sites/.archives)"
chmod 0700 "$(prefix /var/backups/panel/system)"
python3 "$HERE/installer-guard.py" private-backup-roots --root "$TARGET_ROOT"
for sub in client proxy fastcgi uwsgi scgi;do mkdir -p "$(prefix "/var/cache/panel-nginx/$sub")";done
if ((NO_SERVICES==0));then
  chown -R www-data:www-data /var/cache/panel-nginx
  # Keep task entries and reviewed downloads under executor control. Only
  # each extracted work/ tree is handed to the unprivileged compiler.
  chown root:root /var/cache/panel-build
  chmod 0755 /var/cache/panel-build
  dpkg-query -W -f='${binary:Package}\t${Version}\n' > /var/lib/panel-build-deps/debian-packages.tsv
  # Root-private transaction artifacts pin ctime as well as inode and digest.
  # Even a no-op recursive chown invalidates those durable identities.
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
OLD_MARKER="";[[ -f "$MARKER" ]]&&OLD_MARKER="$(cat "$MARKER")"
if [[ "$PREVIOUS" == "$RELEASE_DIR" ]];then
  if ((NO_SERVICES));then echo "panel $PANEL_VERSION is already staged";exit 0;fi
  curl -fsS --max-time 3 http://127.0.0.1:19100/api/ready >/dev/null || { echo 'same version is installed but unhealthy; use a newer repair release' >&2;exit 1; }
  echo "panel $PANEL_VERSION is already installed and healthy"
  exit 0
fi
ROLLBACK_DB=""
ROLLBACK_NGINX_UNIT=""
ROLLBACK_GATEWAY_CONFIG=""
ROLLBACK_MANAGED_UNITS=""
GATEWAY_CONFIG=/etc/panel/gateway/nginx.conf
GATEWAY_MODE=/etc/panel/gateway/mode.json
NGINX_UNIT=/etc/systemd/system/nginx.service.d/panel.conf
# A managed unit update must also reach existing installs. Preserve a custom
# override instead of silently replacing it, and retain the original for rollback.
if ((NO_SERVICES==0)) && ((FRESH==0));then
  [[ -n "$PREVIOUS" && -f "$PREVIOUS/config/nginx-panel.conf" && -f "$NGINX_UNIT" && ! -L "$NGINX_UNIT" ]] || { echo 'managed Nginx override missing or linked; inspect before updating' >&2;exit 1; }
  "$HERE/verify-release.sh" "$PREVIOUS" --allow-pruned-installers
  python3 - "$NGINX_UNIT" "$HERE/managed-units.py" <<'PY_UNIT'
import importlib.util,pathlib,sys
spec=importlib.util.spec_from_file_location('managed',sys.argv[2]);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
m.ordinary(pathlib.Path(sys.argv[1]),pathlib.Path('/'))
PY_UNIT
  if ! cmp -s <(sed 's#/opt/panel/bin/#/opt/panel/current/bin/#g' "$PREVIOUS/config/nginx-panel.conf") "$NGINX_UNIT";then
    echo 'custom Nginx override blocks automatic update; merge it with the new managed unit first' >&2
    exit 1
  fi
  ROLLBACK_NGINX_UNIT="/var/backups/panel/system/pre-update-$PANEL_VERSION-nginx-panel.conf"
  if [[ -e "$ROLLBACK_NGINX_UNIT" || -L "$ROLLBACK_NGINX_UNIT" ]];then
    [[ -f "$ROLLBACK_NGINX_UNIT" && ! -L "$ROLLBACK_NGINX_UNIT" ]] && cmp -s "$NGINX_UNIT" "$ROLLBACK_NGINX_UNIT" || { echo 'Nginx unit backup conflict; preserve existing backup' >&2;exit 1; }
  else
    install -m 0600 "$NGINX_UNIT" "$ROLLBACK_NGINX_UNIT"
  fi
fi
if ((NO_SERVICES==0)) && ((FRESH==0)) && [[ -e "$GATEWAY_MODE" || -L "$GATEWAY_MODE" ]];then
  [[ -f "$GATEWAY_MODE" && ! -L "$GATEWAY_MODE" && -f "$GATEWAY_CONFIG" && ! -L "$GATEWAY_CONFIG" && -f "$PREVIOUS/config/nginx-gateway.conf" ]] || { echo 'gateway metadata/configuration is not ordinary; inspect before updating' >&2;exit 1; }
  python3 - "$GATEWAY_MODE" "$GATEWAY_CONFIG" "$HERE/managed-units.py" <<'PY_MODE'
import importlib.util,json,pathlib,sys
spec=importlib.util.spec_from_file_location('managed',sys.argv[3]);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
for name in sys.argv[1:3]:m.ordinary(pathlib.Path(name),pathlib.Path('/'))
assert json.loads(pathlib.Path(sys.argv[1]).read_text())=={'format':1,'mode':'independent'}
PY_MODE
  cmp -s "$PREVIOUS/config/nginx-gateway.conf" "$GATEWAY_CONFIG" || { echo 'custom gateway main configuration blocks automatic update' >&2;exit 1; }
  ROLLBACK_GATEWAY_CONFIG="/var/backups/panel/system/pre-update-$PANEL_VERSION-gateway.conf"
  if [[ -e "$ROLLBACK_GATEWAY_CONFIG" || -L "$ROLLBACK_GATEWAY_CONFIG" ]];then
    [[ -f "$ROLLBACK_GATEWAY_CONFIG" && ! -L "$ROLLBACK_GATEWAY_CONFIG" ]] && cmp -s "$GATEWAY_CONFIG" "$ROLLBACK_GATEWAY_CONFIG" || { echo 'gateway backup conflict; preserve existing backup' >&2;exit 1; }
  else
    install -m 0600 "$GATEWAY_CONFIG" "$ROLLBACK_GATEWAY_CONFIG"
  fi
fi
if ((NO_SERVICES==0)) && ((FRESH==0));then
  ROLLBACK_MANAGED_UNITS="/var/backups/panel/system/pre-update-$PANEL_VERSION-managed-units.json"
  python3 "$HERE/managed-units.py" snapshot "$ROLLBACK_MANAGED_UNITS" --previous "$PREVIOUS" --candidate "$HERE" --nginx-intent "$NGINX_BEFORE"
fi
rm -rf "$RELEASE_DIR.tmp"
mkdir -p "$RELEASE_DIR.tmp"
cp -a "$HERE/bin" "$HERE/web" "$HERE/systemd" "$HERE/config" "$HERE/RELEASE" "$HERE/SHA256SUMS" "$HERE/prune-releases.sh" "$HERE/managed-units.py" "$HERE/installer-guard.py" "$HERE/install.sh" "$HERE/verify-release.sh" "$HERE/first-install.py" "$HERE/fresh-install.py" "$HERE/recovery-guard.py" "$HERE/waf-state-directory.py" "$HERE/waf-build-directories.py" "$RELEASE_DIR.tmp/"
if [[ -d "$HERE/updater" ]];then
  cp -a "$HERE/updater" "$HERE/install-updater.py" "$RELEASE_DIR.tmp/"
  python3 "$HERE/install-updater.py" --root "$TARGET_ROOT"
elif [[ -e "$HERE/install-updater.py" ]];then echo 'partial panel updater payload' >&2;exit 1;fi
for metadata in SOURCE_INPUTS.json BUILD_CHECKS.txt LICENSE THIRD_PARTY_NOTICES.txt update-dependencies.py; do
  [[ ! -f "$HERE/$metadata" ]] || cp -a "$HERE/$metadata" "$RELEASE_DIR.tmp/"
done
"$RELEASE_DIR.tmp/verify-release.sh" "$RELEASE_DIR.tmp"
# Existing installations use the durable update protocol. Shared entries migrate
# only after the forward-recovery commitment, while Core still denies writes.
# The unpublished candidate admits only readiness checks and no workers. A
# published candidate is recovered forward, retaining its current database.
if ((NGINX_GUARD_READY));then
  if [[ -e "$RELEASE_DIR" || -L "$RELEASE_DIR" ]];then
    [[ -d "$RELEASE_DIR" && ! -L "$RELEASE_DIR" ]] || { echo 'candidate release directory is not ordinary' >&2;exit 1; }
    "$RELEASE_DIR/verify-release.sh" "$RELEASE_DIR"
    cmp -s "$RELEASE_DIR/SHA256SUMS" "$RELEASE_DIR.tmp/SHA256SUMS" || { echo 'immutable candidate version conflict' >&2;exit 1; }
    rm -rf "$RELEASE_DIR.tmp"
  else
    mv "$RELEASE_DIR.tmp" "$RELEASE_DIR"
  fi
  python3 /opt/panel/installer-recovery/website-guard.py update-prepare --inherited-lock --owner "$$" --release "$RELEASE_DIR" --units "$ROLLBACK_MANAGED_UNITS"
  python3 /opt/panel/installer-recovery/website-guard.py update-apply --inherited-lock --owner "$$"
  python3 /opt/panel/installer-recovery/website-guard.py update-validate --inherited-lock --owner "$$"
  python3 /opt/panel/installer-recovery/website-guard.py update-publish --inherited-lock --owner "$$"
  python3 /opt/panel/installer-recovery/website-guard.py finish --inherited-lock --owner "$$"
  NGINX_GUARD_READY=0
  echo "panel $PANEL_VERSION installed successfully with durable recovery"
  exit 0
fi
# Copy/integrity failures must not stop the still healthy previous services.
if ((NGINX_GUARD_READY));then python3 "$HERE/installer-guard.py" handoff --inherited-lock --owner "$$";fi
if ((NO_SERVICES==0))&&[[ -f "$(prefix /var/lib/panel/panel.db)" ]];then
  ROLLBACK_DB="$(prefix "/var/backups/panel/system/pre-update-$PANEL_VERSION.db")"
  systemctl stop panel panel-executor panel-terminal panel-terminal-root
  sqlite3 "$(prefix /var/lib/panel/panel.db)" ".backup '$ROLLBACK_DB'"
  chmod 0600 "$ROLLBACK_DB"
fi
rm -rf "$RELEASE_DIR"
mv "$RELEASE_DIR.tmp" "$RELEASE_DIR"
ln -sfn "$RELEASE_DIR" "$CURRENT.new"
mv -Tf "$CURRENT.new" "$CURRENT"
printf 'version=%s\narch=%s\n' "$PANEL_VERSION" "$PANEL_ARCH" > "$MARKER"
if ((NO_SERVICES));then echo "isolated install ready: $CURRENT";exit 0;fi
chown -R panel:panel "$(prefix /var/lib/panel)"
chmod 0750 "$(prefix /var/lib/panel)"
# Production units use the atomic current release symlink.
for unit in "$HERE/systemd/"*.service "$HERE/systemd/"*.timer;do
  name="$(basename "$unit")"
  sed 's#/opt/panel/bin/#/opt/panel/current/bin/#g;s#/opt/panel/web#/opt/panel/current/web#g;s/development //g' "$unit" > "/etc/systemd/system/$name"
done
if ((FRESH));then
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
  # Capture sshd's complete output before parsing it.  With pipefail enabled,
  # exiting awk early can SIGPIPE sshd and abort a fresh install halfway through.
  SSHD_EFFECTIVE_CONFIG="$(/usr/sbin/sshd -T 2>/dev/null)"
  SSH_LISTEN_PORT="$(printf '%s\n' "$SSHD_EFFECTIVE_CONFIG" | python3 -c 'import importlib.util,sys; spec=importlib.util.spec_from_file_location("fresh",sys.argv[1]); module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module); print(module.ssh_listen_ports(sys.stdin.read()))' "$HERE/fresh-install.py")"
  install -d -m 0755 /etc/fail2ban/jail.d
  printf '[sshd]\nbackend = systemd\nbanaction = nftables\nport = %s\n' "$SSH_LISTEN_PORT" > /etc/fail2ban/jail.d/panel-sshd.local
  chmod 0644 /etc/fail2ban/jail.d/panel-sshd.local
fi
install -d -m 0755 /etc/systemd/system/nginx.service.d
sed 's#/opt/panel/bin/#/opt/panel/current/bin/#g' "$HERE/config/nginx-panel.conf" > "$NGINX_UNIT"
chmod 0644 "$NGINX_UNIT"
if [[ -n "$ROLLBACK_GATEWAY_CONFIG" ]];then install -m 0640 "$HERE/config/nginx-gateway.conf" "$GATEWAY_CONFIG";fi
systemctl daemon-reload
FAILED=0
if ((FRESH));then systemctl enable nginx;fi
systemctl enable panel-terminal panel-terminal-root panel-executor panel panel-nginx-recovery panel-firewall-recovery panel-firewall panel-recovery-progress panel-ssh-recovery
if systemctl cat docker.service >/dev/null 2>&1; then
  systemctl enable panel-compose-recovery
else
  systemctl disable panel-compose-recovery >/dev/null 2>&1 || true
fi
systemctl enable --now panel-mysql-overwrite-recovery.timer || FAILED=1
systemctl enable --now panel-security-recovery.timer || FAILED=1
systemctl enable --now panel-ssh-recovery.timer || FAILED=1
install -d -m 0755 /run/panel-nginx
/opt/panel/current/bin/panel-executor --nginx-operation test || FAILED=1
systemctl restart panel-nginx-recovery panel-firewall-recovery panel-firewall || FAILED=1
if systemctl cat docker.service >/dev/null 2>&1; then
  systemctl restart panel-compose-recovery || FAILED=1
fi
systemctl restart panel-terminal panel-terminal-root panel-executor panel || FAILED=1
if ((NGINX_GUARD_READY));then
  if python3 "$HERE/installer-guard.py" finish --inherited-lock --owner "$$";then NGINX_GUARD_READY=0;else FAILED=1;fi
fi
if [[ -n "$ROLLBACK_MANAGED_UNITS" ]];then
  python3 "$HERE/managed-units.py" website "$ROLLBACK_MANAGED_UNITS" || FAILED=1
else
  systemctl restart nginx || FAILED=1
fi
if [[ -n "$ROLLBACK_GATEWAY_CONFIG" ]];then systemctl restart panel-gateway || FAILED=1;fi
if ((FRESH));then systemctl enable --now fail2ban || FAILED=1;fi
for _ in {1..30};do curl -fsS --max-time 2 http://127.0.0.1:19100/api/ready >/dev/null 2>&1&&break;sleep 1;done
curl -fsS --max-time 3 http://127.0.0.1:19100/api/ready >/dev/null||FAILED=1
if ((FRESH))&&((FAILED==0));then
  python3 "$HERE/first-install.py" || FAILED=1
  /opt/panel/current/bin/panel-executor --initialize-panel-access || FAILED=1
fi
if ((FAILED));then
  systemctl stop panel panel-executor panel-terminal panel-terminal-root || true
  if [[ -n "$PREVIOUS" ]];then ln -sfn "$PREVIOUS" "$CURRENT.new";mv -Tf "$CURRENT.new" "$CURRENT";fi
  if [[ -n "$OLD_MARKER" ]];then printf '%s\n' "$OLD_MARKER" > "$MARKER";else rm -f "$MARKER";fi
  if [[ -n "$ROLLBACK_DB" ]];then rm -f /var/lib/panel/panel.db-wal /var/lib/panel/panel.db-shm;install -m 0600 -o panel -g panel "$ROLLBACK_DB" /var/lib/panel/panel.db;fi
  if [[ -n "$ROLLBACK_GATEWAY_CONFIG" ]];then install -m 0640 "$ROLLBACK_GATEWAY_CONFIG" "$GATEWAY_CONFIG";fi
  if [[ -n "$ROLLBACK_NGINX_UNIT" ]];then install -m 0644 "$ROLLBACK_NGINX_UNIT" "$NGINX_UNIT";systemctl daemon-reload;fi
  RECOVERY_FAILED=0
  if [[ -n "$ROLLBACK_MANAGED_UNITS" ]];then
    python3 "$HERE/managed-units.py" restore "$ROLLBACK_MANAGED_UNITS" || RECOVERY_FAILED=1
  elif [[ -n "$PREVIOUS" ]];then
    systemctl restart panel-terminal panel-terminal-root panel-executor panel nginx || RECOVERY_FAILED=1
  else
    rm -f "$CURRENT";systemctl stop panel panel-executor panel-terminal panel-terminal-root nginx || true
  fi
  if [[ -n "$PREVIOUS" ]];then
    for _ in {1..30};do curl -fsS --max-time 2 http://127.0.0.1:19100/api/ready >/dev/null 2>&1&&break;sleep 1;done
    curl -fsS --max-time 3 http://127.0.0.1:19100/api/ready >/dev/null || RECOVERY_FAILED=1
  fi
  if ((RECOVERY_FAILED));then
    echo 'install/update health check failed; recovery remains unverified; retained backups require review' >&2
  else
    echo 'install/update health check failed; previous release and managed services restored' >&2
  fi
  exit 1
fi
# Migration is the final stage after the candidate Core is healthy. Keep its
# matching binary and independent recovery units if this stage needs repair;
# reverting to an older binary that does not understand the journal is unsafe.
systemctl enable panel-gateway-recovery
if ! systemctl start panel-gateway-migrate; then
  echo "panel services prepared, but independent gateway migration requires recovery; candidate retained" >&2
  exit 1
fi
if [[ -n "$ROLLBACK_MANAGED_UNITS" ]];then
  ENABLEMENT_ARGS=()
  [[ -n "$ROLLBACK_GATEWAY_CONFIG" ]] || ENABLEMENT_ARGS+=(--allow-new-gateway)
  python3 "$HERE/managed-units.py" enablement "$ROLLBACK_MANAGED_UNITS" "${ENABLEMENT_ARGS[@]}"
fi
echo "panel $PANEL_VERSION installed successfully"
if ((FRESH));then
  python3 -c 'import importlib.util,sys; spec=importlib.util.spec_from_file_location("panel_login_guidance",sys.argv[1]); module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module); module.print_login_guidance()' "$HERE/first-install.py"
fi
