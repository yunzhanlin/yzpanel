#!/usr/bin/env bash
# Disposable Debian acceptance: make executor readiness lag behind systemd's
# Type=simple start notification and ensure the panel does not sample too early.
set -euo pipefail

DROP_IN=/etc/systemd/system/panel-executor.service.d/panel-readiness-qa.conf
if [[ $EUID -ne 0 || -e "$DROP_IN" ]]; then
  echo 'run as root on an isolated panel VM without an existing QA drop-in' >&2
  exit 2
fi
before="$(sqlite3 /var/lib/panel/panel.db "SELECT count(*) FROM monitor_samples WHERE state='failed';")"
cleanup() {
  rm -f "$DROP_IN"
  systemctl daemon-reload
  systemctl restart panel-executor panel
}
trap cleanup EXIT
mkdir -p "$(dirname "$DROP_IN")"
cat > "$DROP_IN" <<'EOF'
[Service]
ExecStart=
ExecStart=/bin/sh -c 'sleep 3; exec /opt/panel/current/bin/panel-executor'
EOF
systemctl daemon-reload
systemctl stop panel panel-executor
systemctl start panel
systemctl is-active --quiet panel panel-executor
curl -fsS --retry 10 --retry-delay 1 --retry-connrefused --max-time 2 http://127.0.0.1:19100/api/ready >/dev/null
after="$(sqlite3 /var/lib/panel/panel.db "SELECT count(*) FROM monitor_samples WHERE state='failed';")"
if [[ "$before" != "$after" ]]; then
  echo "monitor failure count changed: $before -> $after" >&2
  exit 1
fi
systemctl show panel --property=ExecStartPre --no-pager | grep -q 'status=0'
echo "PASS panel waited for delayed executor; failed monitor samples remained $after"
