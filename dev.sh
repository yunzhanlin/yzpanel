#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/scripts/env.sh"
cd "$PANEL_ROOT"
vm() { limactl shell --workdir=/workspace panel-dev "$@"; }
ready() {
  local attempt
  for attempt in $(seq 1 60); do
    if curl --noproxy '*' --connect-timeout 2 --max-time 2 -fsS \
      http://127.0.0.1:19100/api/ready | grep -q '"status":"ok"'; then
      echo 'Panel host endpoint ready: http://127.0.0.1:19100'
      return 0
    fi
    sleep 1
  done
  echo 'Panel host endpoint was not ready within 60 seconds' >&2
  return 1
}
build() {
  (cd web && npm run build)
  mkdir -p .build
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o .build/panel ./cmd/panel
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o .build/panel-executor ./cmd/executor
}
case "${1:-status}" in
  setup)
    python3 scripts/bootstrap-tools.py
    (cd web && npm ci)
    ;;
  up)
    if [[ -f "$LIMA_HOME/panel-dev/lima.yaml" ]]; then limactl start --tty=false panel-dev; else limactl start --name=panel-dev --tty=false dev/lima.yaml; fi
    build
    vm sudo /bin/bash /workspace/dev/provision-app.sh
    ready
    ;;
  build) build ;;
  deploy) build; vm sudo /bin/bash /workspace/dev/provision-app.sh; ready ;;
  stop) limactl stop panel-dev ;;
  start) limactl start --tty=false panel-dev ;;
  status) limactl list panel-dev; vm systemctl is-active nginx panel-executor panel ;;
  shell) shift; vm "${@:-bash}" ;;
  logs) vm sudo journalctl -u panel -u panel-executor -n 60 --no-pager ;;
  frontend) cd web; npm run dev ;;
  test) go test -race ./...; go vet ./... ;;
  bootstrap-token) vm sudo cat /var/lib/panel/bootstrap-token ;;
  *) echo 'Usage: ./dev.sh {setup|up|build|deploy|start|stop|status|shell|logs|frontend|test|bootstrap-token}' >&2; exit 2 ;;
esac
