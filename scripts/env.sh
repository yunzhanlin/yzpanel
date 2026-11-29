#!/usr/bin/env bash
set -euo pipefail
PANEL_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -z "${PANEL_DEV_HOME:-}" ]];then
  if [[ "$(uname -s)" == Darwin && -d /Volumes/MacSSD/MacData/PanelDev ]];then PANEL_DEV_HOME=/Volumes/MacSSD/MacData/PanelDev;else PANEL_DEV_HOME="$PANEL_ROOT/.local/dev";fi
fi
export PANEL_DEV_HOME
if [[ -x /opt/homebrew/bin/node ]];then export PATH="/opt/homebrew/bin:$PATH";fi
export PATH="$PANEL_DEV_HOME/tools/go/bin:$PANEL_DEV_HOME/tools/lima/bin:$PATH"
# Prefer the exact locally installed toolchain required by the frozen module.
PANEL_REQUIRED_GO="$(awk '$1 == "go" {print $2; exit}' "$PANEL_ROOT/go.mod")"
if [[ "$PANEL_REQUIRED_GO" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && -x "$PANEL_DEV_HOME/tools/go$PANEL_REQUIRED_GO/bin/go" ]];then
  export PATH="$PANEL_DEV_HOME/tools/go$PANEL_REQUIRED_GO/bin:$PATH"
fi
export LIMA_HOME="$PANEL_DEV_HOME/lima"
export GOCACHE="$PANEL_DEV_HOME/cache/go-build"
export GOMODCACHE="$PANEL_DEV_HOME/cache/go-mod"
export GOPATH="$PANEL_DEV_HOME/cache/gopath"
export npm_config_cache="$PANEL_DEV_HOME/cache/npm"
export GOTOOLCHAIN=local
# The project can be built from an external volume even when macOS developer
# tools (and therefore Git's VCS probe) are unavailable on the host.
export GOFLAGS="${GOFLAGS:--buildvcs=false}"
