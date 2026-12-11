#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${1:-}"
ARCH="${2:-}"
APP_CHANNEL="${3:-stable}"
if (( $# > 3 )) || [[ "$APP_CHANNEL" != stable && "$APP_CHANNEL" != candidate ]]; then echo 'application channel must be stable or candidate; no URL/key override is accepted' >&2; exit 2; fi
if [[ "$APP_CHANNEL" == candidate && "$VERSION" != *candidate* ]]; then echo 'candidate application channel requires a clearly labelled candidate programme version' >&2; exit 2; fi
if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][a-z0-9]+)*$ ]]; then echo 'usage: build-release.sh VERSION amd64|arm64' >&2; exit 2; fi
if [[ "$ARCH" != amd64 && "$ARCH" != arm64 ]]; then echo 'architecture must be amd64 or arm64' >&2; exit 2; fi
source "$ROOT/scripts/env.sh"
NODE_BIN="$(command -v node)"
NPM_BIN="$(command -v npm)"
OUT="$ROOT/.local/releases"
NAME="panel-${VERSION}-linux-${ARCH}"
mkdir -p "$OUT"
for suffix in '' .sha256 .manifest .sig; do
  [[ ! -e "$OUT/$NAME.tar.gz$suffix" ]] || { echo 'release already exists; choose a new version' >&2; exit 1; }
done
[[ ! -e "$OUT/$NAME.executor-tests" && ! -e "$OUT/$NAME.executor-tests.sha256" ]] || { echo 'release test artifact already exists; choose a new version' >&2; exit 1; }
[[ ! -e "$OUT/$NAME.upgradeguard-tests" && ! -e "$OUT/$NAME.upgradeguard-tests.sha256" ]] || { echo "release upgradeguard test artifact already exists; choose a new version" >&2; exit 1; }
[[ ! -e "$OUT/$NAME.upgraderead-tests" && ! -e "$OUT/$NAME.upgraderead-tests.sha256" ]] || { echo "release upgraderead test artifact already exists; choose a new version" >&2; exit 1; }
[[ ! -e "$OUT/$NAME.diskjob-tests" && ! -e "$OUT/$NAME.diskjob-tests.sha256" ]] || { echo "release diskjob test artifact already exists; choose a new version" >&2; exit 1; }
LOCK="$OUT/.build-$NAME.lock"
mkdir "$LOCK" 2>/dev/null || { echo 'this release is already building; do not replace its stage' >&2; exit 1; }
STAGE=''
cleanup() {
  local result=$?
  # Finder may create .DS_Store while the private snapshot is being removed.
  # Retry only our own stage; never mask a compile/check failure with cleanup.
  if [[ -n "$STAGE" ]]; then
    python3 - "$STAGE" <<'PY_CLEANUP'
import pathlib, shutil, sys, time
stage = pathlib.Path(sys.argv[1])
for attempt in range(3):
    try:
        shutil.rmtree(stage)
        break
    except FileNotFoundError:
        break
    except OSError:
        if attempt == 2:
            print(f"warning: private build stage retained for cleanup: {stage}", file=sys.stderr)
        else:
            time.sleep(0.1)
PY_CLEANUP
  fi
  rmdir "$LOCK" 2>/dev/null || true
  return "$result"
}
trap cleanup EXIT
STAGE="$(mktemp -d "$OUT/.stage-$NAME.XXXXXX")"
BUILD_ROOT="$STAGE/.source"
python3 "$ROOT/packaging/freeze-source.py" "$ROOT" "$BUILD_ROOT"
PROGRAMME_INPUTS_SHA="$(python3 -I -B - "$BUILD_ROOT/SOURCE_INPUTS.json" <<'PY_PROGRAMME_INPUTS'
import json, pathlib, re, sys
value = json.loads(pathlib.Path(sys.argv[1]).read_bytes())
digest = value['inputs_sha256']
if value['format'] != 1 or not isinstance(digest, str) or not re.fullmatch('[a-f0-9]{64}', digest) or digest == '0' * 64:
    raise ValueError('invalid independently frozen programme cohort')
print(digest)
PY_PROGRAMME_INPUTS
)"
PANEL_LDFLAGS="-s -w -X=local/panel/internal/appcatalog.officialCatalogChannel=$APP_CHANNEL"
TELEMETRY_REPORT_URL="https://yzpanel-telemetry.2947003280.workers.dev/api/v1/report"
PANEL_RELEASE_LDFLAGS="$PANEL_LDFLAGS -X=local/panel/internal/telemetry.ReleaseVersion=v$VERSION"
PANEL_RELEASE_LDFLAGS+=" -X=local/panel/internal/telemetry.ReleaseEndpoint=$TELEMETRY_REPORT_URL"
EXECUTOR_LDFLAGS="$PANEL_LDFLAGS -X=local/panel/internal/executor.loadBalanceStreamCompiledProgrammeInputsSHA256=$PROGRAMME_INPUTS_SHA"
mkdir -p "$STAGE/$NAME/bin" "$STAGE/$NAME/web" "$STAGE/$NAME/systemd" "$STAGE/$NAME/config"
(cd "$BUILD_ROOT" && go version && "$NODE_BIN" --version && go test ./... -timeout=30m && go vet ./...) 2>&1 | tee "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" scripts/test-software-routing.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-waf-capabilities.mjs scripts/test-waf-app-upgrade.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" scripts/test-analytics-tracker.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" scripts/test-database-storage.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" scripts/test-database-read-state.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-database-service-state.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-monitor-history.mjs scripts/test-monitor-current.mjs scripts/test-monitor-process-network.mjs scripts/test-monitor-refresh.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-server-summary.mjs scripts/test-security-policy-editor.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-site-address.mjs scripts/test-site-traffic-chart.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-website-workspace.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-website-save.mjs scripts/test-website-acme.mjs scripts/test-website-controls.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-app-refresh.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --experimental-strip-types --test scripts/test-site-diagnosis-file-scan.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-build-log-reader.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-host-reboot.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-terminal-geometry.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-notification-settings.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-schedule-activity.mjs scripts/test-schedule-statistics.mjs scripts/test-schedule-cadence.mjs scripts/test-schedule-timing.mjs scripts/test-schedule-history.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-recovery-precheck.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-runtime-install-request.mjs scripts/test-site-create-request.mjs scripts/test-database-create-request.mjs scripts/test-acme-order-request.mjs scripts/test-schedule-run-request.mjs scripts/test-file-upload-receipt.mjs scripts/test-file-delivery-receipt.mjs scripts/test-file-trash-receipt.mjs scripts/test-database-backup-batch.mjs scripts/test-recovery-import-upload.mjs scripts/test-registry-security-request.mjs scripts/test-recovery-export-request.mjs scripts/test-recovery-progress-links.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" scripts/test-json-response.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-integrated-shared-api.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-integrated-baseline.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
printf 'Official app catalogue channel: %s (same compiled publisher key; no runtime override)\n' "$APP_CHANNEL" | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && python3 -m unittest discover -s packaging -p 'test_*.py' -v) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" scripts/test-store-search.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-mobile-navigation.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-php-security.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-runtime-build-pressure.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-store-updates.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-runtime-package-labels.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-frontend-release.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-analytics-session.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-analytics-performance.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-integrity-kernel-workspace.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-enterprise-kernel-workspace.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-redis-scope.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-redis-credentials.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-redis-aof-replay.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-analytics-latency.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-analytics-geography.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-statistics-history.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-panel-health-context.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" scripts/test-analytics-html-filter.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-analytics-html-state.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" scripts/test-menu-permissions.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-network-ids-operations.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-registry-request-identity.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-pm2-projects.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-memcached-update-identity.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-memcached-unix-workspace.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-job-presentation.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-file-manager-scope.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-registry-freshness.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-remote-sync.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-remote-sync-plans.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-remote-sync-backups.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-remote-backup-archive.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-remote-independent-backup.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-remote-unpublished-copy.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-waf-rotation-refresh.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-waf-body-inventory.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-waf-apply-task.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-waf-configuration-version.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-waf-apply-recovery.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-waf-country-identity.mjs scripts/test-waf-country-policy.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-intrusion-workspace.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-task-manager.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-disk-usage.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-host-disk.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-disk-scan-lifecycle.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-user-management-receipt.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --experimental-strip-types --test scripts/test-pm2-configuration-receipt.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-platform-management-receipt.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-platform-health-view.mjs scripts/test-platform-health-lifecycle.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-platform-maintenance-secrets.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-module-state.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-module-version-scope.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-docker-site-binding.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-docker-scope.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-docker-create-requests.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-browser-sha256.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-module-report-provenance.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-nfs-report-scope.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-mobile-delivery-links.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-mobile-web.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-native-queue-unit-snapshot.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-outbound-source-view.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-outbound-workspace.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-software-state.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-waf-sites.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-waf-health-version.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-waf-config-backups.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-load-balance-routing.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-load-balance-stream.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-load-balance-alerts.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-load-balance-transactions.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-load-balance-report-export.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-apache-waf-transactions.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-apache-body-build.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-apache-runtime.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-apache-body-policy.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-apache-cc.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-apache-cc-archives.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-apache-body-report.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-apache-numeric-logs.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-deferred-workspace.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-web-entry-budget.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --experimental-strip-types --test scripts/test-runtime-selection.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-runtime-memory-wait.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-load-balance-stream-account-entry.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go test -c -ldflags="$EXECUTOR_LDFLAGS" -o "$STAGE/executor-tests" ./internal/executor)
(cd "$BUILD_ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go test -c -ldflags="-s -w" -o "$STAGE/upgradeguard-tests" ./internal/upgradeguard)
(cd "$BUILD_ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go test -c -ldflags="-s -w" -o "$STAGE/upgraderead-tests" ./internal/upgraderead)
(cd "$BUILD_ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go test -c -ldflags="-s -w" -o "$STAGE/diskjob-tests" ./internal/diskjob)
printf 'Linux executor tests compiled from frozen inputs; execute separately on the target OS.\n' >> "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts -p test_panel_client.py -v) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts -p test_p0_soak_start.py -v) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s scripts -p test_p0_soak.py -v) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s packaging -p test_managed_units.py -v) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s packaging -p test_update_dependencies.py -v) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s packaging -p test_installer_guard.py -v) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s packaging -p test_verify_release.py -v) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s packaging -p test_signed_release.py -v) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s packaging -p test_online_install.py -v) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s packaging -p test_github_update.py -v) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s packaging -p test_installer_update.py -v) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s packaging -p test_first_install.py -v) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s packaging -p test_fresh_install.py -v) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s packaging -p test_recovery_guard.py -v) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s packaging -p test_waf_state_directory.py -v) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s packaging -p test_waf_build_directories.py -v) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s packaging -p test_waf_engine_budget.py -v) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-registry-availability.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && "$NODE_BIN" --test scripts/test-waf-engine-targets.mjs scripts/test-ssh-change-flow.mjs) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s packaging -p test_control_maintenance.py -v) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s packaging -p test_ssh_recovery_units.py -v) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT/web" && VITE_PANEL_VERSION="$VERSION" "$NPM_BIN" run build) 2>&1 | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
(cd "$BUILD_ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -buildvcs=false -ldflags="$PANEL_RELEASE_LDFLAGS" -o "$STAGE/$NAME/bin/panel" ./cmd/panel)
(cd "$BUILD_ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -buildvcs=false -ldflags="$EXECUTOR_LDFLAGS" -o "$STAGE/$NAME/bin/panel-executor" ./cmd/executor)
(cd "$BUILD_ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH="$ARCH" go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$STAGE/$NAME/bin/panel-start-guard" ./cmd/startguard)
cp -R "$BUILD_ROOT/web/dist/." "$STAGE/$NAME/web/"
mkdir -p "$STAGE/$NAME/updater"
cp "$BUILD_ROOT/packaging/github-update.py" "$BUILD_ROOT/packaging/signed-release.py" "$BUILD_ROOT/packaging/release-signing.pub" "$STAGE/$NAME/updater/"
chmod 0755 "$STAGE/$NAME/updater/github-update.py"
cp "$BUILD_ROOT/packaging/install-updater.py" "$STAGE/$NAME/"
cp "$BUILD_ROOT/SOURCE_INPUTS.json" "$STAGE/$NAME/"
find "$STAGE/$NAME/web/assets" -type f \( -name '*.js' -o -name '*.css' \) -print0 | while IFS= read -r -d '' asset; do
  gzip -9 -n -c "$asset" > "$asset.gz"
done
cp "$BUILD_ROOT/dev/"*.service "$BUILD_ROOT/dev/"*.timer "$BUILD_ROOT/dev/"*.mount "$STAGE/$NAME/systemd/"
rm -f "$STAGE/$NAME/systemd/panel-pebble"*
cp "$BUILD_ROOT/dev/nginx.conf" "$BUILD_ROOT/dev/nginx-panel.conf" "$BUILD_ROOT/dev/mysql-restore-worker-namespace.conf" "$STAGE/$NAME/config/"
cp "$BUILD_ROOT/packaging/THIRD_PARTY_NOTICES.txt" "$STAGE/$NAME/"
cp "$BUILD_ROOT/packaging/public-LICENSE.txt" "$STAGE/$NAME/LICENSE"
cp "$BUILD_ROOT/internal/executor/panel_gateway.conf" "$STAGE/$NAME/config/nginx-gateway.conf"
cp "$BUILD_ROOT/packaging/install.sh" "$BUILD_ROOT/packaging/managed-units.py" "$BUILD_ROOT/packaging/installer-guard.py" "$BUILD_ROOT/packaging/verify-release.sh" "$BUILD_ROOT/packaging/prune-releases.sh" "$BUILD_ROOT/packaging/first-install.py" "$BUILD_ROOT/packaging/fresh-install.py" "$BUILD_ROOT/packaging/recovery-guard.py" "$BUILD_ROOT/packaging/waf-state-directory.py" "$BUILD_ROOT/packaging/waf-build-directories.py" "$BUILD_ROOT/packaging/update-dependencies.py" "$BUILD_ROOT/packaging/prune-releases.py" "$BUILD_ROOT/packaging/fresh-ssh-policy.py" "$BUILD_ROOT/packaging/native-build-directories.py" "$BUILD_ROOT/packaging/backup-directories.py" "$BUILD_ROOT/packaging/release-file-modes.py" "$BUILD_ROOT/packaging/upgrade-release.py" "$BUILD_ROOT/packaging/development-upgrade.py" "$BUILD_ROOT/packaging/start-guard-install.py" "$BUILD_ROOT/packaging/install-updater.py" "$STAGE/$NAME/"
# Every literal Python helper used by the packaged installer must be present.
# Validate the actual assembled tree before checksumming/signing, so a new
# source helper cannot silently be omitted from the delivery.
python3 -I -B - "$STAGE/$NAME" <<'PY_CHECK_INSTALLER_HELPERS' | tee -a "$STAGE/$NAME/BUILD_CHECKS.txt"
import pathlib, re, stat, sys
root = pathlib.Path(sys.argv[1])
source = (root / 'install.sh').read_text()
helpers = set(re.findall(r'\$HERE/([a-z0-9][a-z0-9._-]*\.py)', source))
if not 1 <= len(helpers) <= 64:
    raise ValueError('invalid installer helper dependency set')
copy = next(line for line in source.splitlines() if line.startswith('cp -a "$HERE/bin"'))
staged_helpers = set(re.findall(r'\$HERE/([a-z0-9][a-z0-9._-]*\.py)', copy))
if not helpers <= staged_helpers:
    raise ValueError('installer does not stage required helper: ' + ','.join(sorted(helpers - staged_helpers)))
for name in sorted(helpers):
    value = (root / name).lstat()
    if not stat.S_ISREG(value.st_mode) or value.st_nlink != 1:
        raise ValueError('missing or linked packaged installer helper: ' + name)
print('packaged installer helpers verified: ' + str(len(helpers)))
PY_CHECK_INSTALLER_HELPERS
cat > "$STAGE/$NAME/RELEASE" <<EOF
PANEL_FORMAT=1
PANEL_VERSION=$VERSION
PANEL_OS=linux
PANEL_ARCH=$ARCH
EOF
# Keep the enclosing build/source stage private, but publish explicit runtime
# modes. cp preserves source modes and mkdir inherits the caller's umask;
# neither is a valid permissions contract for unprivileged panel services.
find "$STAGE/$NAME" -type d -exec chmod 0755 {} +
find "$STAGE/$NAME" -type f -exec chmod 0644 {} +
chmod 0755 "$STAGE/$NAME/install.sh" "$STAGE/$NAME/verify-release.sh" "$STAGE/$NAME/prune-releases.sh" "$STAGE/$NAME/bin/"*
(command -v xattr >/dev/null && xattr -cr "$STAGE/$NAME") || true
(
  cd "$STAGE/$NAME"
  { find bin web systemd config -type f -print0; find updater -type f -print0; printf '%s\0' RELEASE SOURCE_INPUTS.json BUILD_CHECKS.txt LICENSE THIRD_PARTY_NOTICES.txt install-updater.py install.sh managed-units.py installer-guard.py verify-release.sh prune-releases.sh prune-releases.py first-install.py fresh-install.py recovery-guard.py waf-state-directory.py waf-build-directories.py update-dependencies.py fresh-ssh-policy.py native-build-directories.py backup-directories.py release-file-modes.py upgrade-release.py development-upgrade.py start-guard-install.py; } | LC_ALL=C sort -z | xargs -0 shasum -a 256 > SHA256SUMS
)
chmod 0644 "$STAGE/$NAME/SHA256SUMS"
"$STAGE/$NAME/verify-release.sh" "$STAGE/$NAME"
COPYFILE_DISABLE=1 tar --no-xattrs -C "$STAGE" -czf "$STAGE/$NAME.tar.gz" "$NAME"
# Exclusive hard links publish on this filesystem without ever overwriting a release.
printf '%s  %s\n' "$(shasum -a 256 "$STAGE/$NAME.tar.gz" | cut -d ' ' -f 1)" "$NAME.tar.gz" > "$STAGE/archive.sha256"
ln "$STAGE/$NAME.tar.gz" "$OUT/$NAME.tar.gz"
ln "$STAGE/archive.sha256" "$OUT/$NAME.tar.gz.sha256"
ln "$STAGE/executor-tests" "$OUT/$NAME.executor-tests"
printf '%s  %s\n' "$(shasum -a 256 "$STAGE/executor-tests" | cut -d ' ' -f 1)" "$NAME.executor-tests" > "$STAGE/executor-tests.sha256"
ln "$STAGE/executor-tests.sha256" "$OUT/$NAME.executor-tests.sha256"
ln "$STAGE/upgradeguard-tests" "$OUT/$NAME.upgradeguard-tests"
printf '%s  %s\n' "$(shasum -a 256 "$STAGE/upgradeguard-tests" | cut -d ' ' -f 1)" "$NAME.upgradeguard-tests" > "$STAGE/upgradeguard-tests.sha256"
ln "$STAGE/upgradeguard-tests.sha256" "$OUT/$NAME.upgradeguard-tests.sha256"
ln "$STAGE/upgraderead-tests" "$OUT/$NAME.upgraderead-tests"
printf '%s  %s\n' "$(shasum -a 256 "$STAGE/upgraderead-tests" | cut -d ' ' -f 1)" "$NAME.upgraderead-tests" > "$STAGE/upgraderead-tests.sha256"
ln "$STAGE/upgraderead-tests.sha256" "$OUT/$NAME.upgraderead-tests.sha256"
ln "$STAGE/diskjob-tests" "$OUT/$NAME.diskjob-tests"
printf '%s  %s\n' "$(shasum -a 256 "$STAGE/diskjob-tests" | cut -d ' ' -f 1)" "$NAME.diskjob-tests" > "$STAGE/diskjob-tests.sha256"
ln "$STAGE/diskjob-tests.sha256" "$OUT/$NAME.diskjob-tests.sha256"
echo "$OUT/$NAME.tar.gz"
