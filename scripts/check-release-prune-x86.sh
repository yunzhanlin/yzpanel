#!/usr/bin/env bash
set -euo pipefail
ROOT="$(mktemp -d /tmp/panel-prune-check.XXXXXX)"
trap 'rm -rf -- "$ROOT"' EXIT
RELEASES="$ROOT/opt/panel/releases"
mkdir -p "$RELEASES" "$ROOT/outside"
for number in 1 2 3 4 5 6; do
  version="0.1.0-dev.$number"
  mkdir "$RELEASES/$version"
  printf 'release %s\n' "$number" > "$RELEASES/$version/marker"
  touch -d "2026-01-0$number 00:00:00 UTC" "$RELEASES/$version"
done
ln -s "$RELEASES/0.1.0-dev.6" "$ROOT/opt/panel/current"
ln -s "$ROOT/outside" "$RELEASES/0.1.0-dev.0"
mkdir "$RELEASES/not-a-release"
PRUNER=/workspace/packaging/prune-releases.sh
PREVIEW="$(bash "$PRUNER" --root "$ROOT" --keep 2)"
[[ "$PREVIEW" == *'candidates=4'* && "$PREVIEW" == *'mode=preview'* ]] || { echo 'preview count incorrect' >&2; exit 1; }
[[ -d "$RELEASES/0.1.0-dev.1" && -d "$RELEASES/0.1.0-dev.6" ]] || { echo 'preview modified release directories' >&2; exit 1; }
[[ ! -e "$RELEASES/.release.lock" ]] || { echo 'preview created a lock file' >&2; exit 1; }
APPLY="$(bash "$PRUNER" --root "$ROOT" --keep 2 --apply)"
[[ "$APPLY" == *'candidates=4'* && "$APPLY" == *'mode=apply'* ]] || { echo 'apply count incorrect' >&2; exit 1; }
for number in 1 2 3 4; do [[ ! -e "$RELEASES/0.1.0-dev.$number" ]] || { echo "old release $number remains" >&2; exit 1; }; done
[[ -d "$RELEASES/0.1.0-dev.5" && -d "$RELEASES/0.1.0-dev.6" && -L "$RELEASES/0.1.0-dev.0" && -d "$RELEASES/not-a-release" && -d "$ROOT/outside" ]] || { echo 'protected or unrelated path changed' >&2; exit 1; }
ln -sfn "$ROOT/outside" "$ROOT/opt/panel/current"
if bash "$PRUNER" --root "$ROOT" --keep 1 --apply >/dev/null 2>&1; then echo 'outside current target accepted' >&2; exit 1; fi
[[ -d "$RELEASES/0.1.0-dev.5" && -d "$ROOT/outside" ]] || { echo 'invalid current target caused deletion' >&2; exit 1; }
for number in 7 8; do
  mkdir "$RELEASES/0.1.0-dev.$number"
  touch -d "2026-01-0$number 00:00:00 UTC" "$RELEASES/0.1.0-dev.$number"
done
ln -sfn "$RELEASES/0.1.0-dev.5" "$ROOT/opt/panel/current"
ROLLBACK="$(bash "$PRUNER" --root "$ROOT" --keep 1 --apply)"
[[ "$ROLLBACK" == *'candidates=2'* && -d "$RELEASES/0.1.0-dev.5" && -d "$RELEASES/0.1.0-dev.8" && ! -e "$RELEASES/0.1.0-dev.6" && ! -e "$RELEASES/0.1.0-dev.7" ]] || { echo 'current rollback release was not protected' >&2; exit 1; }
echo '{"ok":true,"dryRun":true,"deleted":6,"currentProtected":true,"rolledBackCurrentProtected":true,"symlinkProtected":true,"outsideCurrentRejected":true}'
