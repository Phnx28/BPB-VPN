#!/usr/bin/env bash
# Cold-launch smoke test for a staged Flutter bundle. Runs under Xvfb with an
# isolated HOME and XDG tree, so it cannot write the user's settings.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
STAGE=${BPB_STAGE:-$ROOT/build/linux/stage}
APP="$STAGE/usr/lib/bpb/bpb"
ASSETS="$STAGE/usr/lib/bpb/data/bpb"

[[ -x "$APP" ]] || { echo "SKIP: $APP is absent; build the stage first"; exit 3; }
command -v xvfb-run >/dev/null 2>&1 || { echo "SKIP: xvfb-run is not installed"; exit 3; }

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/config" "$WORK/data" "$WORK/cache" "$WORK/run"
chmod 700 "$WORK/run"

set +e
runner=(xvfb-run -a)
if command -v dbus-run-session >/dev/null 2>&1; then
  runner=(dbus-run-session -- xvfb-run -a)
fi
timeout 25s "${runner[@]}" env \
  HOME="$WORK/home" \
  XDG_CONFIG_HOME="$WORK/config" \
  XDG_DATA_HOME="$WORK/data" \
  XDG_CACHE_HOME="$WORK/cache" \
  XDG_RUNTIME_DIR="$WORK/run" \
  GSETTINGS_BACKEND=memory \
  LIBGL_ALWAYS_SOFTWARE=1 \
  BPB_ASSETS="$ASSETS" \
  "$APP"
code=$?
set -e

if [[ $code -eq 124 ]]; then
  echo "PASS: the staged GUI stayed alive for 25s from a cold launch"
  exit 0
fi
echo "FAIL: the staged GUI exited before the timeout with code $code" >&2
exit 1
