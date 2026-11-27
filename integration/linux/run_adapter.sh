#!/usr/bin/env bash
# Runs integration/linux/adapter_test.dart against a real bpb-session.
# The test needs Dart; use the host SDK (PATH, BPB_FLUTTER, or .flutter) when
# present, otherwise the local flutter image. Nothing is installed on the host.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
HERE="$ROOT/integration/linux"
WORK="$HERE/.work/adapter"
ASSETS="${BPB_ASSETS:-$ROOT/build/linux/assets}"
TMPBASE=$(mktemp -d /var/tmp/bpb-adapter.XXXXXX 2>/dev/null || mktemp -d "${TMPDIR:-/tmp}/bpb-adapter.XXXXXX")
trap 'rm -rf "$TMPBASE"' EXIT
export GOTMPDIR="${GOTMPDIR:-$TMPBASE/gotmp}"
export TMPDIR="${TMPDIR:-$TMPBASE/tmp}"
mkdir -p "$WORK/bin" "$GOTMPDIR" "$TMPDIR"
rm -f "$WORK/bin/bpb-session"

if [[ ! -d "$ASSETS" ]]; then
  echo "SKIP: assets directory $ASSETS is absent"
  exit 3
fi

SDK_CONSTRAINT=$(sed -n 's/^  *sdk: *\([^ #]*\).*/\1/p' "$ROOT/pubspec.yaml" | head -n 1)
LANG_VER=$(printf '%s' "$SDK_CONSTRAINT" | grep -oE '[0-9]+\.[0-9]+' | head -n 1)
if [[ -z "$SDK_CONSTRAINT" || -z "$LANG_VER" ]]; then
  echo "FAIL: cannot read environment.sdk from $ROOT/pubspec.yaml" >&2
  exit 1
fi

echo "Building bpb-session for the adapter test"
(cd "$ROOT/core" && CGO_ENABLED=0 GOTOOLCHAIN="${GOTOOLCHAIN:-go1.27.0}" go build \
  -trimpath -buildvcs=false -ldflags "-s -w -buildid= -checklinkname=0" \
  -o "$WORK/bin/bpb-session" ./cmd/bpb-session)

DART=""
if [[ -n "${BPB_FLUTTER:-}" && -x "$BPB_FLUTTER/bin/dart" ]]; then
  DART="$BPB_FLUTTER/bin/dart"
elif [[ -x "$ROOT/.flutter/bin/dart" ]]; then
  DART="$ROOT/.flutter/bin/dart"
elif command -v dart >/dev/null 2>&1; then
  DART=$(command -v dart)
fi

if [[ -n "$DART" && $(id -u) -ne 0 ]]; then
  mkdir -p "$WORK/run" "$WORK/data" \
    "$TMPBASE/src/integration/linux" "$TMPBASE/src/lib/services/desktop" "$TMPBASE/src/.dart_tool"
  chmod 700 "$WORK/run"
  cp "$HERE/adapter_test.dart" "$TMPBASE/src/integration/linux/"
  cp "$ROOT/lib/services/desktop/linux_session.dart" \
     "$ROOT/lib/services/desktop/session_channel.dart" \
     "$TMPBASE/src/lib/services/desktop/"
  printf 'name: bpb\nenvironment:\n  sdk: "%s"\n' "$SDK_CONSTRAINT" >"$TMPBASE/src/pubspec.yaml"
  printf '{"configVersion":2,"packages":[{"name":"bpb","rootUri":"../","packageUri":"lib/","languageVersion":"%s"}]}\n' \
    "$LANG_VER" >"$TMPBASE/src/.dart_tool/package_config.json"
  XDG_RUNTIME_DIR="$WORK/run" \
  BPB_SESSION="$WORK/bin/bpb-session" \
  BPB_ASSETS="$ASSETS" \
  BPB_WORK="$WORK/data" \
    "$DART" run "$TMPBASE/src/integration/linux/adapter_test.dart"
  exit 0
fi

if ! command -v podman >/dev/null 2>&1; then
  echo "SKIP: dart is not installed and podman is unavailable"
  exit 3
fi
IMAGE=ghcr.io/cirruslabs/flutter:stable
if ! podman image exists "$IMAGE"; then
  echo "SKIP: dart is not installed and $IMAGE is not local; pull it or install Dart"
  exit 3
fi

podman run --rm --security-opt label=disable --tmpfs /tmp:rw,size=256m \
  -v "$ROOT":/src:ro -v "$WORK":/work:ro -v "$ASSETS":/assets:ro \
  -e "SDK_CONSTRAINT=$SDK_CONSTRAINT" -e "LANG_VER=$LANG_VER" \
  "$IMAGE" bash -lc '
    set -e
    mkdir -p /tmp/home /tmp/xdg /tmp/pub /tmp/work \
      /tmp/src/integration/linux /tmp/src/lib/services/desktop /tmp/src/.dart_tool
    chmod 700 /tmp/xdg
    cp /src/integration/linux/adapter_test.dart /tmp/src/integration/linux/
    cp /src/lib/services/desktop/linux_session.dart \
       /src/lib/services/desktop/session_channel.dart \
       /tmp/src/lib/services/desktop/
    printf "name: bpb\nenvironment:\n  sdk: \"%s\"\n" "$SDK_CONSTRAINT" >/tmp/src/pubspec.yaml
    printf "{\"configVersion\":2,\"packages\":[{\"name\":\"bpb\",\"rootUri\":\"../\",\"packageUri\":\"lib/\",\"languageVersion\":\"%s\"}]}\n" \
      "$LANG_VER" >/tmp/src/.dart_tool/package_config.json
    chmod -R a+rX /tmp/src
    unshare --user --map-user=1000 --setuid 1000 -- \
      env HOME=/tmp/home XDG_RUNTIME_DIR=/tmp/xdg PUB_CACHE=/tmp/pub \
      BPB_SESSION=/work/bin/bpb-session \
      BPB_ASSETS=/assets \
      BPB_WORK=/tmp/work \
      dart run /tmp/src/integration/linux/adapter_test.dart
  '
