#!/usr/bin/env bash
# Builds the Linux desktop app and stages a package tree:
#
#   build/linux/x64/release/bundle  Flutter's own output
#   build/linux/assets              runtime assets for bpb-session
#   build/linux/stage               files the RPM/DEB packages install
#
# Usage: scripts/build_linux.sh [--debug] [--skip-assets]
#
# Requires the pinned Flutter SDK (FLUTTER env or flutter on PATH), Go and npm.
# The network core comes from core/cmd/bpb-session and the privileged helper from
# linux/network/cmd/bpb-net. Both are built from source; no binary overrides.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD

FLUTTER="${FLUTTER:-flutter}"
if [[ "$FLUTTER" == flutter && -x .flutter/bin/flutter ]]; then
  FLUTTER=$ROOT/.flutter/bin/flutter
fi
BUILD=build/linux
ASSETS="$BUILD/assets"
STAGE="$BUILD/stage"
BIN="$BUILD/bin"
MODE=release
SKIP_ASSETS=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --debug) MODE=debug; shift ;;
    --skip-assets) SKIP_ASSETS=1; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

VERSION=$(sed -n 's/^version: *\([^+ ]*\).*/\1/p' pubspec.yaml)
[[ -n "$VERSION" ]] || { echo "No version in pubspec.yaml" >&2; exit 1; }

for tool in clang cmake ninja pkg-config patchelf; do
  command -v "$tool" >/dev/null || {
    echo "Missing build tool: $tool. See docs/linux.md prerequisites." >&2
    echo "Install clang, cmake, ninja-build, pkg-config and patchelf." >&2
    exit 1
  }
done

is_elf() {
  [[ -f "$1" && "$(od -An -tx1 -N4 "$1" | tr -d ' \n')" == "7f454c46" ]]
}

if [[ ! -s assets/tor/bridges.json ]]; then
  echo "Fetching Tor bridges for the setup wizard"
  bash scripts/fetch_tor_bridges.sh
fi

if [[ $SKIP_ASSETS -eq 0 ]]; then
  bash scripts/prepare_linux_assets.sh --out "$ASSETS"
fi

"$FLUTTER" pub get --enforce-lockfile
"$FLUTTER" build linux --"$MODE" --no-pub --dart-define=BPB_VERSION="$VERSION"
BUNDLE="$BUILD/x64/$MODE/bundle"
for file in bpb lib/libflutter_linux_gtk.so data/flutter_assets/AssetManifest.bin; do
  [[ -e "$BUNDLE/$file" ]] || { echo "Flutter did not produce $BUNDLE/$file" >&2; exit 1; }
done
is_elf "$BUNDLE/bpb" || { echo "$BUNDLE/bpb is not an ELF executable" >&2; exit 1; }
if [[ "$MODE" == release ]]; then
  [[ -s "$BUNDLE/lib/libapp.so" ]] ||
    { echo "Flutter did not produce the AOT library" >&2; exit 1; }
else
  [[ -s "$BUNDLE/data/flutter_assets/kernel_blob.bin" ]] ||
    { echo "Flutter did not produce the debug kernel" >&2; exit 1; }
fi

mkdir -p "$BIN"
echo "Building bpb-net (linux/network)"
(cd linux/network && CGO_ENABLED=0 GOTOOLCHAIN="${GOTOOLCHAIN:-auto}" go build \
  -trimpath -buildvcs=false -ldflags "-s -w -buildid=" -o "$ROOT/$BIN/bpb-net" ./cmd/bpb-net)
echo "Building bpb-session (core)"
(cd core && CGO_ENABLED=0 GOTOOLCHAIN="${GOTOOLCHAIN:-auto}" go build \
  -trimpath -buildvcs=false -ldflags "-s -w -buildid= -checklinkname=0" \
  -o "$ROOT/$BIN/bpb-session" ./cmd/bpb-session)

for binary in bpb-net bpb-session; do
  is_elf "$BIN/$binary" || { echo "$BIN/$binary is not an ELF executable" >&2; exit 1; }
done
if cmp -s "$BIN/bpb-net" "$BIN/bpb-session"; then
  echo "bpb-net and bpb-session are the same file" >&2
  exit 1
fi

# A package tree, root-owned when installed. The app finds bpb-session as a sibling and
# bpb-session finds its runtime files under <bundle>/data/bpb.
rm -rf "$STAGE"
install -d "$STAGE/usr/lib/bpb" "$STAGE/usr/libexec"
cp -a "$BUNDLE/." "$STAGE/usr/lib/bpb/"
# jni is Android-only. A build host with a JDK otherwise ships an unused
# libdartjni.so and an unsatisfiable libjvm.so dependency in the RPM.
rm -f "$STAGE/usr/lib/bpb/lib/libdartjni.so"
# Flutter links plugins with a RUNPATH to the builder's ephemeral directory. It is
# useless after packaging and rpmbuild rejects build paths in shipped libraries.
for lib in "$STAGE/usr/lib/bpb/lib/"*.so; do
  [[ -e "$lib" ]] || continue
  case "$(patchelf --print-rpath "$lib")" in
    *"$ROOT"*) patchelf --remove-rpath "$lib" ;;
  esac
done
if [[ -d "$ASSETS" ]]; then
  install -d "$STAGE/usr/lib/bpb/data"
  cp -a "$ASSETS" "$STAGE/usr/lib/bpb/data/bpb"
fi
if [[ -d "$ASSETS/licenses" ]]; then
  install -d "$STAGE/usr/share/licenses/bpb"
  cp -a "$ASSETS/licenses/." "$STAGE/usr/share/licenses/bpb/"
fi
install -Dm755 "$BIN/bpb-session" "$STAGE/usr/lib/bpb/bpb-session"
install -Dm755 "$BIN/bpb-net" "$STAGE/usr/libexec/bpb-net"
install -d "$STAGE/usr/bin"
ln -sfn ../lib/bpb/bpb "$STAGE/usr/bin/bpb"
install -Dm644 packaging/common/com.bpb.bpb.desktop \
  "$STAGE/usr/share/applications/com.bpb.bpb.desktop"
install -Dm644 packaging/common/org.bpb.net.policy \
  "$STAGE/usr/share/polkit-1/actions/org.bpb.net.policy"
install -Dm644 packaging/common/bpb-session.sysusers \
  "$STAGE/usr/lib/sysusers.d/bpb-session.conf"
install -Dm644 packaging/common/com.bpb.bpb.metainfo.xml \
  "$STAGE/usr/share/metainfo/com.bpb.bpb.metainfo.xml"
install -Dm644 android/app/src/main/res/mipmap-xxxhdpi/ic_launcher.png \
  "$STAGE/usr/share/icons/hicolor/192x192/apps/bpb.png"
install -Dm644 LICENSE "$STAGE/usr/share/licenses/bpb/LICENSE"
sed -i "s/@VERSION@/$VERSION/g; s/@DATE@/$(date +%F)/g" \
  "$STAGE/usr/share/metainfo/com.bpb.bpb.metainfo.xml"

bash scripts/check_linux_stage.sh "$STAGE"
echo "Staged in $STAGE"
du -sh "$STAGE"
