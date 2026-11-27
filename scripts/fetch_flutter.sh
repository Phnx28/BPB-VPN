#!/usr/bin/env bash
# Downloads and unpacks the pinned Flutter SDK used by the Linux build and CI.
# Usage: scripts/fetch_flutter.sh [DESTINATION]   (default: .flutter, not committed)
#
# Google storage is unreachable from some networks. FLUTTER_MIRROR or the NJU
# mirror is tried when the primary URL fails; every source must match SHA256.
set -euo pipefail

VERSION=3.47.7
SHA256=af7455f540df951184c7953fbe3cf884766e7541dacf8571f9f582db03dd6230
PRIMARY="https://storage.googleapis.com/flutter_infra_release/releases/stable/linux/flutter_linux_$VERSION-stable.tar.xz"
MIRROR="${FLUTTER_MIRROR:-https://mirrors.nju.edu.cn/flutter/flutter_infra_release/releases/stable/linux/flutter_linux_$VERSION-stable.tar.xz}"
DEST="${1:-$PWD/.flutter}"

if [[ -x "$DEST/bin/flutter" ]]; then
  "$DEST/bin/flutter" --version
  exit 0
fi

CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/bpb"
ARCHIVE="$CACHE/flutter_linux_$VERSION-stable.tar.xz"
mkdir -p "$CACHE" "$(dirname "$DEST")"

verify() { echo "$SHA256  $1" | sha256sum -c --quiet -; }

if [[ -f "$ARCHIVE" ]] && verify "$ARCHIVE"; then
  echo "Using the cached Flutter archive"
else
  rm -f "$ARCHIVE"
  sources=("$PRIMARY" "$MIRROR")
  [[ -n "${FLUTTER_MIRROR:-}" ]] && sources=("$FLUTTER_MIRROR")
  for url in "${sources[@]}"; do
    echo "Downloading Flutter $VERSION from $url"
    if curl -fL --retry 5 --retry-all-errors --retry-delay 3 -o "$ARCHIVE" "$url" &&
      verify "$ARCHIVE"; then
      break
    fi
    rm -f "$ARCHIVE"
  done
fi
[[ -f "$ARCHIVE" ]] || { echo "Could not download Flutter $VERSION" >&2; exit 1; }
verify "$ARCHIVE"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
tar -xJf "$ARCHIVE" -C "$TMP"
rm -rf "$DEST"
mv "$TMP/flutter" "$DEST"
"$DEST/bin/flutter" --version
