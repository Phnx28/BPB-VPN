#!/usr/bin/env bash
# Fetches Xray's routing data (geoip.dat and geosite.dat) from one
# Chocolate4U/Iran-v2ray-rules release and checks each file against its
# co-hosted .sha256sum file (detects corruption or release mismatch, not
# independent cryptographic authentication; upstream prunes older tags).
#
# Usage: scripts/fetch_geo.sh [ASSETS_DIR]
#   BPB_GEO_TAG=<tag>  pin a specific release tag instead of resolving latest
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
REPO="https://github.com/Chocolate4U/Iran-v2ray-rules"
ASSETS="${1:-$ROOT/android/app/src/main/assets}"
[[ "$ASSETS" = /* ]] || ASSETS="$ROOT/$ASSETS"

tag="${BPB_GEO_TAG:-}"
if [[ -z "$tag" ]]; then
  effective=$(curl -fsSLI -o /dev/null -w '%{url_effective}' --retry 3 "$REPO/releases/latest")
  case "$effective" in
    */releases/tag/*) tag="${effective##*/}" ;;
  esac
fi
if [[ -z "$tag" || "$tag" == "latest" || ! "$tag" =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "Could not resolve a valid release tag from $REPO/releases/latest (got '${tag:-}')" >&2
  exit 1
fi
BASE="$REPO/releases/download/$tag"

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$ASSETS"
for f in geoip.dat geosite.dat; do
  curl -fsSL --retry 3 -o "$TMP/$f.sha256sum" "$BASE/$f.sha256sum"
  hash=$(tr -d '\r' < "$TMP/$f.sha256sum" | awk 'NR==1 { print tolower($1) }')
  if [[ ! "$hash" =~ ^[0-9a-f]{64}$ ]]; then
    echo "Unexpected checksum in $f.sha256sum" >&2
    exit 1
  fi
  curl -fsSL --retry 3 -o "$TMP/$f" "$BASE/$f"
  printf '%s  %s\n' "$hash" "$TMP/$f" | sha256sum -c --quiet -
done

for f in geoip.dat geosite.dat; do
  install -m 0644 "$TMP/$f" "$ASSETS/$f"
done
echo "Fetched geo assets from tag $tag:"
ls -la "$ASSETS"/geoip.dat "$ASSETS"/geosite.dat
