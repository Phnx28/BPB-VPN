#!/usr/bin/env bash
# Prepares the runtime files bpb-session reads on Linux:
#
#   tor, lyrebird, tor_geoip, tor_geoip6, tor_pt_config.json   Tor Project expert bundle
#   psiphon, psiphon_config.json                               built from psiphon/
#   geoip.dat, geosite.dat                                     Chocolate4U routing data
#   worker/worker.min.js                                       Cloudflare Worker script
#   LICENSE, VERSION
#
# Binaries are never committed: the script downloads with pinned hashes or builds them.
# Needs curl, tar, go, node/npm. Network access is required unless --skip-* is used.
set -euo pipefail
cd "$(dirname "$0")/.."

OUT=build/linux/assets
SKIP_TOR=0
SKIP_PSIPHON=0
SKIP_GEO=0
SKIP_WORKER=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --skip-tor) SKIP_TOR=1; shift ;;
    --skip-psiphon) SKIP_PSIPHON=1; shift ;;
    --skip-geo) SKIP_GEO=1; shift ;;
    --skip-worker) SKIP_WORKER=1; shift ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

TOR_VERSION=16.0.3
TOR_FILE="tor-expert-bundle-linux-x86_64-$TOR_VERSION.tar.gz"
TOR_SHA=a3fae0d3c263b81ba09e3446bd2af92bc9f8f6edf5bd8f16ab666c6140dc29f7
TOR_URL="https://dist.torproject.org/torbrowser/$TOR_VERSION/$TOR_FILE"
CACHE=build/linux/cache

mkdir -p "$OUT" "$CACHE"

if [[ $SKIP_TOR -eq 0 ]]; then
  if [[ ! -f "$CACHE/$TOR_FILE" ]]; then
    echo "Fetching $TOR_FILE"
    curl -fL --retry 5 --retry-all-errors --retry-delay 3 -o "$CACHE/$TOR_FILE" "$TOR_URL"
  fi
  echo "$TOR_SHA  $CACHE/$TOR_FILE" | sha256sum -c --quiet -
  command -v patchelf >/dev/null || {
    echo "patchelf is required to point tor at its bundled libraries." >&2
    echo "Install patchelf and run again." >&2
    exit 1
  }
  TMP=$(mktemp -d)
  trap 'rm -rf "$TMP"' EXIT
  tar -xzf "$CACHE/$TOR_FILE" -C "$TMP"
  install -m 0755 "$TMP/tor/tor" "$OUT/tor"
  patchelf --set-rpath '$ORIGIN' "$OUT/tor"
  # The expert bundle ships its own libevent and OpenSSL. Fedora's libevent
  # lacks a symbol tor needs, so keep these beside the binary and use $ORIGIN.
  for lib in libevent-2.1.so.7 libssl.so.3 libcrypto.so.3; do
    install -m 0644 "$TMP/tor/$lib" "$OUT/$lib"
  done
  install -m 0755 "$TMP/tor/pluggable_transports/lyrebird" "$OUT/lyrebird"
  install -m 0644 "$TMP/data/geoip" "$OUT/tor_geoip"
  install -m 0644 "$TMP/data/geoip6" "$OUT/tor_geoip6"
  install -m 0644 "$TMP/tor/pluggable_transports/pt_config.json" "$OUT/tor_pt_config.json"
  install -d "$OUT/licenses/tor"
  for doc in tor.txt libevent.txt openssl.txt lyrebird.txt; do
    [[ -f "$TMP/docs/$doc" ]] && install -m 0644 "$TMP/docs/$doc" "$OUT/licenses/tor/$doc"
  done
fi

if [[ $SKIP_PSIPHON -eq 0 ]]; then
  echo "Building psiphon"
  # -checklinkname=0: a pion dependency (wlynxg/anet) links into net internals.
  (cd psiphon && go build -trimpath -buildvcs=false \
    -ldflags "-s -w -buildid= -checklinkname=0" -o "../$OUT/psiphon" .)
  install -m 0644 android/app/src/main/assets/psiphon_config.json "$OUT/psiphon_config.json"
fi

if [[ $SKIP_GEO -eq 0 ]]; then
  echo "Fetching geo assets"
  bash scripts/fetch_geo.sh "$OUT"
fi

if [[ $SKIP_WORKER -eq 0 ]]; then
  echo "Minifying the worker"
  (cd worker && npm install --no-package-lock --no-audit --no-fund --silent && npm run --silent minify)
  install -m 0644 worker/worker.min.js "$OUT/worker.min.js"
fi

install -m 0644 LICENSE "$OUT/LICENSE"
sed -n 's/^version: *\([^+ ]*\).*/\1/p' pubspec.yaml > "$OUT/VERSION"

echo "Runtime assets in $OUT:"
find "$OUT" -maxdepth 1 -type f -printf '  %f\n' | sort
