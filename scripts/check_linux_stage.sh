#!/usr/bin/env bash
# Checks the staged package tree without installing it: layout, permissions, policy,
# desktop entry and runtime assets. Run after scripts/build_linux.sh.
#
# It also rejects placeholder files: the package must contain the real Flutter
# bundle and the real Go binaries, never a shell script or a two-byte asset.
set -euo pipefail
cd "$(dirname "$0")/.."

STAGE=${1:-build/linux/stage}
fail() { echo "FAIL: $*" >&2; exit 1; }
check() { [[ -e "$STAGE/$1" ]] || fail "missing $1"; }
size_at_least() {
  local path="$STAGE/$1" min="$2" actual
  [[ -f "$path" ]] || fail "missing $1"
  actual=$(stat -c %s "$path")
  [[ "$actual" -ge "$min" ]] || fail "$1 is $actual bytes (expected at least $min)"
}
is_elf() {
  [[ "$(od -An -tx1 -N4 "$STAGE/$1" | tr -d ' \n')" == "7f454c46" ]] ||
    fail "$1 is not an ELF executable"
}

check usr/bin/bpb
check usr/lib/bpb/bpb
check usr/lib/bpb/lib/libflutter_linux_gtk.so
check usr/lib/bpb/lib/libapp.so
check usr/lib/bpb/data/flutter_assets/AssetManifest.bin
check usr/lib/bpb/bpb-session
check usr/lib/bpb/data/bpb/geoip.dat
check usr/lib/bpb/data/bpb/geosite.dat
check usr/lib/bpb/data/bpb/tor
check usr/lib/bpb/data/bpb/libevent-2.1.so.7
check usr/lib/bpb/data/bpb/libssl.so.3
check usr/lib/bpb/data/bpb/libcrypto.so.3
check usr/lib/bpb/data/bpb/lyrebird
check usr/lib/bpb/data/bpb/psiphon
check usr/lib/bpb/data/bpb/psiphon_config.json
check usr/lib/bpb/data/bpb/tor_geoip
check usr/lib/bpb/data/bpb/tor_geoip6
check usr/lib/bpb/data/bpb/tor_pt_config.json
check usr/lib/bpb/data/bpb/worker.min.js
check usr/libexec/bpb-net
check usr/share/applications/com.bpb.bpb.desktop
check usr/share/polkit-1/actions/org.bpb.net.policy
check usr/share/icons/hicolor/192x192/apps/bpb.png
check usr/share/licenses/bpb/LICENSE
check usr/share/licenses/bpb/tor/tor.txt
check usr/lib/sysusers.d/bpb-session.conf

is_elf usr/lib/bpb/bpb
is_elf usr/lib/bpb/bpb-session
is_elf usr/libexec/bpb-net
cmp -s "$STAGE/usr/lib/bpb/bpb-session" "$STAGE/usr/libexec/bpb-net" &&
  fail "bpb-session and bpb-net are the same binary"
grep -aq '/usr/lib/bpb/bpb-session' "$STAGE/usr/libexec/bpb-net" ||
  fail "bpb-net does not use the fixed session path"

# The real bundle, not a placeholder.
size_at_least usr/lib/bpb/lib/libflutter_linux_gtk.so 10000000
size_at_least usr/lib/bpb/lib/libapp.so 100000
size_at_least usr/lib/bpb/data/bpb/geoip.dat 1000000
size_at_least usr/lib/bpb/data/bpb/geosite.dat 1000000
size_at_least usr/lib/bpb/data/bpb/tor 1000000
size_at_least usr/lib/bpb/data/bpb/libevent-2.1.so.7 100000
size_at_least usr/lib/bpb/data/bpb/libssl.so.3 500000
size_at_least usr/lib/bpb/data/bpb/libcrypto.so.3 1000000
size_at_least usr/lib/bpb/data/bpb/lyrebird 1000000
size_at_least usr/lib/bpb/data/bpb/psiphon 1000000
size_at_least usr/lib/bpb/data/bpb/tor_geoip 1000000
size_at_least usr/lib/bpb/data/bpb/tor_geoip6 1000000
size_at_least usr/lib/bpb/data/bpb/worker.min.js 1000
size_at_least usr/lib/bpb/data/bpb/psiphon_config.json 100
size_at_least usr/lib/bpb/data/bpb/tor_pt_config.json 100
size_at_least usr/share/icons/hicolor/192x192/apps/bpb.png 1000

[[ -x "$STAGE/usr/libexec/bpb-net" ]] || fail "bpb-net is not executable"
[[ -x "$STAGE/usr/lib/bpb/bpb-session" ]] || fail "bpb-session is not executable"
[[ -x "$STAGE/usr/lib/bpb/data/bpb/tor" ]] || fail "tor is not executable"
[[ -x "$STAGE/usr/lib/bpb/data/bpb/psiphon" ]] || fail "psiphon is not executable"
timeout 10s "$STAGE/usr/lib/bpb/data/bpb/tor" --version >/dev/null ||
  fail "tor does not run with its bundled libraries"
[[ -L "$STAGE/usr/bin/bpb" ]] || fail "/usr/bin/bpb is not a symlink"
[[ "$(readlink "$STAGE/usr/bin/bpb")" == ../lib/bpb/bpb ]] || fail "/usr/bin/bpb points elsewhere"

grep -q 'id="org.bpb.net.session"' "$STAGE/usr/share/polkit-1/actions/org.bpb.net.policy" ||
  fail "polkit action id"
grep -q '/usr/libexec/bpb-net' "$STAGE/usr/share/polkit-1/actions/org.bpb.net.policy" ||
  fail "polkit exec path"
grep -q '^Exec=bpb$' "$STAGE/usr/share/applications/com.bpb.bpb.desktop" ||
  fail "desktop Exec"
grep -q '^Icon=bpb$' "$STAGE/usr/share/applications/com.bpb.bpb.desktop" ||
  fail "desktop Icon"
grep -q 'u bpb-session' "$STAGE/usr/lib/sysusers.d/bpb-session.conf" ||
  fail "sysusers account"

# The old layout put the session in libexec. Nothing may install it there.
[[ ! -e "$STAGE/usr/libexec/bpb-session" ]] || fail "bpb-session must live in /usr/lib/bpb"

# Root-owned install: nothing in the package tree may be group/world writable
# or setuid/setgid.
writable=$(find "$STAGE" -type f -perm /022 -print -quit)
[[ -z "$writable" ]] || fail "writable file in the package: $writable"
special=$(find "$STAGE" \( -perm /4000 -o -perm /2000 \) -print -quit)
[[ -z "$special" ]] || fail "setuid/setgid file in the package: $special"

echo "Package layout OK: $STAGE"
