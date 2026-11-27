#!/usr/bin/env bash
# Builds the Linux packages from the staged tree made by scripts/build_linux.sh.
#
#   scripts/package_linux.sh                 both formats (needs rpmbuild and dpkg-deb)
#   scripts/package_linux.sh --rpm           Fedora 44
#   scripts/package_linux.sh --deb           Ubuntu 24.04
#   scripts/package_linux.sh --skip-build    reuse build/linux/stage
#
# Outputs, named for the update checker:
#   dist/bpb-<version>-linux-x86_64.rpm
#   dist/bpb-<version>-linux-amd64.deb
set -euo pipefail
cd "$(dirname "$0")/.."

BUILD=build/linux
STAGE="$BUILD/stage"
DIST=dist
FORMATS=()
SKIP_BUILD=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --rpm) FORMATS+=(rpm); shift ;;
    --deb) FORMATS+=(deb); shift ;;
    --skip-build) SKIP_BUILD=1; shift ;;
    --stage) STAGE="$2"; shift 2 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
if [[ ${#FORMATS[@]} -eq 0 ]]; then FORMATS=(rpm deb); fi

VERSION=$(sed -n 's/^version: *\([^+ ]*\).*/\1/p' pubspec.yaml)
[[ -n "$VERSION" ]] || { echo "No version in pubspec.yaml" >&2; exit 1; }

if [[ $SKIP_BUILD -eq 0 ]]; then
  bash scripts/build_linux.sh
fi
[[ -d "$STAGE/usr/lib/bpb" ]] || { echo "No staged app in $STAGE" >&2; exit 1; }
if [[ ! -x "$STAGE/usr/lib/bpb/bpb-session" ]]; then
  echo "bpb-session is missing from $STAGE." >&2
  echo "Run scripts/build_linux.sh, which builds core/cmd/bpb-session." >&2
  exit 1
fi
bash scripts/check_linux_stage.sh "$STAGE"

mkdir -p "$DIST"
STAGE_ABS=$(cd "$STAGE" && pwd)

for format in "${FORMATS[@]}"; do
  case "$format" in
    rpm)
      command -v rpmbuild >/dev/null || {
        echo "rpmbuild is not installed; build the RPM on Fedora 44." >&2
        exit 1
      }
      TOP=$(mktemp -d)
      rpmbuild -bb packaging/rpm/bpb.spec \
        --define "_topdir $TOP" \
        --define "bpb_version $VERSION" \
        --define "bpb_stage $STAGE_ABS" >/dev/null
      built=$(find "$TOP/RPMS" -name '*.rpm' -print -quit)
      [[ -n "$built" ]] || { echo "rpmbuild produced no RPM" >&2; exit 1; }
      out="$DIST/bpb-$VERSION-linux-x86_64.rpm"
      cp "$built" "$out"
      rm -rf "$TOP"
      echo "Wrote $out"
      ;;
    deb)
      command -v dpkg-deb >/dev/null || {
        echo "dpkg-deb is not installed; build the DEB on Ubuntu 24.04." >&2
        exit 1
      }
      ROOT=$(mktemp -d)/bpb
      cp -a "$STAGE" "$ROOT"
      mkdir -p "$ROOT/DEBIAN"
      installed_size=$(du -sk "$ROOT/usr" | cut -f1)
      sed "s/@VERSION@/$VERSION/; s/@INSTALLED_SIZE@/$installed_size/" \
        packaging/deb/control.in > "$ROOT/DEBIAN/control"
      install -Dm755 packaging/deb/postinst "$ROOT/DEBIAN/postinst"
      install -Dm644 LICENSE "$ROOT/usr/share/doc/bpb/copyright"
      (cd "$ROOT" && find usr -type f -print0 | sort -z | xargs -0 md5sum > DEBIAN/md5sums)
      out="$DIST/bpb-$VERSION-linux-amd64.deb"
      dpkg-deb --root-owner-group --build "$ROOT" "$out" >/dev/null
      rm -rf "$(dirname "$ROOT")"
      echo "Wrote $out"
      ;;
  esac
done

sums=()
[[ -f "$DIST/bpb-$VERSION-linux-x86_64.rpm" ]] && sums+=("$DIST/bpb-$VERSION-linux-x86_64.rpm")
[[ -f "$DIST/bpb-$VERSION-linux-amd64.deb" ]] && sums+=("$DIST/bpb-$VERSION-linux-amd64.deb")
[[ ${#sums[@]} -gt 0 ]] || { echo "No packages were written" >&2; exit 1; }
(cd "$DIST" && sha256sum "${sums[@]##*/}" > "bpb-$VERSION-linux-SHA256SUMS")
echo
ls -lh "$DIST"/bpb-"$VERSION"-linux-*
