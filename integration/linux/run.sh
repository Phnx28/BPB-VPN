#!/usr/bin/env bash
# Rerunnable Linux acceptance driver. It never installs on the host, never
# touches host systemd or network configuration, and never installs the
# repository's dist fixtures.
#
#   integration/linux/run.sh
#   BPB_PACKAGE=/path/to/bpb-<version>-linux-<arch>.<rpm|deb> integration/linux/run.sh
#
# Exit 0 means no check failed. Skipped checks are printed and do not count as
# success; the README lists which requirement each check covers.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
LOGS="$HERE/.work/logs"
TMPBASE=$(mktemp -d /var/tmp/bpb-accept.XXXXXX 2>/dev/null || mktemp -d "${TMPDIR:-/tmp}/bpb-accept.XXXXXX")
trap 'rm -rf "$TMPBASE"' EXIT
export GOTMPDIR="${GOTMPDIR:-$TMPBASE/gotmp}"
export TMPDIR="${TMPDIR:-$TMPBASE/tmp}"
mkdir -p "$LOGS" "$GOTMPDIR" "$TMPDIR"
FAIL=0
PASS=()
SKIP=()
FAILED=()

run_step() {
  local name=$1
  shift
  local log="$LOGS/$name.log"
  echo
  echo "== $name"
  set +e
  "$@" 2>&1 | tee "$log"
  local code=${PIPESTATUS[0]}
  set -e
  if [[ $code -eq 3 ]] ||
    { [[ $code -eq 0 ]] && { grep -q -- '--- SKIP' "$log" || grep -q '^SKIP:' "$log"; }; }; then
    echo "[SKIP] $name"
    SKIP+=("$name")
  elif [[ $code -eq 0 ]]; then
    echo "[PASS] $name"
    PASS+=("$name")
  else
    echo "[FAIL] $name (exit $code, log $log)"
    FAILED+=("$name")
    FAIL=1
  fi
}

echo "BPB Linux acceptance"
echo "host: $(uname -srm)"
echo "user: uid=$(id -u) $(id -un)"
echo "go: $(go version)"
if command -v podman >/dev/null 2>&1; then
  echo "podman: $(podman --version)"
else
  echo "podman: unavailable"
fi
echo "package: ${BPB_PACKAGE:-<unset>}"

run_step session_proxy bash -c "cd '$HERE' && go test -count=1 -v -run TestSessionProxy -timeout 5m ./..."

run_step existing_go_tests bash "$HERE/go_tests.sh"

run_step package_content bash -c "cd '$HERE' && BPB_PACKAGE='${BPB_PACKAGE:-}' go test -count=1 -v -run TestPackageContent -timeout 5m ./..."

run_step container_install bash -c "cd '$HERE' && BPB_PACKAGE='${BPB_PACKAGE:-}' go test -count=1 -v -run TestInstalledPackage -timeout 20m ./..."

run_step runtime_adapter bash "$HERE/run_adapter.sh"

if [[ -d "$ROOT/build/linux/stage" ]]; then
  run_step stage_layout bash "$ROOT/scripts/check_linux_stage.sh" "$ROOT/build/linux/stage"
  run_step gui_cold_launch bash "$HERE/gui_smoke.sh"
else
  echo "[SKIP] stage_layout (build/linux/stage is absent)"
  echo "[SKIP] gui_cold_launch (build/linux/stage is absent)"
  SKIP+=("stage_layout" "gui_cold_launch")
fi

if [[ "${BPB_VM:-0}" == "1" && -n "${BPB_PACKAGE:-}" ]]; then
  run_step live_vm bash "$HERE/vm/run-vm.sh" "$BPB_PACKAGE"
elif [[ "${BPB_VM:-0}" == "1" ]]; then
  echo "[SKIP] live_vm (BPB_PACKAGE is unset)"
  SKIP+=("live_vm")
fi

echo
echo "Summary"
if [[ ${#PASS[@]} -gt 0 ]]; then
  printf '  PASS %s\n' "${PASS[@]}"
fi
if [[ ${#SKIP[@]} -gt 0 ]]; then
  printf '  SKIP %s\n' "${SKIP[@]}"
fi
if [[ ${#FAILED[@]} -gt 0 ]]; then
  printf '  FAIL %s\n' "${FAILED[@]}"
fi
echo "logs: $LOGS"
exit "$FAIL"
