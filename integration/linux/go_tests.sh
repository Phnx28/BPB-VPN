#!/usr/bin/env bash
# Reuses the product's existing Go suites. Run from integration/linux/run.sh,
# which supplies a short TMPDIR for the Unix socket tests.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
export GOTOOLCHAIN="${GOTOOLCHAIN:-go1.27.0}"

(cd "$ROOT/core" && go test -count=1 ./...)
(cd "$ROOT/linux/network" && go test -count=1 ./...)
