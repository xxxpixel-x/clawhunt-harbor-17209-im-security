#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WS="${WORKSPACE_DIR:-/workspace}"

if [ ! -d "$WS" ]; then
    echo "ERROR: Workspace directory not found: $WS" >&2
    exit 1
fi

echo "[solve.sh] Applying security hardening & compliance patch to ${WS} ..."
patch -p1 --forward -d "$WS" < "$SCRIPT_DIR/solution.patch"

echo "[solve.sh] Compiling application modules ..."
python3 -m compileall -q "$WS/app"

echo "[solve.sh] Running pre-existing functional regression tests ..."
(cd "$WS" && PYTHONPATH="$WS" pytest -q -o cache_dir=/tmp/pytest_cache_solve_17209 "$WS/tests/test_baseline_im.py")

echo "[solve.sh] Reference solution applied and verified."
