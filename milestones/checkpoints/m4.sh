#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TASK_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
WS="${WORKSPACE_DIR:-/workspace}"

echo "[M4 Checkpoint] Verifying Link Preview SSRF Defense & Rich-Text XSS Sanitization in ${WS} ..."
cd "$WS" && PYTHONPATH="$WS" pytest -v -p no:cacheprovider -c "${TASK_ROOT%/}/tests/pytest.ini" \
    -o cache_dir=/tmp/harbor_pytest_cache_17209 \
    "$WS/tests/test_baseline_im.py"
cd "$WS" && PYTHONPATH="$WS" pytest -v -p no:cacheprovider -c "${TASK_ROOT%/}/tests/pytest.ini" \
    -o cache_dir=/tmp/harbor_pytest_cache_17209 \
    -m m4 "${TASK_ROOT%/}/tests/test_harbor_verifier.py"
echo "[M4 Checkpoint] PASSED"
