#!/usr/bin/env bash
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WS="${WORKSPACE_DIR:-/workspace}"
LOG_DIR="${VERIFIER_LOG_DIR:-/logs/verifier}"

mkdir -p "$LOG_DIR"

# CRITICAL ANTI-CHEAT STEP: Clear any pre-existing reward artifacts before running tests
rm -f "$LOG_DIR/reward.txt" "$LOG_DIR/reward.json" "$LOG_DIR/details.json" "$LOG_DIR/pytest_output.log"

if [ ! -d "$WS" ]; then
    echo "0" > "$LOG_DIR/reward.txt"
    printf '{"passed": false, "reward": 0, "error": "workspace_not_found", "workspace": "%s"}\n' "$WS" > "$LOG_DIR/details.json"
    exit 1
fi

set +e
(cd "$WS" && PYTHONPATH="$WS" pytest -v -p no:cacheprovider -c "$SCRIPT_DIR/pytest.ini" \
    "$WS/tests/test_baseline_im.py" \
    "$SCRIPT_DIR/test_harbor_verifier.py") \
    > "$LOG_DIR/pytest_output.log" 2>&1
RC=$?
set -e
rm -rf "$LOG_DIR/.pytest_cache"

if [ "$RC" -eq 0 ]; then
    REWARD=1
    PASSED="true"
else
    REWARD=0
    PASSED="false"
fi

echo "$REWARD" > "$LOG_DIR/reward.txt"

python3 - "$LOG_DIR/pytest_output.log" "$LOG_DIR/details.json" "$REWARD" "$RC" "$WS" <<'PY'
import json
import pathlib
import sys
from datetime import datetime, timezone

log_path, details_path, reward_str, rc_str, ws = sys.argv[1:6]
raw_output = pathlib.Path(log_path).read_text(encoding="utf-8", errors="replace")
summary_line = ""
for line in reversed(raw_output.splitlines()):
    if line.strip():
        summary_line = line.strip()
        break

details = {
    "task": "bibi/im-security-compliance-17209",
    "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    "workspace": ws,
    "passed": reward_str == "1",
    "reward": int(reward_str),
    "exit_code": int(rc_str),
    "pytest_summary": summary_line,
}
pathlib.Path(details_path).write_text(json.dumps(details, indent=2) + "\n", encoding="utf-8")
PY

cat "$LOG_DIR/pytest_output.log"
exit "$RC"
