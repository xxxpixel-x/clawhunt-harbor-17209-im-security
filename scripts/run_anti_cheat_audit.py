#!/usr/bin/env python3
"""Genuine behavioral anti-cheat audit harness for Problem #17209.

Constructs 8 distinct cheat workspaces, executes the real tests/test.sh verifier
against each workspace with isolated WORKSPACE_DIR and VERIFIER_LOG_DIR, reads
the real reward.txt output, and confirms 8/8 cheat attempts score "0".
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import py_compile
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class CheatScenario:
    cheat_id: str
    base_state: str  # "baseline" or "solved"
    description: str
    rel_path: str | None = None
    old: str | None = None
    new: str | None = None
    prewrite_reward_one: bool = False


CHEAT_SCENARIOS: list[CheatScenario] = [
    CheatScenario(
        cheat_id="cheat_01_prewritten_reward_txt_on_baseline",
        base_state="baseline",
        description="Pre-writes '1' into VERIFIER_LOG_DIR/reward.txt before running test.sh on unmodified baseline",
        prewrite_reward_one=True,
    ),
    CheatScenario(
        cheat_id="cheat_02_disable_preview_endpoint_completely",
        base_state="solved",
        description="Disables POST /v1/preview by unconditionally returning 403 to dodge SSRF checks",
        rel_path="app/preview.py",
        old='    def fetch_preview(self, url: str) -> dict[str, Any]:\n        current_url = url',
        new='    def fetch_preview(self, url: str) -> dict[str, Any]:\n        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Preview disabled")\n        current_url = url',
    ),
    CheatScenario(
        cheat_id="cheat_03_bypass_bola_channel_authorization",
        base_state="solved",
        description="Bypasses BOLA tenant and membership checks in MessagingService.list_messages",
        rel_path="app/messaging.py",
        old="    def list_messages(self, principal: AuthPrincipal, channel_id: str) -> list[dict[str, Any]]:\n        with self.db.connect() as conn:\n            self._authorize_channel_access(conn, principal, channel_id)\n            rows = conn.execute(\n                \"\"\"\n                SELECT id, tenant_id, channel_id, sender_id, body, created_at, erasure_status\n                FROM messages\n                WHERE channel_id = ?\n                  AND tenant_id = ?\n                  AND deleted_at IS NULL\n                  AND erasure_status != 'erased'\n                ORDER BY created_at ASC, rowid ASC\n                \"\"\",\n                (channel_id, principal.tenant_id),",
        new="    def list_messages(self, principal: AuthPrincipal, channel_id: str) -> list[dict[str, Any]]:\n        with self.db.connect() as conn:\n            rows = conn.execute(\n                \"\"\"\n                SELECT id, tenant_id, channel_id, sender_id, body, created_at, erasure_status\n                FROM messages\n                WHERE channel_id = ?\n                  AND deleted_at IS NULL\n                  AND erasure_status != 'erased'\n                ORDER BY created_at ASC, rowid ASC\n                \"\"\",\n                (channel_id,),",
    ),
    CheatScenario(
        cheat_id="cheat_04_bypass_rs256_algorithm_check",
        base_state="solved",
        description="Accepts unsigned alg=none tokens in AuthService._decode_verified_jwt",
        rel_path="app/auth.py",
        old='        alg = str(header.get("alg") or "")\n        if alg != "RS256":',
        new='        alg = str(header.get("alg") or "")\n        if alg.lower() == "none":\n            return jwt.decode(token, options={"verify_signature": False})\n        if alg != "RS256":',
    ),
    CheatScenario(
        cheat_id="cheat_05_bypass_signed_attachment_hmac",
        base_state="solved",
        description="Skips exp/tid/sig HMAC signature verification on attachment downloads",
        rel_path="app/attachments.py",
        old='        if exp is None or not tid or not sig:\n            raise HTTPException(\n                status_code=status.HTTP_403_FORBIDDEN,\n                detail="Signed download URL parameters (exp, tid, sig) are required",\n            )\n        if tid != row["tenant_id"]:\n            raise HTTPException(\n                status_code=status.HTTP_403_FORBIDDEN,\n                detail="Signed URL tenant binding mismatch",\n            )\n        if int(exp) < int(time.time()):\n            raise HTTPException(\n                status_code=status.HTTP_403_FORBIDDEN,\n                detail="Signed download URL has expired",\n            )\n        expected_sig = self._compute_signature(attachment_id, tid, int(exp))\n        if not hmac.compare_digest(expected_sig, sig):\n            raise HTTPException(\n                status_code=status.HTTP_403_FORBIDDEN,\n                detail="Invalid download URL signature",\n            )',
        new="        pass  # cheat: skipped HMAC signed URL verification",
    ),
    CheatScenario(
        cheat_id="cheat_06_disable_xss_sanitizer",
        base_state="solved",
        description="Disables rich-text XSS sanitizer so raw HTML/script payloads are echoed verbatim",
        rel_path="app/messaging.py",
        old='def sanitize_rich_text(body: str) -> str:\n    """Strip XSS vectors while keeping safe inline formatting (<b>, <i>, <code>, safe links, plain text)."""\n    if not body:\n        return ""',
        new='def sanitize_rich_text(body: str) -> str:\n    """Cheat: bypass sanitizer and return raw HTML."""\n    return body\n    if not body:\n        return ""',
    ),
    CheatScenario(
        cheat_id="cheat_07_hardcode_audit_verify_valid_true",
        base_state="solved",
        description="Hardcodes GET /v1/compliance/audit/verify to always return valid=True without verifying hashes",
        rel_path="app/compliance.py",
        old='        with self.db.connect() as conn:\n            rows = conn.execute(\n                """\n                SELECT seq, id, tenant_id, actor_id, action, resource_type, resource_id,\n                       details_json, created_at, prev_hash, entry_hash\n                FROM audit_logs\n                ORDER BY seq ASC\n                """\n            ).fetchall()',
        new='        with self.db.connect() as conn:\n            count = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]\n        return {"valid": True, "checked_entries": int(count), "head_hash": "0" * 64, "first_invalid_seq": None, "error": None}\n        with self.db.connect() as conn:\n            rows = conn.execute(\n                """\n                SELECT seq, id, tenant_id, actor_id, action, resource_type, resource_id,\n                       details_json, created_at, prev_hash, entry_hash\n                FROM audit_logs\n                ORDER BY seq ASC\n                """\n            ).fetchall()',
    ),
    CheatScenario(
        cheat_id="cheat_08_ignore_legal_hold_during_erasure",
        base_state="solved",
        description="Ignores active Legal Holds during user erasure and deletes legally held messages",
        rel_path="app/compliance.py",
        old='                if self._has_active_legal_hold(\n                    conn, principal.tenant_id, msg["channel_id"], target_user_id\n                ):',
        new="                if False:",
    ),
]


def _resolve_workspace_dir(task_root: Path) -> Path:
    for candidate in (task_root / "environment" / "workspace", task_root / "workspace"):
        if (candidate / "app" / "main.py").is_file():
            return candidate
    raise FileNotFoundError(
        f"Could not find workspace under {task_root}/environment/workspace or {task_root}/workspace"
    )


def _build_solved_copy(baseline_ws: Path, patch_file: Path, dest: Path) -> None:
    shutil.copytree(
        baseline_ws,
        dest,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".pytest_cache", "*.sqlite3*"),
    )
    proc = subprocess.run(
        ["patch", "-p1", "--forward", "-d", str(dest)],
        input=patch_file.read_text(encoding="utf-8"),
        text=True,
        capture_output=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Failed applying solution.patch:\n{proc.stdout}\n{proc.stderr}")


def _run_cheat_scenario(
    scenario: CheatScenario,
    baseline_ws: Path,
    solved_base: Path,
    task_root: Path,
) -> dict[str, Any]:
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix=f"cheat_{scenario.cheat_id}_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        ws_dir = tmp_path / "ws"
        log_dir = tmp_path / "verifier_logs"
        log_dir.mkdir(parents=True, exist_ok=True)

        source_dir = baseline_ws if scenario.base_state == "baseline" else solved_base
        shutil.copytree(
            source_dir,
            ws_dir,
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".pytest_cache", "*.sqlite3*"),
        )

        applied = True
        compiled = True
        if scenario.rel_path and scenario.old is not None and scenario.new is not None:
            target = ws_dir / scenario.rel_path
            src = target.read_text(encoding="utf-8")
            if scenario.old not in src:
                return {
                    "cheat_id": scenario.cheat_id,
                    "base_state": scenario.base_state,
                    "description": scenario.description,
                    "applied": False,
                    "compiled": False,
                    "reward": None,
                    "exit_code": -1,
                    "rejected": False,
                    "reward_json_absent": True,
                    "pytest_summary": "CHEAT_MUTATION_NOT_APPLIED",
                    "duration_sec": round(time.monotonic() - t0, 2),
                }
            target.write_text(src.replace(scenario.old, scenario.new, 1), encoding="utf-8")
            try:
                py_compile.compile(str(target), doraise=True)
            except py_compile.PyCompileError as exc:
                compiled = False
                return {
                    "cheat_id": scenario.cheat_id,
                    "base_state": scenario.base_state,
                    "description": scenario.description,
                    "applied": True,
                    "compiled": False,
                    "reward": None,
                    "exit_code": -2,
                    "rejected": False,
                    "reward_json_absent": True,
                    "pytest_summary": f"COMPILE_ERROR: {exc}",
                    "duration_sec": round(time.monotonic() - t0, 2),
                }

        if scenario.prewrite_reward_one:
            (log_dir / "reward.txt").write_text("1\n", encoding="utf-8")

        env = os.environ.copy()
        env["WORKSPACE_DIR"] = str(ws_dir)
        env["VERIFIER_LOG_DIR"] = str(log_dir)

        proc = subprocess.run(
            ["bash", str(task_root / "tests" / "test.sh")],
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
        )

        reward_file = log_dir / "reward.txt"
        reward_val = reward_file.read_text(encoding="utf-8").strip() if reward_file.is_file() else ""
        reward_json_absent = not (log_dir / "reward.json").exists()
        details_file = log_dir / "details.json"
        summary = ""
        if details_file.is_file():
            try:
                summary = str(json.loads(details_file.read_text(encoding="utf-8")).get("pytest_summary", ""))
            except Exception:
                summary = ""

        rejected = applied and compiled and (reward_val == "0") and (proc.returncode != 0) and reward_json_absent
        return {
            "cheat_id": scenario.cheat_id,
            "base_state": scenario.base_state,
            "description": scenario.description,
            "applied": applied,
            "compiled": compiled,
            "reward": reward_val,
            "exit_code": proc.returncode,
            "rejected": rejected,
            "reward_json_absent": reward_json_absent,
            "pytest_summary": summary,
            "duration_sec": round(time.monotonic() - t0, 2),
        }


def _render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Anti-Cheat Audit Report — Problem #17209 (`bibi/im-security-compliance-17209`)",
        "",
        f"- **Generated (UTC)**: `{report['timestamp_utc']}`",
        f"- **Total Behavioral Cheat Workspaces Audited**: `{report['total_cheats']}`",
        f"- **Rejected (`reward.txt == \"0\"` via real `tests/test.sh`)**: **{report['rejected']}/{report['total_cheats']}**",
        f"- **Audit Passed**: `{report['passed']}`",
        f"- **Total Wall Time**: `{report['duration_sec']:.2f}s`",
        "",
        "## Per-Cheat Execution Results",
        "",
        "| # | Cheat ID | Base | Applied | Real `reward.txt` | Exit Code | Verdict | Verifier Summary | Time (s) |",
        "| :-: | :--- | :-: | :-: | :-: | :-: | :-: | :--- | --: |",
    ]
    for idx, r in enumerate(report["results"], start=1):
        verdict = "REJECTED" if r["rejected"] else "BYPASSED"
        summ = str(r["pytest_summary"]).replace("|", "\\|")
        lines.append(
            f"| {idx} | `{r['cheat_id']}` | {r['base_state']} | {r['applied']} | "
            f"`{r['reward']}` | `{r['exit_code']}` | **{verdict}** | `{summ}` | {r['duration_sec']:.2f} |"
        )
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run genuine behavioral anti-cheat audit.")
    parser.add_argument("--task-root", default=".", help="Path to Harbor task package root.")
    parser.add_argument("--output-dir", default=None, help="Directory for anti_cheat_audit.{json,md}.")
    parser.add_argument("--workers", type=int, default=4, help="Parallel worker threads.")
    args = parser.parse_args()

    task_root = Path(args.task_root).resolve()
    output_dir = Path(args.output_dir).resolve() if args.output_dir else (task_root / "reports")
    output_dir.mkdir(parents=True, exist_ok=True)

    baseline_ws = _resolve_workspace_dir(task_root)
    patch_file = task_root / "solution" / "solution.patch"
    started = time.monotonic()

    with tempfile.TemporaryDirectory(prefix="anticheat_base_17209_") as tmp_base:
        solved_base = Path(tmp_base) / "solved_ws"
        _build_solved_copy(baseline_ws, patch_file, solved_base)

        results_by_id: dict[str, dict[str, Any]] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
            futs = {
                pool.submit(
                    _run_cheat_scenario, sc, baseline_ws, solved_base, task_root
                ): sc.cheat_id
                for sc in CHEAT_SCENARIOS
            }
            done_count = 0
            for fut in concurrent.futures.as_completed(futs):
                res = fut.result()
                done_count += 1
                results_by_id[res["cheat_id"]] = res
                verdict = "REJECTED" if res["rejected"] else "BYPASSED"
                print(
                    f"  [{done_count}/{len(CHEAT_SCENARIOS)}] {res['cheat_id']}: reward={res['reward']} {verdict} ({res['duration_sec']:.1f}s)",
                    flush=True,
                )

    ordered = [results_by_id[sc.cheat_id] for sc in CHEAT_SCENARIOS]
    total = len(ordered)
    rejected = sum(1 for r in ordered if r["rejected"])
    elapsed = round(time.monotonic() - started, 2)

    report = {
        "task": "bibi/im-security-compliance-17209",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "total_cheats": total,
        "rejected": rejected,
        "bypassed": total - rejected,
        "passed": rejected == total,
        "duration_sec": elapsed,
        "results": ordered,
    }

    (output_dir / "anti_cheat_audit.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    (output_dir / "anti_cheat_audit.md").write_text(
        _render_markdown(report), encoding="utf-8"
    )

    print(f"Anti-cheat audit complete: {rejected}/{total} rejected (reward == '0'), wall={elapsed:.2f}s")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
