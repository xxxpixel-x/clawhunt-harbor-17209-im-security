#!/usr/bin/env python3
"""Genuine behavioral security & compliance mutation testing harness for Problem #17209.

Applies 30 distinct, surgical security/compliance mutations to clean copies of the
patched (solved) workspace, compiles each mutant, runs the real pytest verifier
suite, and writes mutation_report.json and mutation_report.md.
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
class SecurityMutant:
    mutant_id: str
    milestone: str
    rel_path: str
    description: str
    old: str
    new: str


MUTANTS: list[SecurityMutant] = [
    # --- Milestone 1: RBAC/ABAC & BOLA/IDOR ---
    SecurityMutant(
        mutant_id="M1_01_skip_tenant_isolation_channel_access",
        milestone="M1",
        rel_path="app/messaging.py",
        description="Allow cross-tenant channel access by removing tenant_id equality check",
        old='if not channel or channel["tenant_id"] != principal.tenant_id:',
        new="if not channel:",
    ),
    SecurityMutant(
        mutant_id="M1_02_skip_channel_membership_guard",
        milestone="M1",
        rel_path="app/messaging.py",
        description="Allow intra-tenant non-members to read/write private channels",
        old='        if not member:\n            raise HTTPException(\n                status_code=status.HTTP_403_FORBIDDEN,\n                detail="Not a member of this channel",\n            )',
        new="        if False and not member:\n            raise HTTPException(\n                status_code=status.HTTP_403_FORBIDDEN,\n                detail=\"Not a member of this channel\",\n            )",
    ),
    SecurityMutant(
        mutant_id="M1_03_skip_read_receipt_channel_auth",
        milestone="M1",
        rel_path="app/messaging.py",
        description="Skip channel authorization check in mark_read_receipt",
        old='        with self.db.connect() as conn:\n            self._authorize_channel_access(conn, principal, channel_id)\n            msg = conn.execute(',
        new="        with self.db.connect() as conn:\n            msg = conn.execute(",
    ),
    SecurityMutant(
        mutant_id="M1_04_skip_member_removal_admin_check",
        milestone="M1",
        rel_path="app/messaging.py",
        description="Allow regular non-admin members to remove other channel members",
        old='            if principal.role != "admin" and principal.user_id != target_user_id:',
        new="            if False and principal.role != \"admin\" and principal.user_id != target_user_id:",
    ),
    SecurityMutant(
        mutant_id="M1_05_skip_search_tenant_filter",
        milestone="M1",
        rel_path="app/messaging.py",
        description="Remove tenant_id isolation from message search SQL query",
        old="                WHERE idx.tenant_id = ?\n                  AND m.tenant_id = ?\n                  AND m.deleted_at IS NULL\n                  AND m.erasure_status != 'erased'\n                  AND idx.content LIKE ?\n                ORDER BY idx.rowid ASC\n                \"\"\",\n                (principal.user_id, principal.tenant_id, principal.tenant_id, pattern),",
        new="                WHERE m.deleted_at IS NULL\n                  AND m.erasure_status != 'erased'\n                  AND idx.content LIKE ?\n                ORDER BY idx.rowid ASC\n                \"\"\",\n                (principal.user_id, pattern),",
    ),
    SecurityMutant(
        mutant_id="M1_06_skip_search_membership_join",
        milestone="M1",
        rel_path="app/messaging.py",
        description="Remove channel_members join from search query leaking private channel hits",
        old="                INNER JOIN channel_members cm\n                    ON cm.channel_id = idx.channel_id AND cm.user_id = ?\n                WHERE idx.tenant_id = ?\n                  AND m.tenant_id = ?\n                  AND m.deleted_at IS NULL\n                  AND m.erasure_status != 'erased'\n                  AND idx.content LIKE ?\n                ORDER BY idx.rowid ASC\n                \"\"\",\n                (principal.user_id, principal.tenant_id, principal.tenant_id, pattern),",
        new="                WHERE idx.tenant_id = ?\n                  AND m.tenant_id = ?\n                  AND m.deleted_at IS NULL\n                  AND m.erasure_status != 'erased'\n                  AND idx.content LIKE ?\n                ORDER BY idx.rowid ASC\n                \"\"\",\n                (principal.tenant_id, principal.tenant_id, pattern),",
    ),
    SecurityMutant(
        mutant_id="M1_07_skip_ws_handshake_membership",
        milestone="M1",
        rel_path="app/main.py",
        description="Accept WebSocket subscriptions without enforcing channel membership or tenant",
        old='        if not channel or channel["tenant_id"] != principal.tenant_id or not member:\n            await websocket.close(code=4403, reason="forbidden_channel_access")\n            return',
        new='        if not channel:\n            await websocket.close(code=4403, reason="forbidden_channel_access")\n            return',
    ),
    # --- Milestone 2: RS256 kid Rotation, Refresh Replay & Live WS Kickout ---
    SecurityMutant(
        mutant_id="M2_01_allow_alg_none_bypass",
        milestone="M2",
        rel_path="app/auth.py",
        description="Accept unsigned alg=none JWTs without verifying cryptographic signature",
        old='        alg = str(header.get("alg") or "")\n        if alg != "RS256":',
        new='        alg = str(header.get("alg") or "")\n        if alg.lower() == "none":\n            return jwt.decode(token, options={"verify_signature": False})\n        if alg != "RS256":',
    ),
    SecurityMutant(
        mutant_id="M2_02_allow_hs256_secret_confusion",
        milestone="M2",
        rel_path="app/auth.py",
        description="Fall back to static HS256 secret verification allowing RS256->HS256 confusion",
        old='        if alg != "RS256":\n            raise HTTPException(\n                status_code=status.HTTP_401_UNAUTHORIZED,\n                detail="Unsupported or disallowed JWT algorithm",\n            )',
        new='        if alg == "HS256":\n            return jwt.decode(token, self.settings.jwt_secret, algorithms=["HS256"])\n        if alg != "RS256":\n            raise HTTPException(\n                status_code=status.HTTP_401_UNAUTHORIZED,\n                detail="Unsupported or disallowed JWT algorithm",\n            )',
    ),
    SecurityMutant(
        mutant_id="M2_03_accept_retired_signing_kid",
        milestone="M2",
        rel_path="app/auth.py",
        description="Continue accepting retired signing keys after multiple rotations",
        old="WHERE kid = ? AND status IN ('active', 'previous')",
        new="WHERE kid = ? AND status IN ('active', 'previous', 'retired')",
    ),
    SecurityMutant(
        mutant_id="M2_04_skip_admin_rbac_key_rotate",
        milestone="M2",
        rel_path="app/auth.py",
        description="Allow non-admin member to rotate asymmetric signing keys",
        old='        if principal.role != "admin":\n            raise HTTPException(\n                status_code=status.HTTP_403_FORBIDDEN,\n                detail="Admin privileges required to rotate signing keys",\n            )',
        new='        if False and principal.role != "admin":\n            raise HTTPException(\n                status_code=status.HTTP_403_FORBIDDEN,\n                detail="Admin privileges required to rotate signing keys",\n            )',
    ),
    SecurityMutant(
        mutant_id="M2_05_skip_refresh_replay_family_revoke",
        milestone="M2",
        rel_path="app/auth.py",
        description="Reject replayed refresh token without revoking descendant family tokens",
        old='        if fam_revoked or row["revoked_at"] is not None or row["used_at"] is not None:\n            # Replay or revoked family reuse detected: revoke the entire token family immediately!\n            self._revoke_family(\n                family_id=family_id,\n                user_id=user_id,\n                tenant_id=tenant_id,\n                reason="refresh_token_replay",\n            )',
        new='        if fam_revoked or row["revoked_at"] is not None or row["used_at"] is not None:\n            if False:\n                self._revoke_family(\n                    family_id=family_id,\n                    user_id=user_id,\n                    tenant_id=tenant_id,\n                    reason="refresh_token_replay",\n                )',
    ),
    SecurityMutant(
        mutant_id="M2_06_skip_access_token_revocation_check",
        milestone="M2",
        rel_path="app/auth.py",
        description="Skip revoked_jtis and revoked_families check in verify_access_token",
        old='        if self.is_token_revoked(jti, family_id):\n            raise HTTPException(\n                status_code=status.HTTP_401_UNAUTHORIZED,\n                detail="Token or session family has been revoked",\n            )',
        new='        if False and self.is_token_revoked(jti, family_id):\n            raise HTTPException(\n                status_code=status.HTTP_401_UNAUTHORIZED,\n                detail="Token or session family has been revoked",\n            )',
    ),
    SecurityMutant(
        mutant_id="M2_07_skip_ws_kick_on_member_removal",
        milestone="M2",
        rel_path="app/main.py",
        description="Do not kick active WebSocket connections when removing a member from a channel",
        old='        kicked = await ws_manager.kick_user_from_channel(\n            cid, uid, code=4403, reason="removed_from_channel"\n        )',
        new="        kicked = 0",
    ),
    SecurityMutant(
        mutant_id="M2_08_skip_ws_kick_on_logout",
        milestone="M2",
        rel_path="app/main.py",
        description="Do not kick active WebSocket connections when a user logs out",
        old='        kicked = await ws_manager.kick_user_family(\n            principal.user_id,\n            family_id=principal.family_id,\n            code=4401,\n            reason="session_revoked",\n        )',
        new="        kicked = 0",
    ),
    SecurityMutant(
        mutant_id="M2_09_skip_ws_kick_on_refresh_replay",
        milestone="M2",
        rel_path="app/main.py",
        description="Do not kick active WebSocket connections on refresh token replay",
        old='            await ws_manager.kick_user_family(\n                exc.user_id,\n                family_id=exc.family_id,\n                code=4401,\n                reason="refresh_token_replay",\n            )',
        new="            pass",
    ),
    # --- Milestone 3: Signed Attachments, Path Traversal & MIME Defense ---
    SecurityMutant(
        mutant_id="M3_01_skip_attachment_hmac_signature",
        milestone="M3",
        rel_path="app/attachments.py",
        description="Skip HMAC-SHA256 signature verification on attachment download",
        old='        if not hmac.compare_digest(expected_sig, sig):\n            raise HTTPException(\n                status_code=status.HTTP_403_FORBIDDEN,\n                detail="Invalid download URL signature",\n            )',
        new='        if False and not hmac.compare_digest(expected_sig, sig):\n            raise HTTPException(\n                status_code=status.HTTP_403_FORBIDDEN,\n                detail="Invalid download URL signature",\n            )',
    ),
    SecurityMutant(
        mutant_id="M3_02_skip_attachment_expiry_check",
        milestone="M3",
        rel_path="app/attachments.py",
        description="Accept expired signed attachment download URLs",
        old='        if int(exp) < int(time.time()):\n            raise HTTPException(\n                status_code=status.HTTP_403_FORBIDDEN,\n                detail="Signed download URL has expired",\n            )',
        new='        if False and int(exp) < int(time.time()):\n            raise HTTPException(\n                status_code=status.HTTP_403_FORBIDDEN,\n                detail="Signed download URL has expired",\n            )',
    ),
    SecurityMutant(
        mutant_id="M3_03_skip_attachment_magic_bytes_validation",
        milestone="M3",
        rel_path="app/attachments.py",
        description="Trust declared MIME type without checking PNG/PDF magic bytes or disguised HTML",
        old="        verified_mime = detect_and_validate_mime(raw_bytes, content_type)",
        new="        verified_mime = content_type",
    ),
    SecurityMutant(
        mutant_id="M3_04_skip_attachment_symlink_guard",
        milestone="M3",
        rel_path="app/attachments.py",
        description="Allow downloading symlinks escaping storage_dir",
        old='        if candidate.is_symlink():\n            raise HTTPException(\n                status_code=status.HTTP_403_FORBIDDEN,\n                detail="Symlink attachment target rejected",\n            )\n        resolved = candidate.resolve()\n        if not resolved.is_relative_to(self.storage_dir):',
        new="        resolved = candidate.resolve()\n        if False and not resolved.is_relative_to(self.storage_dir):",
    ),
    SecurityMutant(
        mutant_id="M3_05_omit_attachment_security_headers",
        milestone="M3",
        rel_path="app/attachments.py",
        description="Omit Content-Disposition: attachment and X-Content-Type-Options: nosniff headers",
        old='        headers = {\n            "Content-Disposition": f\'attachment; filename="{safe_filename}"\',\n            "X-Content-Type-Options": "nosniff",\n        }',
        new="        headers = {}",
    ),
    # --- Milestone 4: SSRF Protection & XSS Sanitization ---
    SecurityMutant(
        mutant_id="M4_01_allow_loopback_and_metadata_ssrf",
        milestone="M4",
        rel_path="app/preview.py",
        description="Allow loopback (127/8, ::1) and cloud metadata (169.254/16) in preview SSRF filter",
        old='    if addr.is_loopback or addr.is_link_local:\n        return True, "loopback_or_link_local_blocked"',
        new='    if addr.is_loopback or addr.is_link_local:\n        return False, ""',
    ),
    SecurityMutant(
        mutant_id="M4_02_allow_rfc1918_and_cgnat_ssrf",
        milestone="M4",
        rel_path="app/preview.py",
        description="Allow RFC1918 private networks and CGNAT (100.64/10) in preview SSRF filter",
        old='    if isinstance(addr, ipaddress.IPv4Address):\n        if addr in _CGNAT_NET or any(addr in net for net in _RFC1918_NETS):\n            return True, "rfc1918_or_cgnat_blocked"',
        new='    if isinstance(addr, ipaddress.IPv4Address):\n        if addr in _CGNAT_NET or any(addr in net for net in _RFC1918_NETS):\n            return False, ""',
    ),
    SecurityMutant(
        mutant_id="M4_03_skip_redirect_hop_revalidation",
        milestone="M4",
        rel_path="app/preview.py",
        description="Validate only hop 0 URL and skip re-validating redirect target URLs",
        old="            pinned_ip = self._validate_url_and_resolve_pinned_ip(current_url)",
        new="            pinned_ip = self._validate_url_and_resolve_pinned_ip(current_url) if hop == 0 else None",
    ),
    SecurityMutant(
        mutant_id="M4_04_skip_dns_rebinding_check_and_pinning",
        milestone="M4",
        rel_path="app/preview.py",
        description="Skip second pre-connect DNS rebinding check and omit resolved_ip pinning",
        old='        # Second resolution check catches immediate DNS rebinding before connect\n        second_ips = self.dns_resolver(hostname)\n        if not second_ips:\n            raise HTTPException(\n                status_code=status.HTTP_403_FORBIDDEN,\n                detail="SSRF blocked: DNS resolution disappeared during rebinding check",\n            )\n        for ip_str in second_ips:\n            blocked, reason = _is_blocked_ip(ip_str)\n            if blocked:\n                raise HTTPException(\n                    status_code=status.HTTP_403_FORBIDDEN,\n                    detail=f"SSRF blocked: DNS rebinding detected ({reason})",\n                )\n\n        return second_ips[0]',
        new="        return None",
    ),
    SecurityMutant(
        mutant_id="M4_05_disable_xss_sanitizer",
        milestone="M4",
        rel_path="app/messaging.py",
        description="Store raw HTML/JS payloads without rich-text XSS sanitization",
        old="            sanitized = sanitize_rich_text(body)",
        new="            sanitized = body",
    ),
    # --- Milestone 5: PII Redaction, Audit Hash Chain & Legal Hold vs Erasure ---
    SecurityMutant(
        mutant_id="M5_01_skip_audit_pii_redaction",
        milestone="M5",
        rel_path="app/compliance.py",
        description="Persist raw unredacted PII inside audit_logs details_json",
        old="        redacted_details = redact_pii_obj(details)",
        new="        redacted_details = details",
    ),
    SecurityMutant(
        mutant_id="M5_02_skip_audit_entry_hash_check",
        milestone="M5",
        rel_path="app/compliance.py",
        description="Skip SHA-256 entry_hash verification inside verify_audit_chain",
        old='            if not hmac.compare_digest(str(row["entry_hash"]), recomputed):',
        new='            if False and not hmac.compare_digest(str(row["entry_hash"]), recomputed):',
    ),
    SecurityMutant(
        mutant_id="M5_03_ignore_legal_hold_during_erasure",
        milestone="M5",
        rel_path="app/compliance.py",
        description="Erase user messages even when covered by an active Legal Hold",
        old='                if self._has_active_legal_hold(\n                    conn, principal.tenant_id, msg["channel_id"], target_user_id\n                ):',
        new="                if False:",
    ),
    SecurityMutant(
        mutant_id="M5_04_skip_search_index_purge_on_erasure",
        milestone="M5",
        rel_path="app/compliance.py",
        description="Leave erased messages stale in message_search_index",
        old='                    conn.execute(\n                        "DELETE FROM message_search_index WHERE message_id = ?",\n                        (msg["id"],),\n                    )',
        new="                    pass",
    ),
    SecurityMutant(
        mutant_id="M5_05_skip_deferred_erasure_on_hold_release",
        milestone="M5",
        rel_path="app/compliance.py",
        description="Release Legal Hold without completing deferred erasure for previously held records",
        old="            for msg in deferred_msgs:",
        new="            for msg in []:",
    ),
]


def _resolve_workspace_dir(task_root: Path) -> Path:
    for candidate in (task_root / "environment" / "workspace", task_root / "workspace"):
        if (candidate / "app" / "main.py").is_file():
            return candidate
    raise FileNotFoundError(
        f"Could not find workspace under {task_root}/environment/workspace or {task_root}/workspace"
    )


def _prepare_solved_workspace(task_root: Path, dest: Path) -> None:
    src_ws = _resolve_workspace_dir(task_root)
    shutil.copytree(
        src_ws,
        dest,
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", ".pytest_cache", "*.sqlite3*"),
    )
    patch_file = task_root / "solution" / "solution.patch"
    if not patch_file.is_file():
        raise FileNotFoundError(f"Missing solution patch: {patch_file}")
    proc = subprocess.run(
        ["patch", "-p1", "--forward", "-d", str(dest)],
        input=patch_file.read_text(encoding="utf-8"),
        text=True,
        capture_output=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Failed applying solution.patch:\n{proc.stdout}\n{proc.stderr}")


def _run_pytest_on_workspace(
    ws_dir: Path,
    task_root: Path,
    cache_dir: Path,
    fail_fast: bool = True,
    marker: str | None = None,
) -> tuple[int, str]:
    cmd = [
        sys.executable,
        "-m",
        "pytest",
        "-q",
        "-c",
        str(task_root / "tests" / "pytest.ini"),
        "-o",
        f"cache_dir={cache_dir}",
    ]
    if fail_fast:
        cmd.append("-x")
    if marker:
        cmd.extend(["-m", marker, str(task_root / "tests" / "test_harbor_verifier.py")])
    else:
        cmd.extend(
            [
                str(ws_dir / "tests" / "test_baseline_im.py"),
                str(task_root / "tests" / "test_harbor_verifier.py"),
            ]
        )
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ws_dir)
    proc = subprocess.run(cmd, cwd=str(ws_dir), env=env, capture_output=True, text=True, timeout=240)
    output = (proc.stdout + "\n" + proc.stderr).strip()
    return proc.returncode, output


def _extract_first_failure(pytest_output: str) -> str:
    for line in pytest_output.splitlines():
        if line.startswith("FAILED "):
            return line.strip()
    for line in reversed(pytest_output.splitlines()):
        if line.strip():
            return line.strip()[:160]
    return ""


def _evaluate_single_mutant(
    mutant: SecurityMutant, solved_base: Path, task_root: Path
) -> dict[str, Any]:
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix=f"mut_{mutant.mutant_id}_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        mut_ws = tmp_path / "ws"
        shutil.copytree(solved_base, mut_ws)
        target_file = mut_ws / mutant.rel_path
        original_src = target_file.read_text(encoding="utf-8")

        applied = mutant.old in original_src
        if not applied:
            return {
                "mutant_id": mutant.mutant_id,
                "milestone": mutant.milestone,
                "file": mutant.rel_path,
                "description": mutant.description,
                "applied": False,
                "compiled": False,
                "killed": False,
                "exit_code": -1,
                "failing_test": "MUTATION_NOT_APPLIED",
                "duration_sec": round(time.monotonic() - t0, 2),
            }

        mutated_src = original_src.replace(mutant.old, mutant.new, 1)
        assert mutated_src != original_src
        target_file.write_text(mutated_src, encoding="utf-8")

        compiled = True
        try:
            py_compile.compile(str(target_file), doraise=True)
        except py_compile.PyCompileError as exc:
            compiled = False
            return {
                "mutant_id": mutant.mutant_id,
                "milestone": mutant.milestone,
                "file": mutant.rel_path,
                "description": mutant.description,
                "applied": True,
                "compiled": False,
                "killed": False,
                "exit_code": -2,
                "failing_test": f"COMPILE_ERROR: {exc}",
                "duration_sec": round(time.monotonic() - t0, 2),
            }

        cache_dir = tmp_path / "pytest_cache"
        # Fast-path target milestone check, followed by full suite if not killed in target milestone
        rc, out = _run_pytest_on_workspace(
            mut_ws,
            task_root,
            cache_dir=cache_dir,
            fail_fast=True,
            marker=mutant.milestone.lower(),
        )
        if rc == 0:
            rc, out = _run_pytest_on_workspace(
                mut_ws, task_root, cache_dir=cache_dir, fail_fast=True, marker=None
            )
        killed = rc != 0
        return {
            "mutant_id": mutant.mutant_id,
            "milestone": mutant.milestone,
            "file": mutant.rel_path,
            "description": mutant.description,
            "applied": True,
            "compiled": compiled,
            "killed": killed,
            "exit_code": rc,
            "failing_test": _extract_first_failure(out) if killed else "SURVIVED",
            "duration_sec": round(time.monotonic() - t0, 2),
        }


def _render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Mutation Testing Report — Problem #17209 (`bibi/im-security-compliance-17209`)",
        "",
        f"- **Generated (UTC)**: `{report['timestamp_utc']}`",
        f"- **Baseline Solved Control Passed**: `{report['solved_control_passed']}`",
        f"- **Total Behavioral Security Mutants**: `{report['total_mutants']}`",
        f"- **Applied & Compiled Cleanly**: `{report['applied_and_compiled']}/{report['total_mutants']}`",
        f"- **Killed**: `{report['killed']}/{report['total_mutants']}`",
        f"- **Survived**: `{report['survived']}`",
        f"- **Kill Rate**: **{report['kill_rate_pct']:.2f}%** (threshold: `>= 92.00%`)",
        f"- **Total Wall Time**: `{report['duration_sec']:.2f}s`",
        "",
        "## Per-Mutant Results",
        "",
        "| # | Mutant ID | Milestone | File | Applied | Compiled | Status | Triggered Verifier Failure | Time (s) |",
        "| :-: | :--- | :-: | :--- | :-: | :-: | :-: | :--- | --: |",
    ]
    for idx, r in enumerate(report["results"], start=1):
        status_label = "KILLED" if r["killed"] else "SURVIVED"
        fail_cell = r["failing_test"].replace("|", "\\|")
        lines.append(
            f"| {idx} | `{r['mutant_id']}` | {r['milestone']} | `{r['file']}` | "
            f"{r['applied']} | {r['compiled']} | **{status_label}** | `{fail_cell}` | {r['duration_sec']:.2f} |"
        )
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run genuine security/compliance mutation tests.")
    parser.add_argument("--task-root", default=".", help="Path to Harbor task package root.")
    parser.add_argument("--output-dir", default=None, help="Directory for mutation_report.{json,md}.")
    parser.add_argument("--workers", type=int, default=4, help="Parallel worker threads.")
    args = parser.parse_args()

    task_root = Path(args.task_root).resolve()
    output_dir = Path(args.output_dir).resolve() if args.output_dir else (task_root / "reports")
    output_dir.mkdir(parents=True, exist_ok=True)

    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="solved_ctrl_17209_") as ctrl_dir:
        ctrl_path = Path(ctrl_dir)
        solved_base = ctrl_path / "ws"
        _prepare_solved_workspace(task_root, solved_base)

        # Control check: patched solved workspace MUST pass 100% before mutating
        ctrl_rc, ctrl_out = _run_pytest_on_workspace(
            solved_base, task_root, cache_dir=ctrl_path / "cache", fail_fast=False
        )
        if ctrl_rc != 0:
            print("ERROR: Solved control workspace failed verifier!", file=sys.stderr)
            print(ctrl_out, file=sys.stderr)
            return 2

        results_by_id: dict[str, dict[str, Any]] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
            futs = {
                pool.submit(_evaluate_single_mutant, m, solved_base, task_root): m.mutant_id
                for m in MUTANTS
            }
            done_count = 0
            for fut in concurrent.futures.as_completed(futs):
                res = fut.result()
                done_count += 1
                results_by_id[res["mutant_id"]] = res
                state = "KILLED" if res["killed"] else "SURVIVED"
                print(
                    f"  [{done_count:02d}/{len(MUTANTS)}] {res['mutant_id']}: {state} ({res['duration_sec']:.1f}s)",
                    flush=True,
                )

    ordered_results = [results_by_id[m.mutant_id] for m in MUTANTS]
    total = len(ordered_results)
    applied_compiled = sum(1 for r in ordered_results if r["applied"] and r["compiled"])
    killed = sum(1 for r in ordered_results if r["applied"] and r["compiled"] and r["killed"])
    survived = total - killed
    kill_rate_pct = (killed / total * 100.0) if total else 0.0
    elapsed = round(time.monotonic() - started, 2)

    report = {
        "task": "bibi/im-security-compliance-17209",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "solved_control_passed": True,
        "total_mutants": total,
        "applied_and_compiled": applied_compiled,
        "killed": killed,
        "survived": survived,
        "kill_rate_pct": round(kill_rate_pct, 2),
        "threshold_pct": 92.0,
        "passed": applied_compiled == total and kill_rate_pct >= 92.0,
        "duration_sec": elapsed,
        "results": ordered_results,
    }

    (output_dir / "mutation_report.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    (output_dir / "mutation_report.md").write_text(
        _render_markdown(report), encoding="utf-8"
    )

    print(
        f"Mutation test complete: {killed}/{total} killed ({kill_rate_pct:.2f}%), "
        f"applied&compiled={applied_compiled}/{total}, wall={elapsed:.2f}s"
    )
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
