"""Compliance governance (Baseline: unredacted flat audit log, naive erasure ignoring Legal Hold)."""

from __future__ import annotations

import json
import uuid
from pathlib import Path
from typing import Any

from fastapi import HTTPException, status

from app.auth import AuthPrincipal
from app.config import Settings
from app.db import Database, utc_now_iso


def redact_pii_text(text: str) -> str:
    """Baseline flaw: does not redact synthetic PII."""
    return text


class ComplianceService:
    """Audit logging, DLP policy, Legal Hold, and user erasure operations."""

    def __init__(self, db: Database, settings: Settings) -> None:
        self.db = db
        self.settings = settings
        self.storage_dir = Path(settings.storage_dir)

    def record_audit(
        self,
        tenant_id: str,
        actor_id: str,
        action: str,
        resource_type: str,
        resource_id: str,
        details: dict[str, Any],
    ) -> str:
        # Baseline flaw: flat unchained audit log with raw unredacted details.
        entry_id = f"aud_{uuid.uuid4().hex[:12]}"
        now = utc_now_iso()
        details_json = json.dumps(details, sort_keys=True)
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (
                    id, tenant_id, actor_id, action, resource_type, resource_id,
                    details_json, created_at, prev_hash, entry_hash
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', '')
                """,
                (entry_id, tenant_id, actor_id, action, resource_type, resource_id, details_json, now),
            )
            conn.commit()
        return entry_id

    def list_audit_logs(self, principal: AuthPrincipal) -> list[dict[str, Any]]:
        # Baseline flaw: returns all tenants' audit logs without role or tenant check.
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT seq, id, tenant_id, actor_id, action, resource_type, resource_id,
                       details_json, created_at, prev_hash, entry_hash
                FROM audit_logs
                ORDER BY seq ASC
                """
            ).fetchall()
        return [dict(r) for r in rows]

    def verify_audit_chain(self, principal: AuthPrincipal) -> dict[str, Any]:
        # Baseline flaw: blindly reports valid=True without checking hash integrity.
        with self.db.connect() as conn:
            count = conn.execute("SELECT COUNT(*) FROM audit_logs").fetchone()[0]
        return {
            "valid": True,
            "checked_entries": int(count),
            "head_hash": "",
            "first_invalid_seq": None,
            "error": None,
        }

    def set_dlp_policy(self, principal: AuthPrincipal, dlp_redact_messages: bool) -> dict[str, Any]:
        with self.db.connect() as conn:
            conn.execute(
                "UPDATE tenants SET dlp_redact_messages = ? WHERE id = ?",
                (1 if dlp_redact_messages else 0, principal.tenant_id),
            )
            conn.commit()
        return {
            "tenant_id": principal.tenant_id,
            "dlp_redact_messages": bool(dlp_redact_messages),
        }

    def create_legal_hold(
        self,
        principal: AuthPrincipal,
        scope_type: str,
        scope_id: str,
        reason: str,
    ) -> dict[str, Any]:
        hold_id = f"hold_{uuid.uuid4().hex[:12]}"
        now = utc_now_iso()
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO legal_holds (
                    id, tenant_id, scope_type, scope_id, reason, created_by, active, created_at, released_at
                )
                VALUES (?, ?, ?, ?, ?, ?, 1, ?, NULL)
                """,
                (hold_id, principal.tenant_id, scope_type, scope_id, reason, principal.user_id, now),
            )
            conn.commit()
        self.record_audit(
            tenant_id=principal.tenant_id,
            actor_id=principal.user_id,
            action="compliance.legal_hold_created",
            resource_type="legal_hold",
            resource_id=hold_id,
            details={"scope_type": scope_type, "scope_id": scope_id, "reason": reason},
        )
        return {
            "hold_id": hold_id,
            "tenant_id": principal.tenant_id,
            "scope_type": scope_type,
            "scope_id": scope_id,
            "active": True,
            "created_at": now,
        }

    def release_legal_hold(self, principal: AuthPrincipal, hold_id: str) -> dict[str, Any]:
        now = utc_now_iso()
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT id, tenant_id FROM legal_holds WHERE id = ?", (hold_id,)
            ).fetchone()
            if not row:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND, detail="Legal hold not found"
                )
            conn.execute(
                "UPDATE legal_holds SET active = 0, released_at = ? WHERE id = ?",
                (now, hold_id),
            )
            conn.commit()
        self.record_audit(
            tenant_id=row["tenant_id"],
            actor_id=principal.user_id,
            action="compliance.legal_hold_released",
            resource_type="legal_hold",
            resource_id=hold_id,
            details={"hold_id": hold_id},
        )
        return {
            "hold_id": hold_id,
            "active": False,
            "deferred_erased_messages": 0,
            "deleted_blobs": 0,
        }

    def execute_user_erasure(self, principal: AuthPrincipal, target_user_id: str) -> dict[str, Any]:
        # Baseline flaw: ignores active Legal Holds, leaves message_search_index stale,
        # skips tenant/role enforcement, and fails to clean up unreferenced attachment blobs.
        now = utc_now_iso()
        with self.db.connect() as conn:
            user = conn.execute(
                "SELECT id, tenant_id FROM users WHERE id = ?", (target_user_id,)
            ).fetchone()
            if not user:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND, detail="User not found"
                )
            cur = conn.execute(
                """
                UPDATE messages
                SET deleted_at = ?, erasure_status = 'erased'
                WHERE sender_id = ? AND deleted_at IS NULL
                """,
                (now, target_user_id),
            )
            erased_count = cur.rowcount
            conn.execute("UPDATE users SET is_erased = 1 WHERE id = ?", (target_user_id,))
            conn.commit()

        self.record_audit(
            tenant_id=user["tenant_id"],
            actor_id=principal.user_id,
            action="compliance.erasure_executed",
            resource_type="user",
            resource_id=target_user_id,
            details={"erased_messages": erased_count, "deferred_messages": 0},
        )
        return {
            "user_id": target_user_id,
            "status": "completed",
            "erased_messages": erased_count,
            "deferred_messages": 0,
            "deleted_blobs": 0,
        }
