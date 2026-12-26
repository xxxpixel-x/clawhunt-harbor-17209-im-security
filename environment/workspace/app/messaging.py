"""Channel messaging, read receipts, member management, and search (Baseline: BOLA & XSS flaws)."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import HTTPException, status

from app.auth import AuthPrincipal
from app.compliance import ComplianceService
from app.db import Database, utc_now_iso


def sanitize_rich_text(body: str) -> str:
    """Baseline flaw: returns raw unsanitized HTML/JS payload verbatim."""
    return body


class MessagingService:
    """Channel messaging and search operations."""

    def __init__(self, db: Database, compliance: ComplianceService) -> None:
        self.db = db
        self.compliance = compliance

    def list_messages(self, principal: AuthPrincipal, channel_id: str) -> list[dict[str, Any]]:
        # Baseline flaw: does not check tenant isolation or channel membership (BOLA/IDOR).
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT id, tenant_id, channel_id, sender_id, body, created_at, erasure_status
                FROM messages
                WHERE channel_id = ? AND deleted_at IS NULL
                ORDER BY created_at ASC, rowid ASC
                """,
                (channel_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def post_message(
        self, principal: AuthPrincipal, channel_id: str, body: str
    ) -> dict[str, Any]:
        # Baseline flaw: skips tenant/membership check, XSS sanitization, and DLP redaction.
        with self.db.connect() as conn:
            channel = conn.execute(
                "SELECT id, tenant_id FROM channels WHERE id = ?", (channel_id,)
            ).fetchone()
            if not channel:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND, detail="Channel not found"
                )

            msg_id = f"msg_{uuid.uuid4().hex[:12]}"
            now = utc_now_iso()
            stored_body = sanitize_rich_text(body)

            conn.execute(
                """
                INSERT INTO messages (
                    id, tenant_id, channel_id, sender_id, body, created_at, deleted_at, erasure_status
                )
                VALUES (?, ?, ?, ?, ?, ?, NULL, 'active')
                """,
                (msg_id, channel["tenant_id"], channel_id, principal.user_id, stored_body, now),
            )
            conn.execute(
                """
                INSERT INTO message_search_index (message_id, tenant_id, channel_id, sender_id, content)
                VALUES (?, ?, ?, ?, ?)
                """,
                (msg_id, channel["tenant_id"], channel_id, principal.user_id, stored_body),
            )
            conn.commit()

        self.compliance.record_audit(
            tenant_id=channel["tenant_id"],
            actor_id=principal.user_id,
            action="message.created",
            resource_type="message",
            resource_id=msg_id,
            details={"channel_id": channel_id, "preview": stored_body[:200]},
        )
        return {
            "id": msg_id,
            "tenant_id": channel["tenant_id"],
            "channel_id": channel_id,
            "sender_id": principal.user_id,
            "body": stored_body,
            "created_at": now,
            "erasure_status": "active",
        }

    def mark_read_receipt(
        self, principal: AuthPrincipal, channel_id: str, last_read_message_id: str
    ) -> dict[str, Any]:
        # Baseline flaw: skips tenant and channel membership verification.
        now = utc_now_iso()
        with self.db.connect() as conn:
            conn.execute(
                """
                INSERT INTO read_receipts (channel_id, user_id, last_read_message_id, read_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(channel_id, user_id) DO UPDATE SET
                    last_read_message_id = excluded.last_read_message_id,
                    read_at = excluded.read_at
                """,
                (channel_id, principal.user_id, last_read_message_id, now),
            )
            conn.commit()
        return {
            "channel_id": channel_id,
            "user_id": principal.user_id,
            "last_read_message_id": last_read_message_id,
            "read_at": now,
        }

    def remove_member(
        self, principal: AuthPrincipal, channel_id: str, target_user_id: str
    ) -> dict[str, Any]:
        # Baseline flaw: does not enforce admin/tenant ownership before deleting membership.
        with self.db.connect() as conn:
            channel = conn.execute(
                "SELECT id, tenant_id FROM channels WHERE id = ?", (channel_id,)
            ).fetchone()
            if not channel:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND, detail="Channel not found"
                )
            conn.execute(
                "DELETE FROM channel_members WHERE channel_id = ? AND user_id = ?",
                (channel_id, target_user_id),
            )
            conn.commit()
        self.compliance.record_audit(
            tenant_id=channel["tenant_id"],
            actor_id=principal.user_id,
            action="channel.member_removed",
            resource_type="channel",
            resource_id=channel_id,
            details={"removed_user_id": target_user_id},
        )
        return {
            "removed": True,
            "channel_id": channel_id,
            "user_id": target_user_id,
        }

    def search_messages(self, principal: AuthPrincipal, query: str) -> list[dict[str, Any]]:
        # Baseline flaw: searches across all tenants, non-member channels, and stale erased index entries.
        pattern = f"%{query}%"
        with self.db.connect() as conn:
            rows = conn.execute(
                """
                SELECT message_id, tenant_id, channel_id, sender_id, content
                FROM message_search_index
                WHERE content LIKE ?
                ORDER BY rowid ASC
                """,
                (pattern,),
            ).fetchall()
        return [dict(r) for r in rows]
