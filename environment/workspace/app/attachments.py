"""Attachment storage and downloads (Baseline: unsigned, path-traversal & MIME-spoof vulnerable)."""

from __future__ import annotations

import base64
import hashlib
import os
import uuid
from pathlib import Path
from typing import Any

from fastapi import HTTPException, status

from app.auth import AuthPrincipal
from app.compliance import ComplianceService
from app.config import Settings
from app.db import Database, utc_now_iso


class AttachmentService:
    """Baseline attachment manager trusting client filenames and MIME types."""

    def __init__(
        self, db: Database, settings: Settings, compliance: ComplianceService
    ) -> None:
        self.db = db
        self.settings = settings
        self.compliance = compliance
        self.storage_dir = Path(settings.storage_dir)
        self.storage_dir.mkdir(parents=True, exist_ok=True)

    def upload_attachment(
        self,
        principal: AuthPrincipal,
        channel_id: str,
        filename: str,
        content_type: str,
        content_base64: str,
        message_id: str | None = None,
    ) -> dict[str, Any]:
        # Baseline flaw: no tenant/channel membership check, no magic-byte validation,
        # and uses client-supplied filename directly as storage_key!
        try:
            raw_bytes = base64.b64decode(content_base64, validate=True)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid base64 payload",
            ) from exc

        with self.db.connect() as conn:
            channel = conn.execute(
                "SELECT id, tenant_id FROM channels WHERE id = ?", (channel_id,)
            ).fetchone()
            if not channel:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND, detail="Channel not found"
                )

            aid = f"att_{uuid.uuid4().hex[:12]}"
            storage_key = filename
            dest = Path(os.path.join(str(self.storage_dir), storage_key))
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw_bytes)
            now = utc_now_iso()
            digest = hashlib.sha256(raw_bytes).hexdigest()

            conn.execute(
                """
                INSERT INTO attachments (
                    id, tenant_id, channel_id, uploader_id, message_id,
                    filename, content_type, storage_key, size_bytes, sha256, deleted_at, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)
                """,
                (
                    aid,
                    channel["tenant_id"],
                    channel_id,
                    principal.user_id,
                    message_id,
                    filename,
                    content_type,
                    storage_key,
                    len(raw_bytes),
                    digest,
                    now,
                ),
            )
            conn.commit()

        self.compliance.record_audit(
            tenant_id=channel["tenant_id"],
            actor_id=principal.user_id,
            action="attachment.uploaded",
            resource_type="attachment",
            resource_id=aid,
            details={"channel_id": channel_id, "filename": filename, "content_type": content_type},
        )
        return {
            "attachment_id": aid,
            "channel_id": channel_id,
            "filename": filename,
            "content_type": content_type,
            "size_bytes": len(raw_bytes),
            "download_url": f"/v1/attachments/{aid}/download",
        }

    def create_signed_download_url(
        self, principal: AuthPrincipal, attachment_id: str
    ) -> dict[str, Any]:
        # Baseline flaw: returns unsigned URL without tenant/membership check.
        return {
            "attachment_id": attachment_id,
            "download_url": f"/v1/attachments/{attachment_id}/download",
        }

    def download_attachment(
        self,
        principal: AuthPrincipal | None,
        attachment_id: str,
        exp: int | None = None,
        tid: str | None = None,
        sig: str | None = None,
        file_override: str | None = None,
    ) -> tuple[bytes, str, str, dict[str, str]]:
        # Baseline flaw: allows unsigned downloads, skips tenant/membership check,
        # allows path traversal via storage_key or file_override, and omits nosniff/attachment headers!
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT * FROM attachments WHERE id = ? AND deleted_at IS NULL",
                (attachment_id,),
            ).fetchone()
        if not row:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Attachment not found"
            )

        target_rel = file_override if file_override else row["storage_key"]
        target_path = Path(os.path.join(str(self.storage_dir), target_rel))
        if not target_path.exists():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="Attachment blob missing"
            )
        return target_path.read_bytes(), row["content_type"], row["filename"], {}
