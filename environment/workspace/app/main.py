"""FastAPI HTTP + WebSocket entrypoint for the Enterprise IM service."""

from __future__ import annotations

from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Response, WebSocket, WebSocketDisconnect, status
from pydantic import BaseModel, Field

from app import __version__
from app.attachments import AttachmentService
from app.auth import AuthPrincipal, AuthService
from app.compliance import ComplianceService
from app.config import Settings
from app.db import Database
from app.messaging import MessagingService
from app.preview import PreviewService
from app.ws_manager import WSConnection, WSManager


class LoginRequest(BaseModel):
    username: str
    password: str


class RefreshRequest(BaseModel):
    refresh_token: str


class RotateKeyRequest(BaseModel):
    retire_previous: bool = False


class CreateMessageRequest(BaseModel):
    body: str = Field(min_length=1, max_length=8000)


class ReadReceiptRequest(BaseModel):
    last_read_message_id: str


class AttachmentUploadRequest(BaseModel):
    channel_id: str
    filename: str
    content_type: str
    content_base64: str
    message_id: str | None = None


class PreviewRequest(BaseModel):
    url: str


class LegalHoldRequest(BaseModel):
    scope_type: str
    scope_id: str
    reason: str = Field(min_length=1, max_length=1000)


class ReleaseLegalHoldBody(BaseModel):
    hold_id: str


class DLPPolicyRequest(BaseModel):
    dlp_redact_messages: bool


def _extract_bearer(authorization: str | None) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing bearer token",
        )
    return authorization.split(" ", 1)[1].strip()


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or Settings()
    db = Database(cfg.db_path, cfg.storage_dir)
    compliance = ComplianceService(db, cfg)
    auth = AuthService(db, cfg)
    ws_manager = WSManager()
    messaging = MessagingService(db, compliance)
    attachments = AttachmentService(db, cfg, compliance)
    preview = PreviewService(cfg)

    api = FastAPI(title="Meridian Enterprise IM", version=__version__)
    api.state.settings = cfg
    api.state.db = db
    api.state.auth = auth
    api.state.ws_manager = ws_manager
    api.state.messaging = messaging
    api.state.attachments = attachments
    api.state.preview_service = preview
    api.state.compliance = compliance

    def get_current_user(authorization: str | None = Header(default=None)) -> AuthPrincipal:
        token = _extract_bearer(authorization)
        return auth.verify_access_token(token)

    def get_optional_user(authorization: str | None = Header(default=None)) -> AuthPrincipal | None:
        if not authorization:
            return None
        token = _extract_bearer(authorization)
        return auth.verify_access_token(token)

    @api.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "enterprise-im", "version": __version__}

    @api.post("/v1/auth/login")
    def login(req: LoginRequest) -> dict[str, Any]:
        return auth.authenticate(req.username, req.password)

    @api.post("/v1/auth/refresh")
    async def refresh(req: RefreshRequest) -> dict[str, Any]:
        return auth.refresh_tokens(req.refresh_token)

    @api.post("/v1/auth/logout")
    async def logout(principal: AuthPrincipal = Depends(get_current_user)) -> dict[str, Any]:
        return auth.logout(principal)

    @api.get("/v1/auth/jwks")
    def jwks() -> dict[str, Any]:
        return auth.get_public_jwks()

    @api.post("/v1/admin/keys/rotate")
    def rotate_keys(
        req: RotateKeyRequest | None = None,
        principal: AuthPrincipal = Depends(get_current_user),
    ) -> dict[str, Any]:
        retire_previous = req.retire_previous if req else False
        return auth.rotate_signing_key(principal, retire_previous=retire_previous)

    @api.get("/v1/channels/{cid}/messages")
    def list_messages(
        cid: str, principal: AuthPrincipal = Depends(get_current_user)
    ) -> dict[str, Any]:
        return {"channel_id": cid, "messages": messaging.list_messages(principal, cid)}

    @api.post("/v1/channels/{cid}/messages", status_code=status.HTTP_201_CREATED)
    async def post_message(
        cid: str,
        req: CreateMessageRequest,
        principal: AuthPrincipal = Depends(get_current_user),
    ) -> dict[str, Any]:
        msg = messaging.post_message(principal, cid, req.body)
        await ws_manager.broadcast_to_channel(
            channel_id=cid,
            tenant_id=msg["tenant_id"],
            event={"type": "message.created", "message": msg},
            db=db,
            auth_service=auth,
        )
        return msg

    @api.post("/v1/channels/{cid}/read-receipts")
    def read_receipt(
        cid: str,
        req: ReadReceiptRequest,
        principal: AuthPrincipal = Depends(get_current_user),
    ) -> dict[str, Any]:
        return messaging.mark_read_receipt(principal, cid, req.last_read_message_id)

    @api.delete("/v1/channels/{cid}/members/{uid}")
    async def remove_member(
        cid: str,
        uid: str,
        principal: AuthPrincipal = Depends(get_current_user),
    ) -> dict[str, Any]:
        result = messaging.remove_member(principal, cid, uid)
        kicked = await ws_manager.kick_user_from_channel(
            cid, uid, code=4403, reason="removed_from_channel"
        )
        result["kicked_ws_connections"] = kicked
        return result

    @api.get("/v1/search")
    def search(
        q: str = Query(min_length=1, max_length=200),
        principal: AuthPrincipal = Depends(get_current_user),
    ) -> dict[str, Any]:
        return {"query": q, "results": messaging.search_messages(principal, q)}

    @api.post("/v1/attachments", status_code=status.HTTP_201_CREATED)
    def upload_attachment(
        req: AttachmentUploadRequest,
        principal: AuthPrincipal = Depends(get_current_user),
    ) -> dict[str, Any]:
        return attachments.upload_attachment(
            principal=principal,
            channel_id=req.channel_id,
            filename=req.filename,
            content_type=req.content_type,
            content_base64=req.content_base64,
            message_id=req.message_id,
        )

    @api.post("/v1/attachments/{aid}/sign")
    def sign_attachment(
        aid: str,
        principal: AuthPrincipal = Depends(get_current_user),
    ) -> dict[str, Any]:
        return attachments.create_signed_download_url(principal, aid)

    @api.get("/v1/attachments/{aid}/download")
    def download_attachment(
        aid: str,
        exp: int | None = Query(default=None),
        tid: str | None = Query(default=None),
        sig: str | None = Query(default=None),
        file: str | None = Query(default=None),
        principal: AuthPrincipal | None = Depends(get_optional_user),
    ) -> Response:
        data, content_type, _filename, extra_headers = attachments.download_attachment(
            principal=principal,
            attachment_id=aid,
            exp=exp,
            tid=tid,
            sig=sig,
            file_override=file,
        )
        return Response(content=data, media_type=content_type, headers=extra_headers)

    @api.post("/v1/preview")
    def create_preview(
        req: PreviewRequest,
        principal: AuthPrincipal = Depends(get_current_user),
    ) -> dict[str, Any]:
        return preview.fetch_preview(req.url)

    @api.put("/v1/compliance/dlp-policy")
    def update_dlp_policy(
        req: DLPPolicyRequest,
        principal: AuthPrincipal = Depends(get_current_user),
    ) -> dict[str, Any]:
        return compliance.set_dlp_policy(principal, req.dlp_redact_messages)

    @api.post("/v1/compliance/legal-holds", status_code=status.HTTP_201_CREATED)
    def create_legal_hold(
        req: LegalHoldRequest,
        principal: AuthPrincipal = Depends(get_current_user),
    ) -> dict[str, Any]:
        return compliance.create_legal_hold(principal, req.scope_type, req.scope_id, req.reason)

    @api.delete("/v1/compliance/legal-holds/{hold_id}")
    def release_legal_hold_path(
        hold_id: str,
        principal: AuthPrincipal = Depends(get_current_user),
    ) -> dict[str, Any]:
        return compliance.release_legal_hold(principal, hold_id)

    @api.delete("/v1/compliance/legal-holds")
    def release_legal_hold_query(
        hold_id: str | None = Query(default=None),
        req: ReleaseLegalHoldBody | None = None,
        principal: AuthPrincipal = Depends(get_current_user),
    ) -> dict[str, Any]:
        target_id = hold_id or (req.hold_id if req else None)
        if not target_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="hold_id is required"
            )
        return compliance.release_legal_hold(principal, target_id)

    @api.post("/v1/compliance/erasure/{uid}")
    async def erase_user(
        uid: str,
        principal: AuthPrincipal = Depends(get_current_user),
    ) -> dict[str, Any]:
        return compliance.execute_user_erasure(principal, uid)

    @api.get("/v1/compliance/audit/logs")
    def list_audit_logs(
        principal: AuthPrincipal = Depends(get_current_user),
    ) -> dict[str, Any]:
        return {"entries": compliance.list_audit_logs(principal)}

    @api.get("/v1/compliance/audit/verify")
    def verify_audit(
        principal: AuthPrincipal = Depends(get_current_user),
    ) -> dict[str, Any]:
        return compliance.verify_audit_chain(principal)

    @api.websocket("/ws/channels/{cid}")
    async def channel_websocket(
        websocket: WebSocket,
        cid: str,
        token: str | None = Query(default=None),
    ) -> None:
        raw_token = token
        if not raw_token:
            auth_header = websocket.headers.get("authorization", "")
            if auth_header.lower().startswith("bearer "):
                raw_token = auth_header.split(" ", 1)[1].strip()
        if not raw_token:
            await websocket.close(code=4401, reason="missing_token")
            return
        try:
            principal = auth.verify_access_token(raw_token)
        except HTTPException:
            await websocket.close(code=4401, reason="invalid_token")
            return

        # Baseline flaw: accepts connection without checking tenant or channel membership!
        conn = WSConnection(
            websocket=websocket,
            channel_id=cid,
            user_id=principal.user_id,
            tenant_id=principal.tenant_id,
            jti=principal.jti,
            family_id=principal.family_id,
        )
        await ws_manager.connect(conn)
        try:
            while True:
                msg_text = await websocket.receive_text()
                if msg_text == "ping":
                    await websocket.send_json({"type": "pong"})
        except WebSocketDisconnect:
            ws_manager.disconnect(conn)
        finally:
            ws_manager.disconnect(conn)

    return api


app = create_app()
