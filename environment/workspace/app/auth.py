"""Authentication & token management (Baseline: static HS256, no rotation or replay defense)."""

from __future__ import annotations

import base64
import json
import time
import uuid
from dataclasses import dataclass
from typing import Any

import jwt
from fastapi import HTTPException, status

from app.config import Settings
from app.db import Database, verify_password


@dataclass
class AuthPrincipal:
    user_id: str
    tenant_id: str
    username: str
    role: str
    jti: str
    family_id: str


class AuthService:
    """Baseline JWT service using a single static HS256 secret."""

    def __init__(self, db: Database, settings: Settings) -> None:
        self.db = db
        self.settings = settings

    def authenticate(self, username: str, password: str) -> dict[str, Any]:
        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT id, tenant_id, username, password_hash, role, is_erased FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        if not row or not verify_password(password, row["password_hash"]):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
            )
        family_id = str(uuid.uuid4())
        access_token = self._issue_token(row, token_type="access", family_id=family_id)
        refresh_token = self._issue_token(row, token_type="refresh", family_id=family_id)
        return {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "bearer",
            "user_id": row["id"],
            "tenant_id": row["tenant_id"],
            "role": row["role"],
            "kid": "static-hs256",
        }

    def _issue_token(self, user_row: Any, token_type: str, family_id: str) -> str:
        now = int(time.time())
        ttl = (
            self.settings.access_token_ttl_seconds
            if token_type == "access"
            else self.settings.refresh_token_ttl_seconds
        )
        payload = {
            "sub": user_row["id"],
            "tid": user_row["tenant_id"],
            "username": user_row["username"],
            "role": user_row["role"],
            "type": token_type,
            "jti": str(uuid.uuid4()),
            "fam": family_id,
            "iat": now,
            "exp": now + ttl,
        }
        return jwt.encode(
            payload,
            self.settings.jwt_secret,
            algorithm="HS256",
            headers={"kid": "static-hs256"},
        )

    def verify_access_token(self, token: str) -> AuthPrincipal:
        try:
            header = jwt.get_unverified_header(token)
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Malformed token",
            ) from exc

        # Baseline flaw: accepts alg=none without verifying signature!
        if str(header.get("alg", "")).lower() == "none":
            try:
                payload = jwt.decode(token, options={"verify_signature": False})
            except Exception as exc:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid token payload",
                ) from exc
        else:
            try:
                payload = jwt.decode(
                    token,
                    self.settings.jwt_secret,
                    algorithms=["HS256"],
                )
            except Exception as exc:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid or expired token",
                ) from exc

        if payload.get("type") != "access":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Expected access token",
            )

        return AuthPrincipal(
            user_id=str(payload["sub"]),
            tenant_id=str(payload["tid"]),
            username=str(payload.get("username", "")),
            role=str(payload.get("role", "member")),
            jti=str(payload.get("jti", "")),
            family_id=str(payload.get("fam", "")),
        )

    def refresh_tokens(self, refresh_token: str) -> dict[str, Any]:
        # Baseline flaw: does not track single-use refresh tokens or revoke replay families.
        try:
            payload = jwt.decode(
                refresh_token,
                self.settings.jwt_secret,
                algorithms=["HS256"],
            )
        except Exception as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid refresh token",
            ) from exc

        if payload.get("type") != "refresh":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Expected refresh token",
            )

        with self.db.connect() as conn:
            row = conn.execute(
                "SELECT id, tenant_id, username, role FROM users WHERE id = ?",
                (payload["sub"],),
            ).fetchone()
        if not row:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")

        family_id = str(payload.get("fam") or uuid.uuid4())
        return {
            "access_token": self._issue_token(row, "access", family_id),
            "refresh_token": self._issue_token(row, "refresh", family_id),
            "token_type": "bearer",
            "kid": "static-hs256",
        }

    def logout(self, principal: AuthPrincipal) -> dict[str, Any]:
        # Baseline flaw: stateless no-op; does not revoke JTI or kick WebSocket sessions.
        return {"status": "logged_out", "revoked_ws_connections": 0}

    def rotate_signing_key(self, principal: AuthPrincipal, retire_previous: bool = False) -> dict[str, Any]:
        # Baseline flaw: static HS256 secret cannot rotate asymmetric keys and skips admin check.
        return {
            "active_kid": "static-hs256",
            "previous_kid": None,
            "algorithm": "HS256",
            "rotated": False,
        }

    def get_public_jwks(self) -> dict[str, Any]:
        return {"keys": []}
