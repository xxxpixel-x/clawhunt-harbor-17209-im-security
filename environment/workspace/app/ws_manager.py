"""WebSocket connection hub (Baseline: lacks membership re-checks and live kickout)."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from fastapi import WebSocket


@dataclass
class WSConnection:
    websocket: WebSocket
    channel_id: str
    user_id: str
    tenant_id: str
    jti: str
    family_id: str


class WSManager:
    """In-memory WebSocket channel room hub."""

    def __init__(self) -> None:
        self._rooms: dict[str, list[WSConnection]] = defaultdict(list)

    async def connect(self, conn: WSConnection) -> None:
        await conn.websocket.accept()
        self._rooms[conn.channel_id].append(conn)

    def disconnect(self, conn: WSConnection) -> None:
        room = self._rooms.get(conn.channel_id)
        if room and conn in room:
            room.remove(conn)

    def active_connection_count(self, channel_id: str | None = None) -> int:
        if channel_id is not None:
            return len(self._rooms.get(channel_id, []))
        return sum(len(conns) for conns in self._rooms.values())

    async def broadcast_to_channel(
        self,
        channel_id: str,
        tenant_id: str,
        event: dict[str, Any],
        db: Any = None,
        auth_service: Any = None,
    ) -> int:
        # Baseline flaw: broadcasts blindly without checking tenant, channel membership, or revocation.
        delivered = 0
        for conn in list(self._rooms.get(channel_id, [])):
            try:
                await conn.websocket.send_json(event)
                delivered += 1
            except Exception:
                self.disconnect(conn)
        return delivered

    async def kick_user_from_channel(
        self, channel_id: str, user_id: str, code: int = 4403, reason: str = "removed"
    ) -> int:
        # Baseline flaw: does not kick active WebSocket sessions on member removal.
        return 0

    async def kick_user_family(
        self, user_id: str, family_id: str | None = None, code: int = 4401, reason: str = "revoked"
    ) -> int:
        # Baseline flaw: does not kick active WebSocket sessions on logout or replay.
        return 0
