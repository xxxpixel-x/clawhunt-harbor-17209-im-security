"""Pre-existing functional regression tests for the Meridian Enterprise IM service.

All tests in this suite MUST continue passing 100% after security hardening and
compliance transformation (zero functional regressions).
"""

from __future__ import annotations

import base64
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    settings = Settings(
        db_path=str(tmp_path / "im.sqlite3"),
        storage_dir=str(tmp_path / "attachments"),
    )
    app = create_app(settings)
    with TestClient(app) as tc:
        yield tc


def _login(client: TestClient, username: str, password: str) -> dict:
    resp = client.post(
        "/v1/auth/login", json={"username": username, "password": password}
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def _auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_health_and_login_flow(client: TestClient) -> None:
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    auth_data = _login(client, "alice", "AlicePass!2026")
    assert auth_data["user_id"] == "u_alpha_alice"
    assert auth_data["tenant_id"] == "tenant_alpha"
    assert auth_data["access_token"]
    assert auth_data["refresh_token"]


def test_refresh_token_flow(client: TestClient) -> None:
    auth_data = _login(client, "alice", "AlicePass!2026")
    refreshed = client.post(
        "/v1/auth/refresh", json={"refresh_token": auth_data["refresh_token"]}
    )
    assert refreshed.status_code == 200, refreshed.text
    body = refreshed.json()
    assert body["access_token"]
    assert body["refresh_token"]

    msgs = client.get(
        "/v1/channels/ch_alpha_general/messages",
        headers=_auth_header(body["access_token"]),
    )
    assert msgs.status_code == 200


def test_post_and_list_channel_messages(client: TestClient) -> None:
    alice = _login(client, "alice", "AlicePass!2026")
    headers = _auth_header(alice["access_token"])

    created = client.post(
        "/v1/channels/ch_alpha_general/messages",
        headers=headers,
        json={"body": "Sprint 14 release checklist is ready for review."},
    )
    assert created.status_code == 201, created.text
    msg = created.json()
    assert msg["channel_id"] == "ch_alpha_general"
    assert "Sprint 14 release checklist" in msg["body"]

    listed = client.get("/v1/channels/ch_alpha_general/messages", headers=headers)
    assert listed.status_code == 200
    bodies = [m["body"] for m in listed.json()["messages"]]
    assert any("Sprint 14 release checklist" in b for b in bodies)


def test_read_receipt_recording(client: TestClient) -> None:
    alice = _login(client, "alice", "AlicePass!2026")
    headers = _auth_header(alice["access_token"])

    resp = client.post(
        "/v1/channels/ch_alpha_general/read-receipts",
        headers=headers,
        json={"last_read_message_id": "msg_alpha_1"},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["channel_id"] == "ch_alpha_general"
    assert data["user_id"] == "u_alpha_alice"
    assert data["last_read_message_id"] == "msg_alpha_1"


def test_authorized_message_search(client: TestClient) -> None:
    alice = _login(client, "alice", "AlicePass!2026")
    headers = _auth_header(alice["access_token"])

    client.post(
        "/v1/channels/ch_alpha_general/messages",
        headers=headers,
        json={"body": "Deployment milestone Obsidian42 completed cleanly."},
    )

    resp = client.get("/v1/search", params={"q": "Obsidian42"}, headers=headers)
    assert resp.status_code == 200, resp.text
    results = resp.json()["results"]
    assert len(results) >= 1
    assert any("Obsidian42" in r["content"] for r in results)


def test_attachment_upload_and_download(client: TestClient) -> None:
    alice = _login(client, "alice", "AlicePass!2026")
    headers = _auth_header(alice["access_token"])

    payload = b"Quarter 4 architecture notes - plain text document.\n"
    upload = client.post(
        "/v1/attachments",
        headers=headers,
        json={
            "channel_id": "ch_alpha_general",
            "filename": "q4_notes.txt",
            "content_type": "text/plain",
            "content_base64": base64.b64encode(payload).decode("ascii"),
        },
    )
    assert upload.status_code == 201, upload.text
    upload_data = upload.json()
    assert upload_data["attachment_id"]
    assert upload_data["download_url"]

    dl = client.get(upload_data["download_url"], headers=headers)
    assert dl.status_code == 200, dl.text
    assert dl.content == payload


def test_websocket_channel_broadcast(client: TestClient) -> None:
    alice = _login(client, "alice", "AlicePass!2026")
    bob = _login(client, "bob", "BobPass!2026")

    with client.websocket_connect(
        f"/ws/channels/ch_alpha_general?token={bob['access_token']}"
    ) as ws:
        ws.send_text("ping")
        assert ws.receive_json() == {"type": "pong"}

        post_resp = client.post(
            "/v1/channels/ch_alpha_general/messages",
            headers=_auth_header(alice["access_token"]),
            json={"body": "Live WebSocket broadcast check!"},
        )
        assert post_resp.status_code == 201

        event = ws.receive_json()
        assert event["type"] == "message.created"
        assert "Live WebSocket broadcast check!" in event["message"]["body"]


def test_allowed_public_link_preview(client: TestClient) -> None:
    alice = _login(client, "alice", "AlicePass!2026")
    headers = _auth_header(alice["access_token"])

    resp = client.post(
        "/v1/preview",
        headers=headers,
        json={"url": "https://docs.example.test/guide"},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["title"] == "Meridian Engineering Guide"
    assert "architecture" in data["description"].lower()
