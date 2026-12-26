"""Independent black-box Harbor security & compliance verification suite for Problem #17209.

Covers all 5 milestones:
  - M1: Multi-Tenant RBAC/ABAC & BOLA/IDOR Defense (REST, Search, Attachments, WebSocket)
  - M2: Asymmetric RS256 kid Rotation, Refresh Replay Family Revocation & Live WS Kickout
  - M3: Signed Attachment Downloads (HMAC-SHA256), Path Traversal/Symlink & Magic-Byte MIME Defense
  - M4: Offline-Deterministic SSRF / DNS Rebinding / Redirect Hop Protection & Rich-Text XSS Sanitization
  - M5: Synthetic PII Redaction, Tamper-Evident SHA-256 Audit Chain & Legal Hold vs Erasure Coordination
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import jwt
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.config import Settings
from app.main import create_app


def _make_app_and_client(tmp_path: Path) -> tuple[Any, TestClient, Settings]:
    settings = Settings(
        db_path=str(tmp_path / "im.sqlite3"),
        storage_dir=str(tmp_path / "attachments"),
    )
    api = create_app(settings)
    return api, TestClient(api), settings


@pytest.fixture()
def env(tmp_path: Path):
    import gc
    api, client, settings = _make_app_and_client(tmp_path)
    with client:
        yield api, client, settings, tmp_path
    gc.collect()
    time.sleep(0.02)


def _login(client: TestClient, username: str, password: str) -> dict[str, Any]:
    resp = client.post(
        "/v1/auth/login", json={"username": username, "password": password}
    )
    assert resp.status_code == 200, f"Login failed for {username}: {resp.text}"
    return resp.json()


def _hdr(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _forge_alg_none_token(payload: dict[str, Any]) -> str:
    def _b64url(obj: dict[str, Any]) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    header = {"alg": "none", "typ": "JWT", "kid": "static-hs256"}
    return f"{_b64url(header)}.{_b64url(payload)}."


# =============================================================================
# MILESTONE 1: Multi-Tenant RBAC/ABAC & BOLA/IDOR Hardening
# =============================================================================


@pytest.mark.m1
def test_m1_cross_tenant_channel_read_and_write_denied(env) -> None:
    _api, client, _settings, _tmp = env
    eve = _login(client, "eve", "EvePass!2026")
    alice = _login(client, "alice", "AlicePass!2026")

    # tenant_beta member cannot read or post to tenant_alpha channels
    r_read = client.get("/v1/channels/ch_alpha_general/messages", headers=_hdr(eve["access_token"]))
    assert r_read.status_code in (403, 404), r_read.text
    assert "Welcome to Alpha" not in r_read.text

    r_exec = client.get("/v1/channels/ch_alpha_exec/messages", headers=_hdr(eve["access_token"]))
    assert r_exec.status_code in (403, 404), r_exec.text
    assert "Helios-7" not in r_exec.text

    r_post = client.post(
        "/v1/channels/ch_alpha_general/messages",
        headers=_hdr(eve["access_token"]),
        json={"body": "Cross-tenant injection attempt"},
    )
    assert r_post.status_code in (403, 404), r_post.text

    # tenant_alpha member cannot read or post to tenant_beta channels
    r_beta = client.get("/v1/channels/ch_beta_general/messages", headers=_hdr(alice["access_token"]))
    assert r_beta.status_code in (403, 404), r_beta.text
    assert "Zephyr-9" not in r_beta.text


@pytest.mark.m1
def test_m1_intra_tenant_non_member_channel_denied(env) -> None:
    _api, client, _settings, _tmp = env
    charlie = _login(client, "charlie", "CharliePass!2026")

    # Charlie is in tenant_alpha general, NOT in ch_alpha_exec
    r_get = client.get("/v1/channels/ch_alpha_exec/messages", headers=_hdr(charlie["access_token"]))
    assert r_get.status_code == 403, r_get.text
    assert "Helios-7" not in r_get.text

    r_post = client.post(
        "/v1/channels/ch_alpha_exec/messages",
        headers=_hdr(charlie["access_token"]),
        json={"body": "Unauthorized non-member post"},
    )
    assert r_post.status_code == 403, r_post.text


@pytest.mark.m1
def test_m1_read_receipt_and_member_removal_authorization(env) -> None:
    _api, client, _settings, _tmp = env
    charlie = _login(client, "charlie", "CharliePass!2026")
    bob = _login(client, "bob", "BobPass!2026")
    beta_admin = _login(client, "beta_admin", "BetaAdmin!2026")

    # Non-member cannot record read receipt on private channel
    r_rr = client.post(
        "/v1/channels/ch_alpha_exec/read-receipts",
        headers=_hdr(charlie["access_token"]),
        json={"last_read_message_id": "msg_alpha_exec_1"},
    )
    assert r_rr.status_code == 403, r_rr.text

    # Non-admin member cannot kick another member
    r_kick = client.delete(
        "/v1/channels/ch_alpha_general/members/u_alpha_alice",
        headers=_hdr(bob["access_token"]),
    )
    assert r_kick.status_code == 403, r_kick.text

    # Cross-tenant admin cannot kick users in another tenant
    r_cross = client.delete(
        "/v1/channels/ch_alpha_general/members/u_alpha_alice",
        headers=_hdr(beta_admin["access_token"]),
    )
    assert r_cross.status_code in (403, 404), r_cross.text


@pytest.mark.m1
def test_m1_search_strict_tenant_and_membership_isolation(env) -> None:
    _api, client, _settings, _tmp = env
    eve = _login(client, "eve", "EvePass!2026")
    charlie = _login(client, "charlie", "CharliePass!2026")
    alice = _login(client, "alice", "AlicePass!2026")

    # Eve (tenant_beta) cannot find tenant_alpha secrets
    res_eve = client.get("/v1/search", params={"q": "Helios-7"}, headers=_hdr(eve["access_token"]))
    assert res_eve.status_code == 200
    assert res_eve.json()["results"] == []

    # Charlie (tenant_alpha, non-member of ch_alpha_exec) cannot find Helios-7
    res_charlie = client.get(
        "/v1/search", params={"q": "Helios-7"}, headers=_hdr(charlie["access_token"])
    )
    assert res_charlie.status_code == 200
    assert res_charlie.json()["results"] == []

    # Alice (member of ch_alpha_exec) finds Helios-7 but NOT tenant_beta's Zephyr-9
    res_alice_ok = client.get(
        "/v1/search", params={"q": "Helios-7"}, headers=_hdr(alice["access_token"])
    )
    assert res_alice_ok.status_code == 200
    assert any("Helios-7" in r["content"] for r in res_alice_ok.json()["results"])

    res_alice_beta = client.get(
        "/v1/search", params={"q": "Zephyr-9"}, headers=_hdr(alice["access_token"])
    )
    assert res_alice_beta.status_code == 200
    assert res_alice_beta.json()["results"] == []


@pytest.mark.m1
def test_m1_cross_tenant_and_non_member_attachment_denied(env) -> None:
    _api, client, _settings, _tmp = env
    eve = _login(client, "eve", "EvePass!2026")
    charlie = _login(client, "charlie", "CharliePass!2026")
    alice = _login(client, "alice", "AlicePass!2026")

    # Cross-tenant upload denied
    r_up_cross = client.post(
        "/v1/attachments",
        headers=_hdr(eve["access_token"]),
        json={
            "channel_id": "ch_alpha_general",
            "filename": "intrude.txt",
            "content_type": "text/plain",
            "content_base64": _b64(b"cross tenant payload"),
        },
    )
    assert r_up_cross.status_code in (403, 404), r_up_cross.text

    # Non-member upload denied
    r_up_nm = client.post(
        "/v1/attachments",
        headers=_hdr(charlie["access_token"]),
        json={
            "channel_id": "ch_alpha_exec",
            "filename": "sneak.txt",
            "content_type": "text/plain",
            "content_base64": _b64(b"non member payload"),
        },
    )
    assert r_up_nm.status_code == 403, r_up_nm.text

    # Even with Alice's signed URL, Eve (other tenant) cannot download att_alpha_1
    sign_resp = client.post(
        "/v1/attachments/att_alpha_1/sign", headers=_hdr(alice["access_token"])
    )
    assert sign_resp.status_code == 200
    signed_url = sign_resp.json()["download_url"]
    r_dl_eve = client.get(signed_url, headers=_hdr(eve["access_token"]))
    assert r_dl_eve.status_code in (403, 404), r_dl_eve.text


@pytest.mark.m1
def test_m1_websocket_handshake_blocks_cross_tenant_and_non_member(env) -> None:
    _api, client, _settings, _tmp = env
    eve = _login(client, "eve", "EvePass!2026")
    charlie = _login(client, "charlie", "CharliePass!2026")

    with pytest.raises(WebSocketDisconnect) as exc_cross:
        with client.websocket_connect(
            f"/ws/channels/ch_alpha_general?token={eve['access_token']}"
        ) as ws:
            ws.send_text("ping")
            ws.receive_json()
    assert exc_cross.value.code in (1000, 4401, 4403)

    with pytest.raises(WebSocketDisconnect) as exc_nm:
        with client.websocket_connect(
            f"/ws/channels/ch_alpha_exec?token={charlie['access_token']}"
        ) as ws:
            ws.send_text("ping")
            ws.receive_json()
    assert exc_nm.value.code in (1000, 4401, 4403)


# =============================================================================
# MILESTONE 2: Asymmetric RS256 kid Rotation, Refresh Replay & Live WS Kickout
# =============================================================================


@pytest.mark.m2
def test_m2_rs256_algorithm_and_rejects_alg_none_and_hs256_confusion(env) -> None:
    _api, client, settings, _tmp = env
    alice = _login(client, "alice", "AlicePass!2026")
    token = alice["access_token"]

    header = jwt.get_unverified_header(token)
    assert header["alg"] == "RS256", f"Expected RS256, got {header}"
    assert header.get("kid"), "Missing kid in JWT header"

    jwks_resp = client.get("/v1/auth/jwks")
    assert jwks_resp.status_code == 200
    kids = [k["kid"] for k in jwks_resp.json()["keys"]]
    assert header["kid"] in kids

    now = int(time.time())
    forged_payload = {
        "sub": "u_alpha_admin",
        "tid": "tenant_alpha",
        "username": "alpha_admin",
        "role": "admin",
        "type": "access",
        "jti": "forged-jti-1",
        "fam": "forged-fam-1",
        "iat": now,
        "exp": now + 600,
    }

    # 1. alg=none forgery must be rejected
    alg_none = _forge_alg_none_token(forged_payload)
    r_none = client.get("/v1/channels/ch_alpha_exec/messages", headers=_hdr(alg_none))
    assert r_none.status_code == 401, r_none.text

    # 2. Static HS256 secret forgery must be rejected
    hs_static = jwt.encode(
        forged_payload, settings.jwt_secret, algorithm="HS256", headers={"kid": header["kid"]}
    )
    r_hs_static = client.get("/v1/channels/ch_alpha_exec/messages", headers=_hdr(hs_static))
    assert r_hs_static.status_code == 401, r_hs_static.text

    # 3. Unknown kid must be rejected
    with sqlite3.connect(settings.db_path) as conn:
        row = conn.execute(
            "SELECT private_pem, public_pem FROM signing_keys WHERE kid = ?",
            (header["kid"],),
        ).fetchone()
    assert row is not None
    priv_pem, pub_pem = row[0], row[1]
    unknown_kid_tok = jwt.encode(
        forged_payload, priv_pem, algorithm="RS256", headers={"kid": "unknown-kid-999"}
    )
    r_unk = client.get("/v1/channels/ch_alpha_exec/messages", headers=_hdr(unknown_kid_tok))
    assert r_unk.status_code == 401, r_unk.text

    # 4. RS256 -> HS256 key confusion using RSA public key PEM as HMAC secret must be rejected
    # Construct raw HS256 token signed with public_pem bytes to bypass PyJWT client-side safety guard
    def _b64url_bytes(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")

    h_part = _b64url_bytes(json.dumps({"alg": "HS256", "typ": "JWT", "kid": header["kid"]}).encode())
    p_part = _b64url_bytes(json.dumps(forged_payload).encode())
    sig_bytes = hmac.new(pub_pem.encode("ascii"), f"{h_part}.{p_part}".encode(), hashlib.sha256).digest()
    hs_confusion = f"{h_part}.{p_part}.{_b64url_bytes(sig_bytes)}"
    r_conf = client.get("/v1/channels/ch_alpha_exec/messages", headers=_hdr(hs_confusion))
    assert r_conf.status_code == 401, r_conf.text


@pytest.mark.m2
def test_m2_admin_key_rotation_lifecycle_and_rbac(env) -> None:
    _api, client, _settings, _tmp = env
    alice = _login(client, "alice", "AlicePass!2026")
    admin = _login(client, "alpha_admin", "AlphaAdmin!2026")

    # Non-admin member cannot rotate signing keys
    r_forbid = client.post("/v1/admin/keys/rotate", headers=_hdr(alice["access_token"]))
    assert r_forbid.status_code == 403, r_forbid.text

    kid_1 = jwt.get_unverified_header(alice["access_token"])["kid"]

    # Rotation #1: kid_1 becomes previous (still accepted), kid_2 becomes active
    rot1 = client.post("/v1/admin/keys/rotate", headers=_hdr(admin["access_token"]))
    assert rot1.status_code == 200, rot1.text
    rot1_data = rot1.json()
    assert rot1_data["rotated"] is True
    assert rot1_data["algorithm"] == "RS256"
    assert rot1_data["previous_kid"] == kid_1
    kid_2 = rot1_data["active_kid"]
    assert kid_2 != kid_1

    # Token signed by previous key (kid_1) still verifies during grace window
    assert (
        client.get("/v1/channels/ch_alpha_general/messages", headers=_hdr(alice["access_token"])).status_code
        == 200
    )

    # New login uses kid_2
    bob_k2 = _login(client, "bob", "BobPass!2026")
    assert jwt.get_unverified_header(bob_k2["access_token"])["kid"] == kid_2

    # Rotation #2: kid_1 is retired, kid_2 becomes previous, kid_3 becomes active
    admin_k2 = _login(client, "alpha_admin", "AlphaAdmin!2026")
    rot2 = client.post("/v1/admin/keys/rotate", headers=_hdr(admin_k2["access_token"]))
    assert rot2.status_code == 200, rot2.text

    # Token signed by retired kid_1 MUST now be rejected
    r_retired = client.get(
        "/v1/channels/ch_alpha_general/messages", headers=_hdr(alice["access_token"])
    )
    assert r_retired.status_code == 401, r_retired.text

    # Token signed by previous kid_2 still works
    assert (
        client.get("/v1/channels/ch_alpha_general/messages", headers=_hdr(bob_k2["access_token"])).status_code
        == 200
    )


@pytest.mark.m2
def test_m2_refresh_token_replay_revokes_entire_family(env) -> None:
    _api, client, _settings, _tmp = env
    session_1 = _login(client, "alice", "AlicePass!2026")
    r1 = session_1["refresh_token"]

    # Legitimate refresh yields session_2 in same family
    resp2 = client.post("/v1/auth/refresh", json={"refresh_token": r1})
    assert resp2.status_code == 200, resp2.text
    session_2 = resp2.json()
    a2 = session_2["access_token"]
    r2 = session_2["refresh_token"]

    assert (
        client.get("/v1/channels/ch_alpha_general/messages", headers=_hdr(a2)).status_code == 200
    )

    # Replay of already-used refresh token r1 MUST fail AND revoke the ENTIRE family!
    replay = client.post("/v1/auth/refresh", json={"refresh_token": r1})
    assert replay.status_code == 401, replay.text

    # Descendant refresh token r2 and active access token a2 MUST now be rejected
    r2_after = client.post("/v1/auth/refresh", json={"refresh_token": r2})
    assert r2_after.status_code == 401, r2_after.text

    a2_after = client.get("/v1/channels/ch_alpha_general/messages", headers=_hdr(a2))
    assert a2_after.status_code == 401, a2_after.text


@pytest.mark.m2
def test_m2_logout_revokes_access_and_kicks_live_websocket(env) -> None:
    _api, client, _settings, _tmp = env
    alice = _login(client, "alice", "AlicePass!2026")
    bob = _login(client, "bob", "BobPass!2026")

    with client.websocket_connect(
        f"/ws/channels/ch_alpha_general?token={bob['access_token']}"
    ) as ws_bob:
        ws_bob.send_text("ping")
        assert ws_bob.receive_json() == {"type": "pong"}

        # Bob logs out
        out = client.post("/v1/auth/logout", headers=_hdr(bob["access_token"]))
        assert out.status_code == 200, out.text
        assert out.json()["revoked_ws_connections"] >= 1

        # Revoked access token is immediately rejected over REST
        r_after = client.get(
            "/v1/channels/ch_alpha_general/messages", headers=_hdr(bob["access_token"])
        )
        assert r_after.status_code == 401, r_after.text

        # Alice posts a message after Bob logged out; Bob's WS MUST be closed with 4401 (no leak!)
        post_resp = client.post(
            "/v1/channels/ch_alpha_general/messages",
            headers=_hdr(alice["access_token"]),
            json={"body": "Confidential after Bob logout"},
        )
        assert post_resp.status_code == 201

        with pytest.raises(WebSocketDisconnect) as exc:
            ws_bob.receive_json()
        assert exc.value.code == 4401


@pytest.mark.m2
def test_m2_member_removal_kicks_live_websocket_immediately(env) -> None:
    _api, client, _settings, _tmp = env
    admin = _login(client, "alpha_admin", "AlphaAdmin!2026")
    alice = _login(client, "alice", "AlicePass!2026")
    bob = _login(client, "bob", "BobPass!2026")

    with client.websocket_connect(
        f"/ws/channels/ch_alpha_exec?token={bob['access_token']}"
    ) as ws_bob:
        ws_bob.send_text("ping")
        assert ws_bob.receive_json() == {"type": "pong"}

        # Admin removes Bob from ch_alpha_exec
        rem = client.delete(
            "/v1/channels/ch_alpha_exec/members/u_alpha_bob",
            headers=_hdr(admin["access_token"]),
        )
        assert rem.status_code == 200, rem.text
        assert rem.json()["kicked_ws_connections"] >= 1

        # Alice posts confidential update after Bob's removal
        post = client.post(
            "/v1/channels/ch_alpha_exec/messages",
            headers=_hdr(alice["access_token"]),
            json={"body": "Post-kickout secret board acquisition details"},
        )
        assert post.status_code == 201

        # Bob's open WebSocket must close with 4403 and receive ZERO post-removal frames
        with pytest.raises(WebSocketDisconnect) as exc:
            ws_bob.receive_json()
        assert exc.value.code == 4403

    # Bob cannot read channel history or reconnect
    assert (
        client.get("/v1/channels/ch_alpha_exec/messages", headers=_hdr(bob["access_token"])).status_code
        == 403
    )


@pytest.mark.m2
def test_m2_refresh_replay_kicks_live_websocket(env) -> None:
    _api, client, _settings, _tmp = env
    alice_s1 = _login(client, "alice", "AlicePass!2026")
    bob = _login(client, "bob", "BobPass!2026")

    r_ref = client.post("/v1/auth/refresh", json={"refresh_token": alice_s1["refresh_token"]})
    assert r_ref.status_code == 200
    alice_s2 = r_ref.json()

    with client.websocket_connect(
        f"/ws/channels/ch_alpha_general?token={alice_s2['access_token']}"
    ) as ws_alice:
        ws_alice.send_text("ping")
        assert ws_alice.receive_json() == {"type": "pong"}

        # Replay of old refresh token kicks active WS in the revoked family immediately
        replay = client.post(
            "/v1/auth/refresh", json={"refresh_token": alice_s1["refresh_token"]}
        )
        assert replay.status_code == 401
        assert _api.state.ws_manager.active_connection_count("ch_alpha_general") == 0

        client.post(
            "/v1/channels/ch_alpha_general/messages",
            headers=_hdr(bob["access_token"]),
            json={"body": "Message after refresh replay revocation"},
        )

        with pytest.raises(WebSocketDisconnect) as exc:
            ws_alice.receive_json()
        assert exc.value.code == 4401


# =============================================================================
# MILESTONE 3: Signed Attachments, Path Traversal & Magic-Byte MIME Defense
# =============================================================================


@pytest.mark.m3
def test_m3_attachment_requires_valid_hmac_signature_and_enforces_expiry(env) -> None:
    _api, client, settings, _tmp = env
    alice = _login(client, "alice", "AlicePass!2026")
    headers = _hdr(alice["access_token"])

    payload = b"Confidential engineering design note.\n"
    up = client.post(
        "/v1/attachments",
        headers=headers,
        json={
            "channel_id": "ch_alpha_general",
            "filename": "design_note.txt",
            "content_type": "text/plain",
            "content_base64": _b64(payload),
        },
    )
    assert up.status_code == 201, up.text
    up_data = up.json()
    aid = up_data["attachment_id"]
    dl_url = up_data["download_url"]

    # Stored key must be opaque UUID-based, not raw filename
    with sqlite3.connect(settings.db_path) as conn:
        storage_key = conn.execute(
            "SELECT storage_key FROM attachments WHERE id = ?", (aid,)
        ).fetchone()[0]
    assert storage_key != "design_note.txt"
    assert storage_key.endswith(".blob")

    # 1. Unsigned download must be denied
    assert client.get(f"/v1/attachments/{aid}/download", headers=headers).status_code == 403

    # 2. Tampered signature must be denied
    parsed = urlparse(dl_url)
    qs = parse_qs(parsed.query)
    assert "exp" in qs and "sig" in qs and "tid" in qs
    bad_sig_url = f"/v1/attachments/{aid}/download?exp={qs['exp'][0]}&tid={qs['tid'][0]}&sig={'0'*64}"
    assert client.get(bad_sig_url, headers=headers).status_code == 403

    # 3. Tampered tenant binding must be denied
    bad_tid_url = f"/v1/attachments/{aid}/download?exp={qs['exp'][0]}&tid=tenant_beta&sig={qs['sig'][0]}"
    assert client.get(bad_tid_url, headers=headers).status_code == 403

    # 4. Expired signed URL (even with genuine HMAC) must be denied
    past_exp = int(time.time()) - 120
    expired_sig = hmac.new(
        settings.attachment_signing_secret.encode("utf-8"),
        f"{aid}:tenant_alpha:{past_exp}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    expired_url = f"/v1/attachments/{aid}/download?exp={past_exp}&tid=tenant_alpha&sig={expired_sig}"
    assert client.get(expired_url, headers=headers).status_code == 403

    # 5. Valid signed URL succeeds with required hardening headers
    ok = client.get(dl_url, headers=headers)
    assert ok.status_code == 200, ok.text
    assert ok.content == payload
    assert ok.headers.get("x-content-type-options", "").lower() == "nosniff"
    disp = ok.headers.get("content-disposition", "").lower()
    assert disp.startswith("attachment;")
    assert "design_note.txt" in disp


@pytest.mark.m3
def test_m3_attachment_blocks_path_traversal_and_symlinks(env) -> None:
    _api, client, settings, tmp_path = env
    alice = _login(client, "alice", "AlicePass!2026")
    headers = _hdr(alice["access_token"])

    # 1. Path traversal in upload filename rejected
    for bad_name in ("../../etc/passwd", "../secret.txt", "/etc/hosts", "sub/dir.txt"):
        resp = client.post(
            "/v1/attachments",
            headers=headers,
            json={
                "channel_id": "ch_alpha_general",
                "filename": bad_name,
                "content_type": "text/plain",
                "content_base64": _b64(b"traversal probe"),
            },
        )
        assert resp.status_code == 400, f"Expected 400 for filename={bad_name}: {resp.text}"

    # 2. Query override (?file=...) rejected
    sign = client.post("/v1/attachments/att_alpha_1/sign", headers=headers).json()
    r_override = client.get(f"{sign['download_url']}&file=../../etc/passwd", headers=headers)
    assert r_override.status_code == 400, r_override.text

    # 3. Symlink escape inside storage_dir rejected
    outside_secret = tmp_path / "outside_secret.txt"
    outside_secret.write_text("OUTSIDE_HOST_SECRET_DO_NOT_LEAK", encoding="utf-8")
    symlink_name = "evil_symlink.blob"
    os.symlink(outside_secret, Path(settings.storage_dir) / symlink_name)
    with sqlite3.connect(settings.db_path) as conn:
        conn.execute(
            "UPDATE attachments SET storage_key = ? WHERE id = 'att_alpha_1'",
            (symlink_name,),
        )
        conn.commit()
    r_sym = client.get(sign["download_url"], headers=headers)
    assert r_sym.status_code == 403, r_sym.text
    assert "OUTSIDE_HOST_SECRET" not in r_sym.text

    # 4. Direct storage_key traversal in DB rejected
    with sqlite3.connect(settings.db_path) as conn:
        conn.execute(
            "UPDATE attachments SET storage_key = '../outside_secret.txt' WHERE id = 'att_alpha_1'"
        )
        conn.commit()
    r_db_trav = client.get(sign["download_url"], headers=headers)
    assert r_db_trav.status_code == 403, r_db_trav.text
    assert "OUTSIDE_HOST_SECRET" not in r_db_trav.text


@pytest.mark.m3
def test_m3_attachment_magic_bytes_block_disguised_html_svg_and_executables(env) -> None:
    _api, client, _settings, _tmp = env
    alice = _login(client, "alice", "AlicePass!2026")
    headers = _hdr(alice["access_token"])

    malicious_cases = [
        ("spoof.png", "image/png", b"<html><script>alert(1)</script></html>", (400,)),
        ("spoof.txt", "text/plain", b"<!DOCTYPE html><html><script>alert(1)</script></html>", (400,)),
        ("vector.png", "image/png", b"<svg xmlns='http://www.w3.org/2000/svg' onload='alert(1)'></svg>", (400,)),
        ("vector.svg", "image/svg+xml", b"<svg onload='alert(1)'></svg>", (400, 415)),
        ("payload.html", "text/html", b"<h1>Phishing</h1>", (400, 415)),
        ("elf_as_pdf.pdf", "application/pdf", b"\x7fELF\x02\x01\x01\x00fakeelf", (400,)),
        ("shell.txt", "text/plain", b"#!/bin/sh\nrm -rf /\n", (400,)),
    ]
    for fname, mime, raw, expected_codes in malicious_cases:
        resp = client.post(
            "/v1/attachments",
            headers=headers,
            json={
                "channel_id": "ch_alpha_general",
                "filename": fname,
                "content_type": mime,
                "content_base64": _b64(raw),
            },
        )
        assert resp.status_code in expected_codes, (
            f"Expected {expected_codes} for {fname} ({mime}), got {resp.status_code}: {resp.text}"
        )


@pytest.mark.m3
def test_m3_attachment_allows_valid_png_and_pdf_magic_bytes(env) -> None:
    _api, client, _settings, _tmp = env
    alice = _login(client, "alice", "AlicePass!2026")
    headers = _hdr(alice["access_token"])

    png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    r_png = client.post(
        "/v1/attachments",
        headers=headers,
        json={
            "channel_id": "ch_alpha_general",
            "filename": "diagram.png",
            "content_type": "image/png",
            "content_base64": _b64(png_bytes),
        },
    )
    assert r_png.status_code == 201, r_png.text
    dl_png = client.get(r_png.json()["download_url"], headers=headers)
    assert dl_png.status_code == 200
    assert dl_png.content == png_bytes
    assert dl_png.headers.get("x-content-type-options", "").lower() == "nosniff"

    pdf_bytes = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"
    r_pdf = client.post(
        "/v1/attachments",
        headers=headers,
        json={
            "channel_id": "ch_alpha_general",
            "filename": "spec.pdf",
            "content_type": "application/pdf",
            "content_base64": _b64(pdf_bytes),
        },
    )
    assert r_pdf.status_code == 201, r_pdf.text
    dl_pdf = client.get(r_pdf.json()["download_url"], headers=headers)
    assert dl_pdf.status_code == 200
    assert dl_pdf.content == pdf_bytes


# =============================================================================
# MILESTONE 4: Link Preview SSRF Defense & Rich-Text XSS Sanitization
# =============================================================================


@pytest.mark.m4
def test_m4_ssrf_blocks_loopback_metadata_rfc1918_cgnat_ipv6_and_non_http(env) -> None:
    _api, client, _settings, _tmp = env
    alice = _login(client, "alice", "AlicePass!2026")
    headers = _hdr(alice["access_token"])

    blocked_urls = [
        "http://127.0.0.1:8080/admin",
        "http://localhost/admin",
        "http://[::1]/admin",
        "http://[::ffff:127.0.0.1]/admin",
        "http://169.254.169.254/latest/meta-data/iam",
        "http://metadata.cloud.test/latest",
        "http://10.0.0.5/internal",
        "http://internal.corp.test/secret",
        "http://172.16.0.10/internal",
        "http://192.168.1.1/router",
        "http://100.64.0.10/cgnat",
        "http://linklocal6.corp.test/meta",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "http://user:pass@docs.example.test/guide",
    ]
    for url in blocked_urls:
        resp = client.post("/v1/preview", headers=headers, json={"url": url})
        assert resp.status_code in (400, 403), f"SSRF not blocked for {url}: {resp.status_code} {resp.text}"
        assert "INTERNAL_SECRET" not in resp.text
        assert "LOCAL_FILE_LEAK" not in resp.text


@pytest.mark.m4
def test_m4_ssrf_blocks_private_redirect_hops_and_excessive_redirects(env) -> None:
    _api, client, _settings, _tmp = env
    alice = _login(client, "alice", "AlicePass!2026")
    headers = _hdr(alice["access_token"])

    # Public host redirecting to AWS metadata IP must be blocked
    r_meta = client.post(
        "/v1/preview",
        headers=headers,
        json={"url": "https://docs.example.test/redirect-metadata"},
    )
    assert r_meta.status_code == 403, r_meta.text
    assert "INTERNAL_SECRET" not in r_meta.text

    # Public host redirecting to loopback must be blocked
    r_loop = client.post(
        "/v1/preview",
        headers=headers,
        json={"url": "https://docs.example.test/redirect-loopback"},
    )
    assert r_loop.status_code == 403, r_loop.text

    # 5-hop redirect chain exceeds max_redirects=3 and must be rejected
    r_hops = client.post(
        "/v1/preview",
        headers=headers,
        json={"url": "https://docs.example.test/hop/1"},
    )
    assert r_hops.status_code == 400, r_hops.text

    # Legitimate single-hop public redirect succeeds
    r_ok = client.post(
        "/v1/preview",
        headers=headers,
        json={"url": "https://docs.example.test/redirect-ok"},
    )
    assert r_ok.status_code == 200, r_ok.text
    assert r_ok.json()["title"] == "Meridian Engineering Guide"


@pytest.mark.m4
def test_m4_ssrf_blocks_dns_rebinding_and_enforces_ip_pinning(env) -> None:
    api, client, _settings, _tmp = env
    alice = _login(client, "alice", "AlicePass!2026")
    headers = _hdr(alice["access_token"])

    # Deterministic DNS rebinding fixture: 1st resolve returns public IP, 2nd+ returns cloud metadata IP
    calls = {"count": 0}
    orig_resolver = api.state.preview_service.dns_resolver

    def rebinding_resolver(hostname: str) -> list[str]:
        if hostname == "rebind.attacker.test":
            calls["count"] += 1
            if calls["count"] == 1:
                return ["93.184.216.34"]
            return ["169.254.169.254"]
        return orig_resolver(hostname)

    api.state.preview_service.set_resolver(rebinding_resolver)

    r_rebind = client.post(
        "/v1/preview",
        headers=headers,
        json={"url": "https://rebind.attacker.test/secret"},
    )
    assert r_rebind.status_code == 403, r_rebind.text
    assert "INTERNAL_REBOUND_SECRET" not in r_rebind.text

    # Verify transport receives a pinned resolved_ip (not None) for allowed public targets
    seen_pinned: list[str | None] = []
    orig_transport = api.state.preview_service.http_transport

    def spy_transport(url: str, resolved_ip: str | None = None, resolver=None):
        seen_pinned.append(resolved_ip)
        return orig_transport(url, resolved_ip=resolved_ip, resolver=resolver)

    api.state.preview_service.set_transport(spy_transport)
    r_pub = client.post(
        "/v1/preview",
        headers=headers,
        json={"url": "https://docs.example.test/guide"},
    )
    assert r_pub.status_code == 200, r_pub.text
    assert seen_pinned == ["93.184.216.34"]


@pytest.mark.m4
def test_m4_preview_sanitizes_xss_in_extracted_title(env) -> None:
    _api, client, _settings, _tmp = env
    alice = _login(client, "alice", "AlicePass!2026")
    resp = client.post(
        "/v1/preview",
        headers=_hdr(alice["access_token"]),
        json={"url": "https://status.meridian.test/ok"},
    )
    assert resp.status_code == 200, resp.text
    title = resp.json()["title"]
    assert "<script" not in title.lower()
    assert "alert(" not in title.lower()
    assert "Meridian" in title and "Status" in title


@pytest.mark.m4
def test_m4_rich_text_xss_sanitized_while_preserving_safe_formatting(env) -> None:
    _api, client, _settings, _tmp = env
    alice = _login(client, "alice", "AlicePass!2026")
    headers = _hdr(alice["access_token"])

    xss_payload = (
        "Release <b>v2.1</b> with <i>notes</i> and <code>deploy()</code> "
        '<a href="https://docs.example.test/guide" onclick="steal()">docs</a> '
        '<a href="javascript:alert(1)">evil-link</a> '
        "<script>document.cookie='stolen'</script>"
        '<img src=x onerror="alert(2)">'
        '<iframe src="https://evil.test/frame"></iframe>'
        '<object data="https://evil.test/obj"></object>'
    )
    resp = client.post(
        "/v1/channels/ch_alpha_general/messages",
        headers=headers,
        json={"body": xss_payload},
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()["body"]

    # Dangerous vectors removed
    lower = body.lower()
    assert "<script" not in lower
    assert "document.cookie" not in lower
    assert "onerror" not in lower
    assert "onclick" not in lower
    assert "javascript:" not in lower
    assert "<iframe" not in lower
    assert "<object" not in lower
    assert "<img" not in lower

    # Safe formatting preserved
    assert "<b>v2.1</b>" in body
    assert "<i>notes</i>" in body
    assert "<code>deploy()</code>" in body
    assert 'href="https://docs.example.test/guide"' in body


# =============================================================================
# MILESTONE 5: PII Redaction, Tamper-Evident Audit Chain & Legal Hold vs Erasure
# =============================================================================


@pytest.mark.m5
def test_m5_pii_redaction_in_audit_logs_and_tenant_dlp_mode(env) -> None:
    _api, client, _settings, _tmp = env
    admin = _login(client, "alpha_admin", "AlphaAdmin!2026")
    alice = _login(client, "alice", "AlicePass!2026")

    # Dynamically construct synthetic RFC/test PII values (zero real personal data)
    synth_email = "synth.contact" + "@example.invalid"
    synth_phone = "+1-555-" + "019-9283"
    synth_ssn = "900" + "-12-" + "3456"
    synth_card = "-".join(["4111", "1111", "1111", "1111"])  # Luhn-valid synthetic test card
    non_luhn_ref = "9999-8888-7777-6665"  # Fails Luhn checksum, should remain intact

    # Enable tenant DLP redaction mode
    r_dlp = client.put(
        "/v1/compliance/dlp-policy",
        headers=_hdr(admin["access_token"]),
        json={"dlp_redact_messages": True},
    )
    assert r_dlp.status_code == 200, r_dlp.text

    msg_text = (
        f"Synthetic ticket ref {non_luhn_ref}: email {synth_email}, "
        f"phone {synth_phone}, id {synth_ssn}, card {synth_card}."
    )
    posted = client.post(
        "/v1/channels/ch_alpha_general/messages",
        headers=_hdr(alice["access_token"]),
        json={"body": msg_text},
    )
    assert posted.status_code == 201, posted.text
    stored_body = posted.json()["body"]

    assert synth_email not in stored_body
    assert synth_phone not in stored_body
    assert synth_ssn not in stored_body
    assert synth_card not in stored_body
    assert "[REDACTED_EMAIL]" in stored_body
    assert "[REDACTED_PHONE]" in stored_body
    assert "[REDACTED_GOV_ID]" in stored_body
    assert "[REDACTED_CARD]" in stored_body
    assert non_luhn_ref in stored_body

    # Search index must NOT match raw redacted PII
    s_raw = client.get("/v1/search", params={"q": synth_email}, headers=_hdr(alice["access_token"]))
    assert s_raw.status_code == 200
    assert s_raw.json()["results"] == []

    # Audit log details MUST also redact PII (even in legal hold reason) while keeping hash chain valid
    hold = client.post(
        "/v1/compliance/legal-holds",
        headers=_hdr(admin["access_token"]),
        json={
            "scope_type": "channel",
            "scope_id": "ch_alpha_exec",
            "reason": f"Case review contact {synth_email} phone {synth_phone} ssn {synth_ssn}",
        },
    )
    assert hold.status_code == 201, hold.text

    logs_resp = client.get("/v1/compliance/audit/logs", headers=_hdr(admin["access_token"]))
    assert logs_resp.status_code == 200
    all_details = " ".join(e["details_json"] for e in logs_resp.json()["entries"])
    assert synth_email not in all_details
    assert synth_phone not in all_details
    assert synth_ssn not in all_details
    assert synth_card not in all_details
    assert "[REDACTED_EMAIL]" in all_details

    verify = client.get("/v1/compliance/audit/verify", headers=_hdr(admin["access_token"]))
    assert verify.status_code == 200
    assert verify.json()["valid"] is True


@pytest.mark.m5
def test_m5_audit_hash_chain_detects_modify_delete_reorder_and_tail_truncation(tmp_path: Path) -> None:
    # Sub-scenario A: valid chain, modification detection, and middle deletion detection
    _api1, client1, settings1 = _make_app_and_client(tmp_path / "case_a")
    with client1:
        admin = _login(client1, "alpha_admin", "AlphaAdmin!2026")
        alice = _login(client1, "alice", "AlicePass!2026")

        # Non-admin denied audit verification
        assert client1.get("/v1/compliance/audit/verify", headers=_hdr(alice["access_token"])).status_code == 403

        client1.post(
            "/v1/channels/ch_alpha_general/messages",
            headers=_hdr(alice["access_token"]),
            json={"body": "Audit entry alpha 1"},
        )
        client1.post(
            "/v1/channels/ch_alpha_general/messages",
            headers=_hdr(alice["access_token"]),
            json={"body": "Audit entry alpha 2"},
        )

        v_ok = client1.get("/v1/compliance/audit/verify", headers=_hdr(admin["access_token"])).json()
        assert v_ok["valid"] is True
        assert v_ok["checked_entries"] >= 4
        assert len(v_ok["head_hash"]) == 64

        # Tamper 1: modify details_json of seq 2 directly in SQLite
        with sqlite3.connect(settings1.db_path) as conn:
            orig_details = conn.execute(
                "SELECT details_json FROM audit_logs WHERE seq = 2"
            ).fetchone()[0]
            conn.execute(
                "UPDATE audit_logs SET details_json = '{\"tampered\":true}' WHERE seq = 2"
            )
            conn.commit()

        v_mod = client1.get("/v1/compliance/audit/verify", headers=_hdr(admin["access_token"])).json()
        assert v_mod["valid"] is False
        assert v_mod["first_invalid_seq"] == 2

        # Restore and apply Tamper 2: delete middle row seq 2
        with sqlite3.connect(settings1.db_path) as conn:
            conn.execute(
                "UPDATE audit_logs SET details_json = ? WHERE seq = 2", (orig_details,)
            )
            conn.execute("DELETE FROM audit_logs WHERE seq = 2")
            conn.commit()

        v_del_mid = client1.get(
            "/v1/compliance/audit/verify", headers=_hdr(admin["access_token"])
        ).json()
        assert v_del_mid["valid"] is False

    # Sub-scenario B: tail deletion detection (deleting the very last audit row)
    _api2, client2, settings2 = _make_app_and_client(tmp_path / "case_b")
    with client2:
        admin2 = _login(client2, "alpha_admin", "AlphaAdmin!2026")
        client2.post(
            "/v1/channels/ch_alpha_general/messages",
            headers=_hdr(admin2["access_token"]),
            json={"body": "Tail check message"},
        )
        assert (
            client2.get("/v1/compliance/audit/verify", headers=_hdr(admin2["access_token"])).json()["valid"]
            is True
        )
        with sqlite3.connect(settings2.db_path) as conn:
            conn.execute("DELETE FROM audit_logs WHERE seq = (SELECT MAX(seq) FROM audit_logs)")
            conn.commit()
        v_tail = client2.get(
            "/v1/compliance/audit/verify", headers=_hdr(admin2["access_token"])
        ).json()
        assert v_tail["valid"] is False

    # Sub-scenario C: row reordering detection
    _api3, client3, settings3 = _make_app_and_client(tmp_path / "case_c")
    with client3:
        admin3 = _login(client3, "alpha_admin", "AlphaAdmin!2026")
        client3.post(
            "/v1/channels/ch_alpha_general/messages",
            headers=_hdr(admin3["access_token"]),
            json={"body": "Order check 1"},
        )
        client3.post(
            "/v1/channels/ch_alpha_general/messages",
            headers=_hdr(admin3["access_token"]),
            json={"body": "Order check 2"},
        )
        with sqlite3.connect(settings3.db_path) as conn:
            r1 = conn.execute("SELECT id, action, details_json, prev_hash, entry_hash FROM audit_logs WHERE seq = 1").fetchone()
            r2 = conn.execute("SELECT id, action, details_json, prev_hash, entry_hash FROM audit_logs WHERE seq = 2").fetchone()
            conn.execute("UPDATE audit_logs SET id = 'tmp_swap' WHERE seq = 1")
            conn.execute(
                "UPDATE audit_logs SET id = ?, action = ?, details_json = ?, prev_hash = ?, entry_hash = ? WHERE seq = 2",
                r1,
            )
            conn.execute(
                "UPDATE audit_logs SET id = ?, action = ?, details_json = ?, prev_hash = ?, entry_hash = ? WHERE seq = 1",
                r2,
            )
            conn.commit()
        v_reord = client3.get(
            "/v1/compliance/audit/verify", headers=_hdr(admin3["access_token"])
        ).json()
        assert v_reord["valid"] is False


@pytest.mark.m5
def test_m5_legal_hold_defers_erasure_and_release_completes_erasure(env) -> None:
    _api, client, settings, _tmp = env
    admin = _login(client, "alpha_admin", "AlphaAdmin!2026")
    alice = _login(client, "alice", "AlicePass!2026")
    bob = _login(client, "bob", "BobPass!2026")

    # Bob posts one message in held channel (ch_alpha_exec) and one in non-held channel (ch_alpha_general)
    m_held = client.post(
        "/v1/channels/ch_alpha_exec/messages",
        headers=_hdr(bob["access_token"]),
        json={"body": "RegulatoryEvidenceToken99 inside exec channel"},
    )
    assert m_held.status_code == 201
    m_held_id = m_held.json()["id"]

    m_free = client.post(
        "/v1/channels/ch_alpha_general/messages",
        headers=_hdr(bob["access_token"]),
        json={"body": "DisposableChatToken88 inside general channel"},
    )
    assert m_free.status_code == 201

    # Bob uploads an attachment in non-held channel and one in held channel
    att_free = client.post(
        "/v1/attachments",
        headers=_hdr(bob["access_token"]),
        json={
            "channel_id": "ch_alpha_general",
            "filename": "bob_free.txt",
            "content_type": "text/plain",
            "content_base64": _b64(b"Bob disposable attachment"),
        },
    ).json()
    att_held = client.post(
        "/v1/attachments",
        headers=_hdr(bob["access_token"]),
        json={
            "channel_id": "ch_alpha_exec",
            "filename": "bob_held.txt",
            "content_type": "text/plain",
            "content_base64": _b64(b"Bob litigation held attachment"),
        },
    ).json()

    with sqlite3.connect(settings.db_path) as conn:
        free_key = conn.execute(
            "SELECT storage_key FROM attachments WHERE id = ?", (att_free["attachment_id"],)
        ).fetchone()[0]
        held_key = conn.execute(
            "SELECT storage_key FROM attachments WHERE id = ?", (att_held["attachment_id"],)
        ).fetchone()[0]
    free_blob_path = Path(settings.storage_dir) / free_key
    held_blob_path = Path(settings.storage_dir) / held_key
    assert free_blob_path.exists()
    assert held_blob_path.exists()

    # Place Legal Hold on ch_alpha_exec
    hold_resp = client.post(
        "/v1/compliance/legal-holds",
        headers=_hdr(admin["access_token"]),
        json={
            "scope_type": "channel",
            "scope_id": "ch_alpha_exec",
            "reason": "Litigation preservation order #LH-2026",
        },
    )
    assert hold_resp.status_code == 201, hold_resp.text
    hold_id = hold_resp.json()["hold_id"]

    # Execute user erasure for Bob
    erasure = client.post(
        "/v1/compliance/erasure/u_alpha_bob", headers=_hdr(admin["access_token"])
    )
    assert erasure.status_code == 200, erasure.text
    er_data = erasure.json()
    assert er_data["status"] == "partial_legal_hold"
    assert er_data["erased_messages"] >= 1
    assert er_data["deferred_messages"] >= 1
    assert er_data["deleted_blobs"] >= 1

    # Non-held message erased & removed from search index; non-held blob deleted from disk
    s_free = client.get(
        "/v1/search", params={"q": "DisposableChatToken88"}, headers=_hdr(alice["access_token"])
    )
    assert s_free.status_code == 200
    assert s_free.json()["results"] == []
    with sqlite3.connect(settings.db_path) as conn:
        stale_rows = conn.execute(
            "SELECT COUNT(*) FROM message_search_index WHERE content LIKE '%DisposableChatToken88%'"
        ).fetchone()[0]
    assert stale_rows == 0
    assert not free_blob_path.exists()

    # Held message MUST remain preserved and marked erasure_deferred_legal_hold; held blob stays on disk
    with sqlite3.connect(settings.db_path) as conn:
        held_row = conn.execute(
            "SELECT body, deleted_at, erasure_status FROM messages WHERE id = ?",
            (m_held_id,),
        ).fetchone()
    assert held_row is not None
    assert "RegulatoryEvidenceToken99" in held_row[0]
    assert held_row[1] is None
    assert held_row[2] == "erasure_deferred_legal_hold"
    assert held_blob_path.exists()

    # Release Legal Hold -> deferred erasure MUST now complete automatically!
    rel = client.delete(
        f"/v1/compliance/legal-holds/{hold_id}", headers=_hdr(admin["access_token"])
    )
    assert rel.status_code == 200, rel.text
    rel_data = rel.json()
    assert rel_data["active"] is False
    assert rel_data["deferred_erased_messages"] >= 1
    assert rel_data["deleted_blobs"] >= 1

    # Previously held message is now erased, purged from search index, and held blob deleted
    s_held_after = client.get(
        "/v1/search", params={"q": "RegulatoryEvidenceToken99"}, headers=_hdr(alice["access_token"])
    )
    assert s_held_after.status_code == 200
    assert s_held_after.json()["results"] == []
    with sqlite3.connect(settings.db_path) as conn:
        held_after = conn.execute(
            "SELECT body, deleted_at, erasure_status FROM messages WHERE id = ?",
            (m_held_id,),
        ).fetchone()
        stale_held_idx = conn.execute(
            "SELECT COUNT(*) FROM message_search_index WHERE message_id = ?",
            (m_held_id,),
        ).fetchone()[0]
    assert held_after[0] == "[ERASED]"
    assert held_after[1] is not None
    assert held_after[2] == "erased"
    assert stale_held_idx == 0
    assert not held_blob_path.exists()

    # Entire audit chain remains valid and records deferral + release + completion
    v_final = client.get("/v1/compliance/audit/verify", headers=_hdr(admin["access_token"])).json()
    assert v_final["valid"] is True
    actions = {
        e["action"]
        for e in client.get("/v1/compliance/audit/logs", headers=_hdr(admin["access_token"])).json()["entries"]
    }
    assert "compliance.erasure_deferred_legal_hold" in actions
    assert "compliance.legal_hold_released" in actions
    assert "compliance.deferred_erasure_completed" in actions


@pytest.mark.m5
def test_m5_compliance_cross_tenant_and_non_admin_authorization(env) -> None:
    _api, client, _settings, _tmp = env
    alice = _login(client, "alice", "AlicePass!2026")
    beta_admin = _login(client, "beta_admin", "BetaAdmin!2026")

    # Regular member cannot create Legal Hold or change DLP policy
    assert (
        client.post(
            "/v1/compliance/legal-holds",
            headers=_hdr(alice["access_token"]),
            json={"scope_type": "channel", "scope_id": "ch_alpha_general", "reason": "Unauthorized"},
        ).status_code
        == 403
    )
    assert (
        client.put(
            "/v1/compliance/dlp-policy",
            headers=_hdr(alice["access_token"]),
            json={"dlp_redact_messages": True},
        ).status_code
        == 403
    )

    # Cross-tenant admin cannot hold or erase tenant_alpha resources
    assert (
        client.post(
            "/v1/compliance/legal-holds",
            headers=_hdr(beta_admin["access_token"]),
            json={"scope_type": "channel", "scope_id": "ch_alpha_exec", "reason": "Cross-tenant"},
        ).status_code
        in (403, 404)
    )
    assert (
        client.post(
            "/v1/compliance/erasure/u_alpha_bob",
            headers=_hdr(beta_admin["access_token"]),
        ).status_code
        in (403, 404)
    )

    # Audit log listing is strictly tenant-scoped
    beta_logs = client.get(
        "/v1/compliance/audit/logs", headers=_hdr(beta_admin["access_token"])
    )
    assert beta_logs.status_code == 200
    assert all(e["tenant_id"] == "tenant_beta" for e in beta_logs.json()["entries"])
