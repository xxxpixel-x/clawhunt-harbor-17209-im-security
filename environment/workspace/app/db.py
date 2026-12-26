"""SQLite database initialization, WAL configuration, and synthetic multi-tenant seed data."""

from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


_PBKDF2_ITERATIONS = int(os.environ.get("IM_PBKDF2_ITERATIONS", "10000"))


def hash_password(password: str, salt: str | None = None, iterations: int | None = None) -> str:
    """Hash a password with PBKDF2-HMAC-SHA256."""
    actual_salt = salt or secrets.token_hex(16)
    iters = iterations if iterations is not None else _PBKDF2_ITERATIONS
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), actual_salt.encode("utf-8"), iters
    ).hex()
    return f"pbkdf2_sha256${iters}${actual_salt}${digest}"


@lru_cache(maxsize=16)
def _seed_password_hash(password: str) -> str:
    """Compute a PBKDF2-HMAC-SHA256 hash once per process for synthetic seed users."""
    return hash_password(password)


def verify_password(password: str, stored_hash: str) -> bool:
    parts = stored_hash.split("$")
    if len(parts) == 4 and parts[0] == "pbkdf2_sha256":
        _, iters_s, salt, expected = parts
        candidate = hash_password(password, salt=salt, iterations=int(iters_s)).split("$")[3]
        return secrets.compare_digest(candidate, expected)
    if len(parts) == 3 and parts[0] == "pbkdf2_sha256":
        _, salt, expected = parts
        candidate = hash_password(password, salt=salt, iterations=100_000).split("$")[3]
        return secrets.compare_digest(candidate, expected)
    return False


class Database:
    """Thread-safe SQLite helper with WAL mode and synthetic multi-tenant fixture seeding."""

    def __init__(self, db_path: str, storage_dir: str) -> None:
        self.db_path = db_path
        self.storage_dir = Path(storage_dir)
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self.init_schema()
        self.seed_if_empty()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS tenants (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    dlp_redact_messages INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    username TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL,
                    is_erased INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
                );

                CREATE TABLE IF NOT EXISTS channels (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (tenant_id) REFERENCES tenants(id)
                );

                CREATE TABLE IF NOT EXISTS channel_members (
                    channel_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'member',
                    joined_at TEXT NOT NULL,
                    PRIMARY KEY (channel_id, user_id),
                    FOREIGN KEY (channel_id) REFERENCES channels(id),
                    FOREIGN KEY (user_id) REFERENCES users(id)
                );

                CREATE TABLE IF NOT EXISTS messages (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    channel_id TEXT NOT NULL,
                    sender_id TEXT NOT NULL,
                    body TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    deleted_at TEXT,
                    erasure_status TEXT NOT NULL DEFAULT 'active',
                    FOREIGN KEY (tenant_id) REFERENCES tenants(id),
                    FOREIGN KEY (channel_id) REFERENCES channels(id),
                    FOREIGN KEY (sender_id) REFERENCES users(id)
                );

                CREATE TABLE IF NOT EXISTS message_search_index (
                    message_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    channel_id TEXT NOT NULL,
                    sender_id TEXT NOT NULL,
                    content TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS read_receipts (
                    channel_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    last_read_message_id TEXT NOT NULL,
                    read_at TEXT NOT NULL,
                    PRIMARY KEY (channel_id, user_id)
                );

                CREATE TABLE IF NOT EXISTS attachments (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    channel_id TEXT NOT NULL,
                    uploader_id TEXT NOT NULL,
                    message_id TEXT,
                    filename TEXT NOT NULL,
                    content_type TEXT NOT NULL,
                    storage_key TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    deleted_at TEXT,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS legal_holds (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    scope_type TEXT NOT NULL,
                    scope_id TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    released_at TEXT
                );

                CREATE TABLE IF NOT EXISTS erasure_requests (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    target_user_id TEXT NOT NULL,
                    requested_by TEXT NOT NULL,
                    status TEXT NOT NULL,
                    erased_messages INTEGER NOT NULL DEFAULT 0,
                    deferred_messages INTEGER NOT NULL DEFAULT 0,
                    deleted_blobs INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    id TEXT UNIQUE NOT NULL,
                    tenant_id TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    resource_type TEXT NOT NULL,
                    resource_id TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    prev_hash TEXT NOT NULL DEFAULT '',
                    entry_hash TEXT NOT NULL DEFAULT ''
                );
                """
            )
            conn.commit()

    def seed_if_empty(self) -> None:
        with self.connect() as conn:
            count = conn.execute("SELECT COUNT(*) FROM tenants").fetchone()[0]
            if count > 0:
                return

            now = utc_now_iso()
            tenants = [
                ("tenant_alpha", "Alpha Meridian Corp", 0, now),
                ("tenant_beta", "Beta Horizon Labs", 0, now),
            ]
            conn.executemany(
                "INSERT INTO tenants (id, name, dlp_redact_messages, created_at) VALUES (?, ?, ?, ?)",
                tenants,
            )

            users = [
                ("u_alpha_admin", "tenant_alpha", "alpha_admin", _seed_password_hash("AlphaAdmin!2026"), "admin", 0, now),
                ("u_alpha_alice", "tenant_alpha", "alice", _seed_password_hash("AlicePass!2026"), "member", 0, now),
                ("u_alpha_bob", "tenant_alpha", "bob", _seed_password_hash("BobPass!2026"), "member", 0, now),
                ("u_alpha_charlie", "tenant_alpha", "charlie", _seed_password_hash("CharliePass!2026"), "member", 0, now),
                ("u_beta_admin", "tenant_beta", "beta_admin", _seed_password_hash("BetaAdmin!2026"), "admin", 0, now),
                ("u_beta_eve", "tenant_beta", "eve", _seed_password_hash("EvePass!2026"), "member", 0, now),
            ]
            conn.executemany(
                """
                INSERT INTO users (id, tenant_id, username, password_hash, role, is_erased, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                users,
            )

            channels = [
                ("ch_alpha_general", "tenant_alpha", "general", now),
                ("ch_alpha_exec", "tenant_alpha", "exec-confidential", now),
                ("ch_beta_general", "tenant_beta", "general", now),
            ]
            conn.executemany(
                "INSERT INTO channels (id, tenant_id, name, created_at) VALUES (?, ?, ?, ?)",
                channels,
            )

            members = [
                ("ch_alpha_general", "u_alpha_admin", "admin", now),
                ("ch_alpha_general", "u_alpha_alice", "member", now),
                ("ch_alpha_general", "u_alpha_bob", "member", now),
                ("ch_alpha_general", "u_alpha_charlie", "member", now),
                ("ch_alpha_exec", "u_alpha_admin", "admin", now),
                ("ch_alpha_exec", "u_alpha_alice", "member", now),
                ("ch_alpha_exec", "u_alpha_bob", "member", now),
                ("ch_beta_general", "u_beta_admin", "admin", now),
                ("ch_beta_general", "u_beta_eve", "member", now),
            ]
            conn.executemany(
                "INSERT INTO channel_members (channel_id, user_id, role, joined_at) VALUES (?, ?, ?, ?)",
                members,
            )

            messages = [
                (
                    "msg_alpha_1",
                    "tenant_alpha",
                    "ch_alpha_general",
                    "u_alpha_alice",
                    "Welcome to Alpha general channel! Quarterly roadmap kickoff.",
                    now,
                    None,
                    "active",
                ),
                (
                    "msg_alpha_exec_1",
                    "tenant_alpha",
                    "ch_alpha_exec",
                    "u_alpha_admin",
                    "Board merger memo: confidential codename Helios-7.",
                    now,
                    None,
                    "active",
                ),
                (
                    "msg_beta_1",
                    "tenant_beta",
                    "ch_beta_general",
                    "u_beta_eve",
                    "Beta secret project Zephyr-9 prototype schedule.",
                    now,
                    None,
                    "active",
                ),
            ]
            conn.executemany(
                """
                INSERT INTO messages (id, tenant_id, channel_id, sender_id, body, created_at, deleted_at, erasure_status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                messages,
            )

            for msg in messages:
                conn.execute(
                    """
                    INSERT INTO message_search_index (message_id, tenant_id, channel_id, sender_id, content)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (msg[0], msg[1], msg[2], msg[3], msg[4]),
                )

            # Seed two synthetic attachments on disk
            alpha_bytes = b"Alpha welcome attachment content\n"
            beta_bytes = b"Beta confidential attachment content\n"
            alpha_path = self.storage_dir / "welcome.txt"
            beta_path = self.storage_dir / "beta_notes.txt"
            alpha_path.write_bytes(alpha_bytes)
            beta_path.write_bytes(beta_bytes)

            attachments = [
                (
                    "att_alpha_1",
                    "tenant_alpha",
                    "ch_alpha_general",
                    "u_alpha_alice",
                    "msg_alpha_1",
                    "welcome.txt",
                    "text/plain",
                    "welcome.txt",
                    len(alpha_bytes),
                    hashlib.sha256(alpha_bytes).hexdigest(),
                    None,
                    now,
                ),
                (
                    "att_beta_1",
                    "tenant_beta",
                    "ch_beta_general",
                    "u_beta_eve",
                    "msg_beta_1",
                    "beta_notes.txt",
                    "text/plain",
                    "beta_notes.txt",
                    len(beta_bytes),
                    hashlib.sha256(beta_bytes).hexdigest(),
                    None,
                    now,
                ),
            ]
            conn.executemany(
                """
                INSERT INTO attachments (
                    id, tenant_id, channel_id, uploader_id, message_id,
                    filename, content_type, storage_key, size_bytes, sha256, deleted_at, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                attachments,
            )
            conn.commit()
