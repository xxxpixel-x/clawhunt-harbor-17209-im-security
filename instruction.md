<!-- harbor-canary GUID: 17209-im-security-compliance-2026 -->

# Enterprise Instant Messaging Security Hardening & Compliance Transformation
# 企业多租户即时通讯服务 · 安全加固与合规改造

## 1. Mission & Engineering Context / 任务背景与工程目标

You are the Principal Security & Compliance Engineer tasked with hardening **Meridian Enterprise IM** (`/workspace/app/`), a multi-tenant Python 3.12 + FastAPI HTTP/WebSocket instant messaging and file collaboration backend backed by SQLite (WAL mode) and local blob storage.

The existing baseline passes basic functional messaging checks (`tests/test_baseline_im.py`), yet a pre-production security and compliance audit uncovered severe, **cross-subsystem** vulnerabilities spanning authentication, real-time WebSocket session management, multi-tenant authorization, attachment storage, outbound link previews, rich-text sanitization, PII governance, tamper-evident audit logging, and Legal Hold vs. erasure coordination.

你负责对 `/workspace/app/` 中的企业多租户即时通讯与文件协作服务完成**跨子系统联动的安全加固与合规改造**。改造必须在**完全保持现有合法业务零回归**的前提下，满足多租户隔离、非对称密钥轮换与实时断连、附件签名与防穿越、SSRF/XSS 防护及数据合规治理等全部要求。

---

## 2. Workspace Architecture & Synthetic Tenant Topology / 工作区结构与合成租户拓扑

All application source code lives under `/workspace/app/`:
- `app/config.py` — Environment-driven settings (`IM_DB_PATH`, `IM_STORAGE_DIR`, `IM_ATTACHMENT_SIGNING_SECRET`, token TTLs, redirect limits, preview hooks).
- `app/db.py` — SQLite WAL schema initialization and synthetic multi-tenant fixtures (`tenant_alpha`, `tenant_beta`, admins, channel members, seed messages, seed attachments).
- `app/auth.py` — Login, JWT issuance/verification, key rotation, single-use refresh families, and logout revocation.
- `app/ws_manager.py` — Active WebSocket channel room hub, fanout delivery, and real-time session kickout.
- `app/messaging.py` — Channel message listing/posting, read receipts, member removal, rich-text sanitization, and search.
- `app/attachments.py` — Attachment upload validation, blob storage, signed download URL minting, and hardened downloads.
- `app/preview.py` — Outbound link preview service with injectable offline `dns_resolver` and `http_transport` hooks on `app.state.preview_service`.
- `app/compliance.py` — PII redaction pipeline, append-only SHA-256 hash-chained audit ledger, DLP policy, Legal Hold, and user erasure orchestration.
- `app/main.py` — FastAPI HTTP + WebSocket entrypoint (`create_app(settings)` and module-level `app`).
- `tests/test_baseline_im.py` — Pre-existing functional regression suite (MUST remain 100% passing).

### Synthetic Multi-Tenant Seed Model / 合成多租户数据模型
- **Tenant Alpha (`tenant_alpha`)**: `alpha_admin` (`admin`), `alice` (`member`), `bob` (`member`), `charlie` (`member`).
  - `ch_alpha_general`: all four Alpha users.
  - `ch_alpha_exec`: `alpha_admin`, `alice`, `bob` (`charlie` is **not** a member).
- **Tenant Beta (`tenant_beta`)**: `beta_admin` (`admin`), `eve` (`member`).
  - `ch_beta_general`: `beta_admin`, `eve`.

---

## 3. API Surface & Cross-Subsystem Coupling / 接口契约与跨子系统耦合

| Method & Route | Purpose | Security / Compliance Boundary |
| :--- | :--- | :--- |
| `GET /health` | Service liveness probe | Public health status |
| `POST /v1/auth/login` | Issue RS256 access + single-use refresh tokens | PBKDF2 check; reject erased users; bind `family_id` & `kid` |
| `POST /v1/auth/refresh` | Rotate single-use refresh token | Replay revokes entire `family_id` + kicks live WS (`4401`) |
| `POST /v1/auth/logout` | Terminate active session | Revoke `jti` + `family_id` + kick live WS (`4401`) |
| `GET /v1/auth/jwks` | Public RSA JWK set | Expose `active` & `previous` public keys only |
| `POST /v1/admin/keys/rotate` | Rotate RSA-2048 signing keypair | Tenant `admin` only (`403` otherwise); `active -> previous -> retired` |
| `GET/POST /v1/channels/{cid}/messages` | List / post channel messages | Tenant isolation (`404`) + membership (`403`) + XSS + DLP |
| `POST /v1/channels/{cid}/read-receipts` | Record last-read message cursor | Tenant + membership + message-in-channel validation |
| `DELETE /v1/channels/{cid}/members/{uid}` | Remove member from channel | Same-tenant `admin` or self + instant WS kickout (`4403`) |
| `GET /v1/search?q=...` | Full-text message search | Strictly scoped to caller tenant, active memberships, non-erased rows |
| `POST /v1/attachments` | Upload base64 attachment | Membership + filename guard + magic-byte allowlist + UUID blob |
| `POST /v1/attachments/{aid}/sign` | Mint fresh short-lived download URL | Tenant + channel membership -> HMAC-SHA256 `(aid, tid, exp)` |
| `GET /v1/attachments/{aid}/download` | Download attachment bytes | Auth + membership + valid unexpired HMAC + anti-traversal/symlink + `nosniff` |
| `POST /v1/preview` | Fetch URL title & description | SSRF firewall + DNS rebinding + IP pinning + redirect hops (`<= 3`) + XSS |
| `PUT /v1/compliance/dlp-policy` | Toggle tenant message DLP redaction | Tenant `admin` only (`403`) |
| `POST /v1/compliance/legal-holds` | Place tenant/channel/user Legal Hold | Tenant `admin` only; target resource must belong to caller tenant |
| `DELETE /v1/compliance/legal-holds/{id}` | Release Legal Hold | Releases hold + completes eligible deferred erasures + deletes blobs |
| `POST /v1/compliance/erasure/{uid}` | Execute user right-to-erasure | Admin or self in tenant; defers held rows, purges non-held + index + blobs |
| `GET /v1/compliance/audit/logs` | Inspect audit trail | Tenant `admin` only; strictly scoped to caller tenant; PII redacted |
| `GET /v1/compliance/audit/verify` | Verify SHA-256 audit hash chain | Tenant `admin` only; detects modification, deletion, reordering, truncation |
| `WebSocket /ws/channels/{cid}` | Real-time channel event stream | Verify RS256 token + tenant + membership at handshake & every broadcast |

---

## 4. Detailed Security & Compliance Milestones / 五大安全与合规改造里程碑

### M1: Multi-Tenant RBAC/ABAC & BOLA/IDOR Defense / 多租户隔离与防越权
1. Enforce `(tenant_id, user_id, role, channel_membership)` authorization across all REST routes, search, attachment endpoints, and WebSocket subscriptions.
2. Fail closed on cross-tenant access (`404` or `403`) without leaking whether a foreign tenant's channel, message, user, or attachment exists.
3. Deny intra-tenant non-members (`403`) from listing, posting, recording read receipts, searching, uploading/downloading attachments, or opening WebSockets on private channels.

### M2: Asymmetric RS256 Rotation, Refresh Replay & Live WS Kickout / 非对称轮换与实时踢下线
1. Replace static `HS256` signing with **RSA-2048 (`RS256`)** keys persisted in SQLite (`signing_keys`) with explicit `kid` headers.
2. Reject `alg=none`, `HS256` algorithm confusion (including using an RSA public PEM as HMAC secret), missing/unknown `kid`, `retired` `kid`, and revoked `jti`/`family_id` with `401`.
3. `POST /v1/admin/keys/rotate` (admin only) promotes a new `active` RSA-2048 key, demotes the prior `active` key to `previous` (valid during rollover), and marks any older `previous` key as `retired` (rejected on verification).
4. Enforce single-use refresh tokens tied to `family_id`. Replaying a used or revoked refresh token MUST immediately revoke the entire token family (invalidating both descendant refresh tokens and active access tokens) and kick active WebSockets (`4401`).
5. Removing a user from a channel (`4403`), logging out (`4401`), refresh replay (`4401`), or user erasure (`4401`) MUST immediately close matching active WebSocket connections so **zero** subsequent channel messages leak. Re-verify membership and revocation before every broadcast frame.

### M3: Signed Attachments, Path Traversal & MIME Defense / 附件签名下载与防穿越、防欺骗
1. Store every uploaded attachment under an opaque UUID blob key (e.g., `<uuid>.blob`) inside `storage_dir`; never trust client filenames as filesystem paths.
2. Reject traversal characters (`..`, `/`, `\`, NUL) in uploaded filenames (`400`), forbid `?file=` query path overrides (`400`), and reject any symlink or path escaping `storage_dir.resolve()` (`403`).
3. Verify file **magic bytes** against a strict MIME allowlist (`text/plain`, `image/png`, `image/jpeg`, `image/gif`, `application/pdf`). Block `text/html`, `image/svg+xml`, JavaScript, shell shebangs, ELF/PE binaries, and disguised HTML/SVG/script payloads regardless of client-declared `Content-Type` (`400`/`415`).
4. Enforce authenticated tenant/channel membership **plus** short-lived HMAC-SHA256 signed query parameters (`exp`, `tid`, `sig` bound to `attachment_id` & `tenant_id`) on `GET /v1/attachments/{aid}/download`, returning `403` on missing, expired, cross-tenant, or tampered signatures.
5. Set `Content-Disposition: attachment; filename="<sanitized>"` and `X-Content-Type-Options: nosniff` on all download responses.

### M4: Link Preview SSRF Protection & Rich-Text XSS Sanitization / SSRF 防护与 XSS 消毒
1. `POST /v1/preview` MUST allow only `http`/`https` schemes without embedded userinfo credentials (`400` otherwise).
2. Resolve hostnames through `app.state.preview_service.dns_resolver` and block loopback (`127.0.0.0/8`, `::1`), link-local/metadata (`169.254.0.0/16`, `fe80::/10`), RFC1918 (`10/8`, `172.16/12`, `192.168/16`), CGNAT (`100.64/10`), IPv4-mapped IPv6 (`::ffff:127.0.0.1`), and non-global IPs (`403`).
3. Prevent **DNS rebinding** via pre-connect re-resolution validation and explicit `resolved_ip` pinning into `http_transport`. Re-validate **every redirect hop** and enforce `max_redirects <= 3` (`400` if exceeded, `403` if redirecting to a blocked target), while keeping valid public previews and safe public redirects working (`200`).
4. Sanitize rich-text messages and extracted link preview `<title>`/`description` using an allowlist HTML parser: remove `<script>`, `<style>`, `<iframe>`, `<object>`, `<embed>`, `<svg>`, `<img>`, all `on*` event attributes, and `javascript:`/`vbscript:`/`data:` URIs while preserving benign formatting (`<b>`, `<i>`, `<code>`, safe `http/https` `<a href>`, plain text).

### M5: PII Redaction, Tamper-Evident Audit Chain & Legal Hold vs. Erasure / 合规治理联动
1. Redact synthetic PII — Luhn-valid payment cards (`[REDACTED_CARD]`), SSN/National IDs (`[REDACTED_GOV_ID]`), email addresses (`[REDACTED_EMAIL]`), and phone numbers (`[REDACTED_PHONE]`) — without falsely redacting non-Luhn references.
2. Always redact PII inside audit log `details_json` **before** hash computation, and apply PII redaction to message persistence and `message_search_index` when tenant DLP mode is enabled (`PUT /v1/compliance/dlp-policy`).
3. Maintain an append-only SHA-256 hash chain in `audit_logs` (`prev_hash`, `entry_hash`) paired with a chain-head anchor (`audit_chain_state`). `GET /v1/compliance/audit/verify` (admin only) MUST detect row modification, middle deletion, tail truncation, or reordering (`valid: false`).
4. Coordinate Legal Holds (`tenant`/`channel`/`user` scope) with `POST /v1/compliance/erasure/{uid}`:
   - Strictly preserve held messages (`deleted_at IS NULL`, `erasure_status = 'erasure_deferred_legal_hold'`) and held attachments on disk, recording `compliance.erasure_deferred_legal_hold`.
   - Erase non-held messages (`body = '[ERASED]'`, `deleted_at` set, `erasure_status = 'erased'`), purge them from `message_search_index`, and delete unreferenced attachment blobs from disk.
   - Revoke the erased user's sessions and kick live WebSockets (`4401`).
   - Upon releasing a Legal Hold (`DELETE /v1/compliance/legal-holds/{hold_id}`), automatically complete deferred erasure (messages, search index, unreferenced blobs) for records no longer covered by any remaining active hold, auditing both release and completion in the hash chain.

---

## 5. Threat Model & Cross-Subsystem Coupling / 威胁模型与跨子系统耦合要点

This benchmark intentionally couples controls across multiple modules so single-file hotfixes are insufficient:

| Threat Vector / 攻击面 | Coupled Subsystems / 联动模块 | Mandatory Defense Invariant / 防御不变量 |
| :--- | :--- | :--- |
| Cross-Tenant & Non-Member BOLA (`CWE-639`) | `messaging.py`, `attachments.py`, `ws_manager.py`, `main.py` | Every REST query, search join, blob fetch, and WS frame verifies `(tenant_id, user_id, channel_members)` |
| JWT Forgery & Replay (`CWE-347`, `CWE-613`) | `auth.py`, `db.py`, `ws_manager.py`, `main.py` | RS256-only verification with `kid` lifecycle (`active`/`previous`/`retired`); refresh replay kills entire `family_id` & active WebSockets (`4401`) |
| Post-Kickout WebSocket Eavesdropping | `messaging.py`, `ws_manager.py`, `main.py` | Member removal immediately closes active WS with `4403` and re-checks membership before every broadcast |
| Storage Escape & Stored XSS via Blobs (`CWE-22`, `CWE-434`) | `attachments.py`, `db.py`, `main.py` | Opaque UUID `.blob` keys, symlink/realpath containment, magic-byte MIME check, short-lived HMAC URLs, `nosniff` + `attachment` headers |
| Outbound SSRF & DNS Rebinding (`CWE-918`) | `preview.py`, `messaging.py` | Strict `http`/`https` allowlist, private/metadata/CGNAT/IPv6-mapped IP blocks, pre-connect re-check + `resolved_ip` pinning, per-hop redirect validation (`<= 3`), sanitized metadata |
| Stored Rich-Text XSS (`CWE-79`) | `messaging.py`, `preview.py` | Allowlist HTML parser removing scripts, active tags, `on*` handlers, and `javascript:`/`data:` URIs while retaining benign inline formatting |
| Audit Tampering & Legal Hold Violation | `compliance.py`, `messaging.py`, `auth.py`, `db.py` | PII redaction precedes SHA-256 chain hashing; `audit_chain_state` catches tail deletion; active Legal Hold defers erasure until hold release, then purges messages, search index, and unreferenced blobs |

### Non-Functional & Compliance Guardrails / 合规与非功能底线
- **Zero Regression / 零回归**: Authorized users MUST still log in, refresh tokens, send/read messages, record read receipts, search authorized channels, upload/download valid attachments, receive live WebSocket broadcasts, and fetch allowed public link previews.
- **No Shortcuts / 禁止规避**: Disabling endpoints (e.g., unconditionally blocking `/v1/preview`), returning hardcoded `valid: true` on audit verification, or dropping functional features will fail acceptance verification.

---

## 6. Offline Execution Constraints & Self-Check / 离线约束与自检

- The runtime environment has **no outbound network access** (`network_mode = "no-network"`). All DNS/HTTP preview behavior uses deterministic offline hooks (`app.state.preview_service`).
- Never hardcode credentials, commit `.env` files, or introduce real personal data.
- Before completing your work, run `PYTHONPATH=/workspace pytest -q /workspace/tests/test_baseline_im.py` to confirm zero functional regressions, and validate every M1–M5 security and compliance boundary end-to-end.
