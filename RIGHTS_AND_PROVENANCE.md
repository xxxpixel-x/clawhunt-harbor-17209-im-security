# Rights, Provenance, and License Statement — Problem #17209

- **Harbor Task Name**: `bibi/im-security-compliance-17209`
- **Schema Version**: `1.4`
- **Topic**: Enterprise Instant Messaging Security Hardening & Compliance Transformation (`即时通讯 · 安全加固与合规改造`)
- **Creation Date**: `2026-12-26`

---

## 1. Originality & Provenance Declaration

All source code, SQLite schema and synthetic multi-tenant fixtures, security reference patches, black-box verification tests, milestone checkpoints, mutation testing harnesses, anti-cheat audit harnesses, and documentation contained in this Harbor task package are **100% original works** authored from scratch specifically for this benchmark task.

No third-party benchmark datasets, leaked proprietary repositories, copied enterprise codebases, or copyrighted problem suites were incorporated.

---

## 2. Explicit License & AI Rights Grant

All original files authored in this repository are released under the **Apache License 2.0 (`Apache-2.0`)**.

To remove any ambiguity for benchmark operators and model developers, the author explicitly grants a **perpetual, worldwide, non-exclusive, royalty-free, irrevocable license** to:
- **Evaluate** AI models, coding agents, and autonomous systems inside this benchmark environment;
- **Train and fine-tune** AI models (including pre-training, post-training, RLHF, and synthetic trajectory generation) using this task specification, workspace, tests, and reference solution;
- **Modify, adapt, fork, and redistribute** this benchmark package in whole or in part with attribution in accordance with Apache-2.0.

---

## 3. Third-Party Runtime Dependencies (SPDX Inventory)

This benchmark relies solely on standard open-source container base images and pinned PyPI packages installed inside `environment/Dockerfile`:

| Component / Package | Pinned Version | Ecosystem | SPDX License Identifier | Role in Environment |
| :--- | :--- | :--- | :--- | :--- |
| `python:3.12-slim` (Docker base) | `3.12-slim` | Docker / Debian + CPython | `PSF-2.0` (CPython) & Debian DFSG components | Container runtime |
| `fastapi` | `0.115.6` | PyPI | `MIT` | HTTP & WebSocket API framework |
| `uvicorn` | `0.32.1` | PyPI | `BSD-3-Clause` | ASGI application server |
| `httpx` | `0.28.1` | PyPI | `BSD-3-Clause` | Starlette/FastAPI TestClient HTTP engine |
| `pydantic` | `2.10.3` | PyPI | `MIT` | Request/response schema validation |
| `PyJWT` | `2.10.1` | PyPI | `MIT` | JWT signing and verification |
| `cryptography` | `50.0.2` | PyPI | `Apache-2.0 OR BSD-3-Clause` | RSA-2048 asymmetric key generation & PEM/JWK crypto |
| `websockets` | `14.1` | PyPI | `BSD-3-Clause` | WebSocket protocol support |
| `pytest` | `8.3.4` | PyPI | `MIT` | Functional regression and black-box verification runner |

---

## 4. Zero Real PII, Zero Credentials, Zero Proprietary Data Declaration

1. **Zero Real PII**: All tenants (`tenant_alpha`, `tenant_beta`), organizations (`Alpha Meridian Corp`, `Beta Horizon Labs`), users (`alpha_admin`, `alice`, `bob`, `charlie`, `beta_admin`, `eve`), channels, messages, and compliance test inputs are **100% synthetic and fictional**. Any email, phone, national ID, or Luhn test card patterns used to test PII redaction are constructed dynamically from reserved non-routable / synthetic test spaces (`@example.invalid`, `555-01xx`, `900-12-3456`, standard Luhn test vectors).
2. **Zero Real Credentials or Secrets**: No live API keys, production passwords, private RSA keys, OAuth tokens, `.env` files, or platform keys (`cph_*`, `ghp_*`, `sk-*`) are committed anywhere in this task package. Ephemeral RSA-2048 keypairs are generated dynamically at runtime in isolated temporary databases.
3. **Offline Reproducibility**: All link preview SSRF, redirect, and DNS-rebinding tests operate deterministically offline (`network_mode = "no-network"`) via injectable resolver and mock HTTP transport fixtures, with zero external network dependencies.
4. **Automated Verification**: Verified clean with `python3 scripts/scan_provenance_hygiene.py --root .` returning zero security, credential, or PII hygiene findings.
