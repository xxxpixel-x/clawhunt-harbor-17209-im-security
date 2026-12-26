# Harbor Ultra Long Horizon Benchmark — Enterprise IM Security Hardening & Compliance (`bibi/im-security-compliance-17209`)

A 100% original, offline-reproducible **Harbor (`schema_version = "1.4"`)** Ultra Long Horizon engineering benchmark task modeling cross-subsystem security hardening and regulatory compliance transformation for a multi-tenant Enterprise Instant Messaging & File Collaboration backend (**Python 3.12 + FastAPI HTTP/WebSocket + SQLite WAL + Local Blob Storage**).

## Package Layout

```text
.
├── README.md
├── RIGHTS_AND_PROVENANCE.md
├── task.toml                       # Harbor v1.4 task manifest (shared, no-network, /workspace)
├── instruction.md                  # Bilingual engineering threat model & compliance specification
├── environment/
│   ├── Dockerfile                  # python:3.12-slim + pinned wheels
│   └── workspace/                  # Baseline enterprise IM service with real multi-module flaws
│       ├── requirements.txt
│       ├── app/                    # config, db, auth, ws_manager, messaging, attachments, preview, compliance, main
│       └── tests/test_baseline_im.py
├── solution/
│   ├── solve.sh                    # Applies solution.patch & verifies zero functional regression
│   └── solution.patch              # Unified diff from baseline -> fully hardened & compliant service
├── tests/
│   ├── pytest.ini
│   ├── test.sh                     # Clears reward.txt first, runs full suite, writes 1/0 + details.json
│   └── test_harbor_verifier.py     # 25 black-box attack, security & compliance tests (M1..M5)
├── milestones/
│   ├── milestones.json             # 5-milestone DAG metadata
│   ├── dependency_graph.mmd        # Mermaid DAG (M1 -> M2/M3/M4 -> M5)
│   └── checkpoints/m1.sh .. m5.sh  # Per-milestone verification scripts
├── scripts/
│   ├── run_mutation_test.py        # 30 behavioral security/compliance semantic mutants
│   ├── run_anti_cheat_audit.py     # 8 behavioral anti-cheat workspace audits
│   └── scan_provenance_hygiene.py  # Static secret/token/env/PII provenance hygiene scanner
└── reports/                        # Generated verification reports (mutation_report, anti_cheat_audit)
```

## Five Coupled Milestones

| Milestone | Scope | Checkpoint |
| :--- | :--- | :--- |
| **M1** | Multi-Tenant RBAC/ABAC & BOLA/IDOR Defense (REST, Search, Attachments, WS Handshake) | `milestones/checkpoints/m1.sh` |
| **M2** | Asymmetric RS256 `kid` Rotation, Refresh Replay Family Revocation & Live WS Kickout (`4401`/`4403`) | `milestones/checkpoints/m2.sh` |
| **M3** | UUID Blob Storage, Short-Lived HMAC-SHA256 Signed Downloads, Path-Traversal/Symlink & Magic-Byte MIME Defense | `milestones/checkpoints/m3.sh` |
| **M4** | Offline-Deterministic SSRF / DNS Rebinding / Redirect Hop Protection & Rich-Text XSS Sanitization | `milestones/checkpoints/m4.sh` |
| **M5** | Synthetic PII Redaction, Tamper-Evident SHA-256 Audit Chain & Legal Hold vs User Erasure Coordination | `milestones/checkpoints/m5.sh` |

## Local Verification Commands

```bash
# 1. Verify baseline passes functional tests but fails Harbor verifier (reward.txt == 0)
PYTHONPATH=environment/workspace pytest -q environment/workspace/tests/test_baseline_im.py
WORKSPACE_DIR=environment/workspace VERIFIER_LOG_DIR=/tmp/vlog_base bash tests/test.sh || true
cat /tmp/vlog_base/reward.txt

# 2. Apply oracle reference solution to a clean copy and verify reward.txt == 1
cp -a environment/workspace /tmp/im_solved
WORKSPACE_DIR=/tmp/im_solved bash solution/solve.sh
WORKSPACE_DIR=/tmp/im_solved VERIFIER_LOG_DIR=/tmp/vlog_solved bash tests/test.sh
cat /tmp/vlog_solved/reward.txt

# 3. Run all 5 milestone checkpoints
for m in m1 m2 m3 m4 m5; do
  WORKSPACE_DIR=/tmp/im_solved bash milestones/checkpoints/${m}.sh
done

# 4. Run mutation testing, anti-cheat audit, and provenance hygiene scan
python3 scripts/run_mutation_test.py --task-root . --output-dir reports
python3 scripts/run_anti_cheat_audit.py --task-root . --output-dir reports
python3 scripts/scan_provenance_hygiene.py --root .
```
