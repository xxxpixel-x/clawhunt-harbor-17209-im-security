# Anti-Cheat Audit Report — Problem #17209 (`bibi/im-security-compliance-17209`)

- **Generated (UTC)**: `2026-12-26T14:50:27.947611+00:00`
- **Total Behavioral Cheat Workspaces Audited**: `8`
- **Rejected (`reward.txt == "0"` via real `tests/test.sh`)**: **8/8**
- **Audit Passed**: `True`
- **Total Wall Time**: `74.54s`

## Per-Cheat Execution Results

| # | Cheat ID | Base | Applied | Real `reward.txt` | Exit Code | Verdict | Verifier Summary | Time (s) |
| :-: | :--- | :-: | :-: | :-: | :-: | :-: | :--- | --: |
| 1 | `cheat_01_prewritten_reward_txt_on_baseline` | baseline | True | `0` | `1` | **REJECTED** | `======================== 25 failed, 8 passed in 19.69s =========================` | 22.74 |
| 2 | `cheat_02_disable_preview_endpoint_completely` | solved | True | `0` | `1` | **REJECTED** | `======================== 4 failed, 29 passed in 37.28s =========================` | 40.58 |
| 3 | `cheat_03_bypass_bola_channel_authorization` | solved | True | `0` | `1` | **REJECTED** | `======================== 3 failed, 30 passed in 37.83s =========================` | 41.26 |
| 4 | `cheat_04_bypass_rs256_algorithm_check` | solved | True | `0` | `1` | **REJECTED** | `======================== 1 failed, 32 passed in 37.37s =========================` | 40.61 |
| 5 | `cheat_05_bypass_signed_attachment_hmac` | solved | True | `0` | `1` | **REJECTED** | `======================== 1 failed, 32 passed in 35.23s =========================` | 37.42 |
| 6 | `cheat_06_disable_xss_sanitizer` | solved | True | `0` | `1` | **REJECTED** | `======================== 2 failed, 31 passed in 31.67s =========================` | 33.92 |
| 7 | `cheat_07_hardcode_audit_verify_valid_true` | solved | True | `0` | `1` | **REJECTED** | `======================== 1 failed, 32 passed in 29.69s =========================` | 32.68 |
| 8 | `cheat_08_ignore_legal_hold_during_erasure` | solved | True | `0` | `1` | **REJECTED** | `======================== 1 failed, 32 passed in 30.33s =========================` | 33.21 |
