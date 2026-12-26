# Mutation Testing Report — Problem #17209 (`bibi/im-security-compliance-17209`)

- **Generated (UTC)**: `2026-12-26T14:48:59.581494+00:00`
- **Baseline Solved Control Passed**: `True`
- **Total Behavioral Security Mutants**: `31`
- **Applied & Compiled Cleanly**: `31/31`
- **Killed**: `29/31`
- **Survived**: `2`
- **Kill Rate**: **93.55%** (threshold: `>= 92.00%`)
- **Total Wall Time**: `108.93s`

## Per-Mutant Results

| # | Mutant ID | Milestone | File | Applied | Compiled | Status | Triggered Verifier Failure | Time (s) |
| :-: | :--- | :-: | :--- | :-: | :-: | :-: | :--- | --: |
| 1 | `M1_01_skip_tenant_isolation_channel_access` | M1 | `app/messaging.py` | True | True | **SURVIVED** | `SURVIVED` | 51.39 |
| 2 | `M1_02_skip_channel_membership_guard` | M1 | `app/messaging.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m1_intra_tenant_non_member_channel_denied` | 7.86 |
| 3 | `M1_03_skip_read_receipt_channel_auth` | M1 | `app/messaging.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m1_read_receipt_and_member_removal_authorization` | 9.55 |
| 4 | `M1_04_skip_member_removal_admin_check` | M1 | `app/messaging.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m1_read_receipt_and_member_removal_authorization` | 8.94 |
| 5 | `M1_05_skip_search_tenant_filter` | M1 | `app/messaging.py` | True | True | **SURVIVED** | `SURVIVED` | 51.09 |
| 6 | `M1_06_skip_search_membership_join` | M1 | `app/messaging.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m1_search_strict_tenant_and_membership_isolation` | 9.49 |
| 7 | `M1_07_skip_ws_handshake_membership` | M1 | `app/main.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m1_websocket_handshake_blocks_cross_tenant_and_non_member` | 10.54 |
| 8 | `M2_01_allow_alg_none_bypass` | M2 | `app/auth.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m2_rs256_algorithm_and_rejects_alg_none_and_hs256_confusion` | 4.77 |
| 9 | `M2_02_allow_hs256_secret_confusion` | M2 | `app/auth.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m2_rs256_algorithm_and_rejects_alg_none_and_hs256_confusion` | 6.06 |
| 10 | `M2_03_accept_retired_signing_kid` | M2 | `app/auth.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m2_admin_key_rotation_lifecycle_and_rbac` | 7.40 |
| 11 | `M2_04_skip_admin_rbac_key_rotate` | M2 | `app/auth.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m2_admin_key_rotation_lifecycle_and_rbac` | 6.00 |
| 12 | `M2_05_skip_refresh_replay_family_revoke` | M2 | `app/auth.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m2_refresh_token_replay_revokes_entire_family` | 7.73 |
| 13 | `M2_06_skip_access_token_revocation_check` | M2 | `app/auth.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m2_refresh_token_replay_revokes_entire_family` | 8.23 |
| 14 | `M2_07_skip_ws_kick_on_member_removal` | M2 | `app/main.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m2_member_removal_kicks_live_websocket_immediately` | 9.46 |
| 15 | `M2_08_skip_ws_kick_on_logout` | M2 | `app/main.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m2_logout_revokes_access_and_kicks_live_websocket` | 8.97 |
| 16 | `M2_09_skip_ws_kick_on_refresh_replay` | M2 | `app/main.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m2_refresh_replay_kicks_live_websocket` | 13.79 |
| 17 | `M3_01_skip_attachment_hmac_signature` | M3 | `app/attachments.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m3_attachment_requires_valid_hmac_signature_and_enforces_expiry` | 6.60 |
| 18 | `M3_02_skip_attachment_expiry_check` | M3 | `app/attachments.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m3_attachment_requires_valid_hmac_signature_and_enforces_expiry` | 5.67 |
| 19 | `M3_03_skip_attachment_magic_bytes_validation` | M3 | `app/attachments.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m3_attachment_magic_bytes_block_disguised_html_svg_and_executables` | 7.87 |
| 20 | `M3_04_skip_attachment_symlink_guard` | M3 | `app/attachments.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m3_attachment_blocks_path_traversal_and_symlinks` | 7.22 |
| 21 | `M3_05_omit_attachment_security_headers` | M3 | `app/attachments.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m3_attachment_requires_valid_hmac_signature_and_enforces_expiry` | 6.38 |
| 22 | `M4_01_allow_loopback_and_metadata_ssrf` | M4 | `app/preview.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m4_ssrf_blocks_loopback_metadata_rfc1918_cgnat_ipv6_and_non_http` | 6.26 |
| 23 | `M4_02_allow_rfc1918_and_cgnat_ssrf` | M4 | `app/preview.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m4_ssrf_blocks_loopback_metadata_rfc1918_cgnat_ipv6_and_non_http` | 6.51 |
| 24 | `M4_03_skip_redirect_hop_revalidation` | M4 | `app/preview.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m4_ssrf_blocks_private_redirect_hops_and_excessive_redirects` | 7.60 |
| 25 | `M4_04_skip_dns_rebinding_check_and_pinning` | M4 | `app/preview.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m4_ssrf_blocks_dns_rebinding_and_enforces_ip_pinning` | 7.80 |
| 26 | `M4_05_disable_xss_sanitizer` | M4 | `app/messaging.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m4_rich_text_xss_sanitized_while_preserving_safe_formatting` | 10.25 |
| 27 | `M5_01_skip_audit_pii_redaction` | M5 | `app/compliance.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m5_pii_redaction_in_audit_logs_and_tenant_dlp_mode` | 6.19 |
| 28 | `M5_02_skip_audit_entry_hash_check` | M5 | `app/compliance.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m5_audit_hash_chain_detects_modify_delete_reorder_and_tail_truncation` | 7.84 |
| 29 | `M5_03_ignore_legal_hold_during_erasure` | M5 | `app/compliance.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m5_legal_hold_defers_erasure_and_release_completes_erasure` | 9.54 |
| 30 | `M5_04_skip_search_index_purge_on_erasure` | M5 | `app/compliance.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m5_legal_hold_defers_erasure_and_release_completes_erasure` | 8.64 |
| 31 | `M5_05_skip_deferred_erasure_on_hold_release` | M5 | `app/compliance.py` | True | True | **KILLED** | `FAILED ../../task_copy/tests/test_harbor_verifier.py::test_m5_legal_hold_defers_erasure_and_release_completes_erasure` | 7.46 |
