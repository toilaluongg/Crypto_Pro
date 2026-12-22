# Ma trận truy vết Threat → Requirement → Rule → Test → Evidence

> Tệp sinh tự động bằng `keynonce-guard docs` từ `src/keynonce_guard/resources/traceability.json`; `tests/test_traceability.py` kiểm tra mọi test được tham chiếu tồn tại và tệp này khớp dữ liệu.

## Threat

- **TH-01** — Kẻ tấn công đọc được khóa từ mã nguồn, artefact hoặc traffic
- **TH-02** — Nonce/IV dự đoán được hoặc lặp làm vỡ AEAD/chữ ký
- **TH-03** — Ciphertext/tag bị sửa mà hệ thống vẫn chấp nhận hoặc lộ oracle
- **TH-04** — Khóa dùng sai vòng đời (quá hạn, không rotate, đa mục đích)
- **TH-05** — Kênh truyền TLS/SSH/DTLS bị hạ cấp hoặc cấu hình yếu cho phép AitM
- **TH-06** — Credential/token đi qua kênh rõ hoặc token không được ký
- **TH-07** — Input độc hại (PCAP/ZIP/source) làm crash, tràn tài nguyên hoặc thực thi code
- **TH-08** — AI/LLM bịa bằng chứng, đổi kết luận hoặc làm lộ secret
- **TH-09** — Thư viện mật mã/phụ thuộc có version nằm trong range CVE đã công bố (gồm CVE đang bị khai thác theo CISA KEV)
- **TH-10** — Secret/khóa trong KMS, secret store hoặc file private key bị truy cập, đọc hàng loạt hoặc hủy trái phép
- **TH-11** — Phát hành khi finding high/critical chưa có người duyệt, hoặc coi việc bỏ tệp đầu vào là đã sửa

## Security requirement

- **SR-01** — Khóa phải sinh từ CSPRNG/KMS và không xuất hiện dạng rõ ngoài ranh giới bảo vệ
- **SR-02** — Nonce AEAD phải duy nhất theo khóa, đủ độ dài và không suy ra từ thời gian/bộ đếm reset
- **SR-03** — Giải mã phải fail-closed khi tag sai; lỗi không phân biệt padding/MAC
- **SR-04** — Khóa phải có vòng đời: hạn dùng, rotate, một mục đích
- **SR-05** — Kênh truyền dùng TLS1.2+/SSH hiện đại, PFS, nhóm/khóa >= 2048 bit, chứng chỉ hợp lệ
- **SR-06** — Credential/token chỉ truyền trong kênh mã hóa; token phải được ký bằng thuật toán mạnh
- **SR-07** — Mọi input chỉ được parse trong budget; không import/exec nội dung upload
- **SR-08** — AI chỉ giải thích trên evidence đã redact; không đổi status/severity/confidence
- **SR-09** — Kiểm kê chính xác component+version từ SBOM/lockfile; chỉ gắn CVE khi version nằm trong range advisory, ưu tiên KEV
- **SR-10** — Audit log KMS/secret store/file khóa được hunting bằng analytic có baseline và benign control; kết quả chỉ là giả thuyết needs_review
- **SR-11** — Gate chỉ PASS khi mọi finding còn mở đã được người duyệt ký (ghi vào evidence chain, có hạn với accepted_risk); remediation được chứng minh bằng re-scan cùng tệp đầu vào

## Rule

| Rule | Threat | Requirement | Test (regression proof) | Evidence |
|---|---|---|---|---|
| KN001 | TH-01 | SR-01 | `tests/test_analyzer.py::test_hardcoded_key_is_detected` | docs/evidence/corpus-evaluation.json |
| KN002 | TH-02 | SR-02 | `tests/test_analyzer.py::test_alias_and_weak_random_are_traced`<br>`tests/test_capture.py::test_lab_scenarios_detect_injected_flaw_only[time-derived-nonce-expected2]` | docs/evidence/corpus-evaluation.json; docs/evidence/capture-evaluation.json |
| KN003 | TH-02 | SR-02 | `tests/test_analyzer.py::test_loop_invariant_nonce_is_detected`<br>`tests/test_capture.py::test_camel_case_field_names_are_normalized` | docs/evidence/capture-evaluation.json |
| KN004 | TH-02 | SR-02 | `tests/test_telemetry.py::test_duplicate_pair_is_dynamically_confirmed`<br>`tests/test_harness.py::test_nonce_reuse_is_confirmed_reproducibly`<br>`tests/test_capture.py::test_counter_reset_is_confirmed_across_capture_files`<br>`tests/test_capture.py::test_tls12_gcm_explicit_nonce_reuse_needs_no_keylog` | docs/evidence/capture-evaluation.json |
| KN005 | TH-03 | SR-03 | `tests/test_analyzer.py::test_invalid_tag_handler_must_fail_closed`<br>`tests/test_harness.py::test_tampered_tag_is_rejected` | docs/evidence/corpus-evaluation.json |
| KN006 | TH-04 | SR-04 | `tests/test_capture.py::test_lab_scenarios_detect_injected_flaw_only[expired-key-still-used-expected9]`<br>`tests/test_keylifecycle.py::test_every_example_key_gets_the_expected_reasons` | docs/evidence/capture-evaluation.json |
| KN007 | TH-02 | SR-02 | `tests/test_evaluation_metrics.py::test_source_corpus_metrics_include_mcc_and_macro_f1` | docs/evidence/corpus-evaluation.json |
| KN008 | TH-02 | SR-02 | `tests/test_analyzer.py::test_short_nonce_policy`<br>`tests/test_capture.py::test_lab_scenarios_detect_injected_flaw_only[short-gcm-nonce-expected3]` | docs/evidence/capture-evaluation.json |
| KN009 | TH-01 | SR-01 | `tests/test_capture.py::test_secret_canaries_never_reach_storage_response_or_ai_payload`<br>`tests/test_capture.py::test_capture_api_accepts_many_files` | docs/evidence/capture-evaluation.json |
| KN010 | TH-05 | SR-05 | `tests/test_capture.py::test_public_wireshark_capture_flags_rc4_and_small_rsa`<br>`tests/test_probe.py::test_weak_tls_endpoint_findings`<br>`tests/test_probe.py::test_hardened_tls_endpoint_has_no_findings`<br>`tests/test_probe.py::test_config_scan_weak_vs_hardened` | docs/evidence/capture-evaluation.json |
| KN011 | TH-05 | SR-05 | `tests/test_capture.py::test_lab_scenarios_detect_injected_flaw_only[tls-downgrade-rc4-expected13]` | docs/evidence/capture-evaluation.json |
| KN012 | TH-05 | SR-05 | `tests/test_capture.py::test_lab_scenarios_detect_injected_flaw_only[static-server-ecdh-expected4]`<br>`tests/test_capture.py::test_lab_scenarios_detect_injected_flaw_only[tls12-dhe-1024-expected12]` | docs/evidence/capture-evaluation.json |
| KN013 | TH-03 | SR-02 | `tests/test_capture.py::test_lab_scenarios_detect_injected_flaw_only[aes-ecb-expected7]` | docs/evidence/capture-evaluation.json |
| KN014 | TH-03 | SR-03 | `tests/test_capture.py::test_lab_scenarios_detect_injected_flaw_only[cbc-padding-oracle-expected8]` | docs/evidence/capture-evaluation.json |
| KN015 | TH-05 | SR-05 | `tests/test_capture.py::test_lab_scenarios_detect_injected_flaw_only[weak-cert-rsa1024-expired-expected10]`<br>`tests/test_probe.py::test_weak_tls_endpoint_findings` | docs/evidence/capture-evaluation.json |
| KN016 | TH-05 | SR-05 | `tests/test_capture.py::test_ssh_chacha_without_strict_kex_is_flagged_for_review`<br>`tests/test_capture.py::test_foreign_public_captures_are_analyzed[ssh_coverage.pcap-SSH_NEGOTIATED_CIPHER_3DES]`<br>`tests/test_probe.py::test_ssh_endpoint_banner_kexinit_and_cve`<br>`tests/test_probe.py::test_ssh_terrapin_exposure_matches_cve_by_banner_version`<br>`tests/test_probe.py::test_config_scan_exclusions_and_modifiers` | docs/evidence/capture-evaluation.json |
| KN017 | TH-06 | SR-06 | `tests/test_capture.py::test_cleartext_credentials_and_unsigned_jwt_are_detected_without_leaking` | docs/evidence/capture-evaluation.json |
| KN018 | TH-06 | SR-06 | `tests/test_capture.py::test_cleartext_credentials_and_unsigned_jwt_are_detected_without_leaking`<br>`tests/test_capture.py::test_foreign_public_captures_are_analyzed[ldap_coverage.pcap-LDAP_SIMPLE_BIND_CLEARTEXT]` | docs/evidence/capture-evaluation.json |
| KN019 | TH-09 | SR-09 | `tests/test_deps.py::test_vulnerable_inventory_yields_version_matched_findings_with_kev`<br>`tests/test_deps.py::test_fixed_versions_are_not_linked_to_advisories`<br>`tests/test_deps.py::test_assessment_distinguishes_applicable_and_fixed_versions`<br>`tests/test_deps.py::test_version_aware_matching_beats_name_only_baseline` | docs/evidence/deps-evaluation.json |
| KN020 | TH-09 | SR-09 | `tests/test_deps.py::test_online_path_uses_querybatch_and_non_crypto_component_is_kn020`<br>`tests/test_deps.py::test_api_sbom_scan_and_report` | docs/evidence/deps-evaluation.json |
| KN021 | TH-10 | SR-10 | `tests/test_hunt.py::test_cloudtrail_new_principal_and_region_outside_learned_baseline`<br>`tests/test_hunt.py::test_hunt_corpus_meets_e5_acceptance` | docs/evidence/hunt-evaluation.json |
| KN022 | TH-10 | SR-10 | `tests/test_hunt.py::test_burst_by_human_fires_but_automation_role_is_benign`<br>`tests/test_hunt.py::test_hunt_corpus_meets_e5_acceptance` | docs/evidence/hunt-evaluation.json |
| KN023 | TH-10 | SR-10 | `tests/test_hunt.py::test_denied_then_success_requires_threshold`<br>`tests/test_hunt.py::test_hunt_corpus_meets_e5_acceptance` | docs/evidence/hunt-evaluation.json |
| KN024 | TH-10 | SR-10 | `tests/test_hunt.py::test_key_destruction_by_non_automation`<br>`tests/test_hunt.py::test_hunt_corpus_meets_e5_acceptance` | docs/evidence/hunt-evaluation.json |
| KN025 | TH-10 | SR-10 | `tests/test_hunt.py::test_auditd_and_sysmon_private_key_access`<br>`tests/test_hunt.py::test_hunt_corpus_meets_e5_acceptance` | docs/evidence/hunt-evaluation.json |

## Kiểm soát nền tảng

| Threat | Requirement | Test | Evidence |
|---|---|---|---|
| TH-07 | SR-07 | `tests/test_ingest.py::test_unsafe_paths_are_rejected`<br>`tests/test_capture.py::test_rejects_nested_zip_and_traversal`<br>`tests/test_capture.py::test_mutated_captures_never_raise_unexpected_errors`<br>`tests/test_capture.py::test_scanner_package_never_imports_lab_code`<br>`tests/test_probe.py::test_scope_is_deny_by_default`<br>`tests/test_probe.py::test_expired_scope_is_refused_and_audited`<br>`tests/test_probe.py::test_out_of_scope_target_gets_no_connection`<br>`tests/test_probe.py::test_connection_budget_stops_probing`<br>`tests/test_probe.py::test_api_probe_requires_server_side_scope`<br>`tests/test_deps.py::test_pom_properties_resolve_and_doctype_is_rejected`<br>`tests/test_deps.py::test_zip_traversal_and_unparseable_inventories_are_rejected`<br>`tests/test_hunt.py::test_hostile_inputs_are_rejected_safely` | Fuzz + intake guard tests + scope guard/audit cho probe endpoint |
| TH-08 | SR-08 | `tests/test_ai_harness.py::test_ai_contract_harness_rejects_all_unsafe_outputs`<br>`tests/test_capture.py::test_secret_canaries_never_reach_storage_response_or_ai_payload`<br>`tests/test_report.py::test_report_contains_no_secret_canary_or_ai_text` | docs/evidence/ai-harness-report.json |
| TH-11 | SR-11 | `tests/test_review.py::test_review_is_appended_to_the_chain_without_editing_the_finding`<br>`tests/test_review.py::test_review_changes_the_gate_and_expired_risk_blocks_again`<br>`tests/test_review.py::test_gate_rules_with_reviews`<br>`tests/test_review.py::test_compare_vulnerable_to_hardened`<br>`tests/test_review.py::test_ci_exit_codes_and_sarif` | tests/test_review.py; compare vulnerable→hardened: 11 fixed, 2 not_rechecked (pom.xml) |

Residual risk: kết quả chỉ áp dụng trên input đã cung cấp; nhãn held-out/public chưa có blind review độc lập (xem `Memory.md`).

## Ma trận theo đề: Threat → SR → CR → Tool/Test → Evidence → Result → Residual risk

SR-01–08 và CR-01–07 ở đây là mã của đề bài (Topic 03), khác với mã SR nội bộ ở trên.

### Cryptographic requirement (đề)

- **CR-01** — Key generation uses an approved CSPRNG/DRBG/RBG construction with documented entropy source and provider.
- **CR-02** — Key material has explicit type, owner, usage purpose, protection, activation/expiration/rotation/revocation/destruction states.
- **CR-03** — Nonce/IV requirements are algorithm-specific and must be encoded as invariants.
- **CR-04** — Salt/token/session identifiers that require unpredictability must use suitable security randomness, not general-purpose PRNG.
- **CR-05** — Secrets are protected at rest/in use and accessed through least-privilege identities.
- **CR-06** — Raw private/symmetric keys are excluded from LLM prompts, training data and ordinary logs.
- **CR-07** — Crypto dependencies and providers are inventoryable to exact version/build.

| SR (đề) | Threat | CR | Tool | Test | Evidence | Result | Residual risk |
|---|---|---|---|---|---|---|---|
| **SR-01** Key/RBG material from approved mechanisms; GenAI is never a secret generator | TH-01, TH-02 | CR-01, CR-04 | Static analyzer KN001/KN002/KN007 (function summaries, cross-file, inheritance, class-hierarchy dispatch, containers; cryptography hazmat/AEAD/Fernet, PyNaCl incl. bindings, pycryptodome); capture KN009 | `tests/test_analyzer.py::test_hardcoded_key_is_detected`<br>`tests/test_analyzer.py::test_alias_and_weak_random_are_traced`<br>`tests/test_source_matrix.py::test_single_file_matrix`<br>`tests/test_source_matrix.py::test_cross_file_constants_helpers_and_wrappers`<br>`tests/test_source_matrix.py::test_cross_file_inheritance_and_class_hierarchy_dispatch`<br>`tests/test_source_matrix.py::test_literal_key_heuristic_is_medium_confidence_and_skips_test_files` | `docs/evidence/corpus-evaluation.json`<br>`docs/evidence/repo-benchmark.json`<br>`docs/evidence/mutation-benchmark.json` | Source corpus TP46/FP0/FN0/TN19, macro-F1 1.0; 9 real libraries (543 files) 0 FP; seeded flaws 6/7; mutation on real code: in-scope recall 8/15 | Corpus is controlled; runtime-selected algorithm suites, tuple returns from factories and high-level SDK sinks are missed (strict xfail / mutation misses); scope labels of the mutation run are not blind; AI never generates keys (it only explains). |
| **SR-02** Key lifecycle state and ownership observable and policy-compliant | TH-04, TH-10 | CR-02, CR-05 | key-scan KN006 (AWS KMS / GCP KMS / Azure Key Vault / inventory); hunt-scan KN021–KN025 on KMS/secret audit logs | `tests/test_keylifecycle.py::test_every_example_key_gets_the_expected_reasons`<br>`tests/test_hunt.py::test_key_destruction_by_non_automation`<br>`tests/test_hunt.py::test_hunt_corpus_meets_e5_acceptance` | `docs/evidence/hunt-evaluation.json` | 10/10 sample keys get the expected reasons; hunting 125 pairs TP13/FP0/FN0/TN112 | Not run against real cloud accounts; least privilege (CR-05) is seen only through audit telemetry, not IAM policy analysis. |
| **SR-03** Nonce/IV state holds under restart, concurrency and retry | TH-02 | CR-03 | Capture KN003/KN004/KN008 across runs; telemetry KN004; static KN003 | `tests/test_nonce_properties.py::test_capture_reuse_detection_is_exact_and_order_independent`<br>`tests/test_nonce_properties.py::test_reuse_after_restart_reports_every_run_involved`<br>`tests/test_capture.py::test_counter_reset_is_confirmed_across_capture_files`<br>`tests/test_capture.py::test_resent_identical_message_is_not_nonce_reuse`<br>`tests/test_telemetry.py::test_duplicate_pair_is_dynamically_confirmed` | `docs/evidence/capture-evaluation.json` | Capture dev 20/0/0/8, held-out 20/0/0/8, public-regression 8/0/0/13, public-unseen 13/0/0/11; 220 Hypothesis cases pass, mutation caught | Reuse is proven only on supplied captures/telemetry; source analysis cannot prove counter state; held-out labels lack blind review. |
| **SR-04** Crypto misuse classified with mapping-friendly CWE | TH-01, TH-02, TH-03, TH-05, TH-06 | CR-03, CR-04 | Rule catalogue (docs/RULES.md); every finding carries rule ID, location, evidence ID and CWE | `tests/test_traceability.py::test_every_rule_traces_to_threat_requirement_and_existing_tests`<br>`tests/test_report.py::test_report_is_reproducible_and_traceable`<br>`tests/test_traceability.py::test_baseline_comparison_evidence_is_internally_consistent` | `docs/RULES.md`<br>`docs/evidence/baseline-comparison.json` | KN001–KN020 map to a specific CWE; KN021–KN025 (hunting) map to ATT&CK instead of CWE; E2 baseline on the same 65 labelled cases: Bandit 1.9.4 recall 0.13 (no check for nonce/AEAD/lifecycle classes) vs KeyNonce Guard 1.0; on 543 third-party files Bandit raises 107 mapped alarms, KeyNonce Guard 0 | The CWE choice per rule is the project's analytic judgement. The baseline corpus is project-owned; third-party alarms were not reviewed one by one. |
| **SR-05** CVE asserted only with exact component and affected version | TH-09 | CR-07 | sbom-scan KN019/KN020: SBOM/lockfile → PURL → OSV ranges + CISA KEV; inventory coverage gate | `tests/test_deps.py::test_version_aware_matching_beats_name_only_baseline`<br>`tests/test_deps.py::test_fixed_versions_are_not_linked_to_advisories`<br>`tests/test_deps.py::test_partial_coverage_is_reported_and_blocks_pass` | `docs/evidence/deps-evaluation.json`<br>`docs/evidence/cosign-sbom-coverage.json` | 1291 component–advisory pairs: version-aware precision 1.0 / false linkage 0.0 vs name-only precision 0.529 / false linkage 0.471 | No reachability analysis; offline mode uses a pinned snapshot that can miss newer advisories. |
| **SR-06** ATT&CK mapping only when telemetry supports the behaviour | TH-10 | CR-05 | hunt-scan adapters (CloudTrail, Key Vault, GCP Audit, auditd, Sysmon) + baseline analytics | `tests/test_hunt.py::test_hunt_findings_are_hypotheses_and_report_is_conditional`<br>`tests/test_hunt.py::test_burst_by_human_fires_but_automation_role_is_benign`<br>`tests/test_hunt.py::test_hunt_corpus_meets_e5_acceptance` | `docs/evidence/hunt-evaluation.json` | TP13/FP0/FN0/TN112 with benign controls; every hunting finding is needs_review with raw event IDs | Self-built labelled logs in real formats; not measured on a production tenant. |
| **SR-07** Agent actions authorised, bounded, logged, read-only by default | TH-07, TH-08 | CR-06 | Scope guard (deny-by-default, expiry, budget, audit log); upload limits; API token; AI redaction and strict schema | `tests/test_probe.py::test_scope_is_deny_by_default`<br>`tests/test_probe.py::test_out_of_scope_target_gets_no_connection`<br>`tests/test_failure_paths.py::test_ai_valid_answer_is_accepted_and_payload_has_no_raw_source`<br>`tests/test_capture.py::test_secret_canaries_never_reach_storage_response_or_ai_payload`<br>`tests/test_ai_harness.py::test_ai_contract_harness_rejects_all_unsafe_outputs` | `docs/evidence/ai-harness-report.json`<br>`docs/evidence/docker.json` | AI harness 6/6, unsafe acceptance 0.0; out-of-scope probes refused and audited; canaries never reach DB, response or AI payload | API uses one shared token, so reviewer names are not authenticated; AI harness not yet run against a real provider. |
| **SR-08** High findings need deterministic re-test and human approval before production | TH-11 | CR-02, CR-07 | review (append-only), compare (fixed/new/persisting/not_rechecked), release gate, ci exit codes, ML-DSA-87 evidence checkpoint | `tests/test_review.py::test_review_changes_the_gate_and_expired_risk_blocks_again`<br>`tests/test_review.py::test_compare_vulnerable_to_hardened`<br>`tests/test_review.py::test_ci_exit_codes_and_sarif`<br>`tests/test_checkpoint.py::test_rebuilt_chain_passes_integrity_but_fails_checkpoint` | `docs/evidence/docker.json` | Gate passes only when high/critical findings are reviewed; missing inputs read as not_rechecked, never fixed; rebuilt evidence chains detected | Evidence written after the latest checkpoint is unprotected; approval identity depends on the deployment's identity provider. |
