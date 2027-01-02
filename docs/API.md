# REST API

Base URL mặc định `http://127.0.0.1:8000`. OpenAPI/Swagger tương tác: `/docs`; schema: `/openapi.json`.
Lỗi input trả `400` với `{"detail": "..."}`; không tìm thấy trả `404`.

## Đăng nhập

Chỉ cần khi máy chủ đặt `KNG_API_TOKEN`. Khi đó mọi đường dẫn `/api/` đòi `Authorization: Bearer <token>` hoặc cookie phiên; thiếu thì trả `401`. `/`, `/health` không đòi token.

| Method | Path | Body | Trả về |
|---|---|---|---|
| `POST` | `/api/v1/session` | JSON `{"token": "..."}` | `{"auth": "ok"}` kèm cookie HttpOnly, SameSite=Strict, sống 8 giờ; `{"auth": "disabled"}` nếu máy chủ không dùng token; `401` nếu sai token |

## Scan

| Method | Path | Body | Trả về |
|---|---|---|---|
| `POST` | `/api/v1/captures/scans` | multipart, field `files` lặp lại (pcap/pcapng/zip + keylog/topology tùy chọn) | `{summary, stats, findings}` |
| `POST` | `/api/v1/scans` | multipart `file`: mã Python, Java, JavaScript, TypeScript (`.py`, `.java`, `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.mts`, `.cts`, `.tsx`) hoặc gói `.zip`, `.whl`, `.tar.gz` | `{summary, findings, parse_errors}` |
| `POST` | `/api/v1/telemetry/scans` | multipart `file` (.jsonl) | `{summary, event_count, findings}` |
| `POST` | `/api/v1/config/scans` | multipart, field `files` lặp lại (sshd_config, nginx.conf, ssl.conf, openssl.cnf, .zip) | `{summary, recognized, findings}` |
| `POST` | `/api/v1/posture/scans` | multipart, field `files` lặp lại (Terraform, Kubernetes/Istio, Dockerfile, chứng chỉ, CSR, CRL, khóa công khai, .zip); tối đa 500 tệp, tổng 50 MiB | `{summary, recognized, findings}` |
| `GET` | `/api/v1/probe/scope` | — | scope phía máy chủ (`KNG_SCOPE_FILE`); `403` nếu chưa cấu hình |
| `POST` | `/api/v1/probe` | JSON `{"targets": ["host:port", …]}` (tùy chọn; mặc định mọi target trong scope) | `{scope, targets, scan_id, summary, findings}`; target ngoài scope có `decision: deny` |
| `POST` | `/api/v1/keys/scans` | multipart, field `files` lặp lại (AWS `describe-key` [+ `KeyRotationEnabled`/`RotationPeriodInDays`/`NextRotationDate`/`Tags`], `gcloud kms keys list --format=json`, `az keyvault key list/show` [+ `rotationPolicy`], inventory YAML/JSON `keys:`, .zip) | `{summary, keys, findings}`; `keys` gồm key_count, states, sources, reason_counts, policy, evaluated_at, provider_managed; finding KN006 `needs_review` có `key` (metadata) và `reason_codes`; file chứa key material bị từ chối 400 |
| `POST` | `/api/v1/sbom/scans` | multipart, field `files` lặp lại (CycloneDX/SPDX JSON, requirements.txt, poetry.lock, Pipfile.lock, package-lock.json, go.mod, pom.xml, .zip) | `{summary, dependencies, findings}`; `dependencies` gồm formats, component_count, unpinned/unchecked, assessment_counts, kev_provenance, offline, online_error, components_without_purl, `coverage` {declared, checked, unchecked, unpinned, without_purl, unreadable_files, checked_ratio, status complete/partial/none, note}; coverage chưa complete thì gate tối đa CONDITIONAL |
| `POST` | `/api/v1/bundles` | multipart: `files` lặp lại (zip hoặc tệp lẻ trộn PCAP/keylog, audit log, SBOM/lockfile, `runs.json`) + `baseline` tùy chọn | `{bundle_id, parts{capture,log,inventory,config: scan_id, gate, finding_count, coverage? \| error}, routing, runs{run_count, run_count_status, methods, runs{id:{capture?,log?}}, unassigned_files, runs_missing_a_source, runs_time_mismatch, time_gap_seconds, time_tolerance_seconds}, gate}; `stats.runs.runs[id].time_range` = [epoch đầu, epoch cuối]`; mỗi phần mở bằng `/api/v1/scans/{scan_id}/report` |
| `GET` | `/api/v1/bundles`, `/api/v1/bundles/{bundle_id}` | `?limit=` | danh sách bundle (gate gộp, số lần chạy, scan id từng phần) / toàn bộ kết quả bundle như lúc tạo; 404 nếu không có |
| `POST` | `/api/v1/hunt/scans` | multipart: `files` lặp lại (CloudTrail, Key Vault, GCP audit, audit.log, Sysmon XML/JSON, .zip) + `baseline` tùy chọn (YAML/JSON) | `{summary, hunt, findings}`; finding `needs_review` với `subject`, `event_ids`, `resource_fingerprints`, `runs`; `hunt.runs` cùng khóa với `stats.runs` của capture, đơn vị `events` (có `runs.json` thì gửi kèm trong `files`) |
| `GET` | `/api/v1/audit?limit=200` | — | nhật ký hành động chủ động (allow/deny/stop/done) |
| `GET` | `/api/v1/demo` | — | bundle demo khả dụng |
| `POST` | `/api/v1/demo/{bundle}` | `vulnerable-system` \| `hardened-system` (allowlist, client không chọn path) | như capture scan |

`stats` của capture scan: `files, packets, tcp_connections, tls_sessions, tls_decrypted,
tls_not_decrypted, ssh_sessions, dtls_sessions, udp_datagrams, protocols, analysis_coverage,
keylog_provided, stream_gaps, warnings, topology_roles, file_packets, runs`. `runs` gồm
`run_count`, `run_count_status` (`identified`/`partial`/`unknown`), `methods`, `runs{id: {files,
packets, finding_ids}}`, `unassigned_files`, `duplicate_files`, `findings_in_every_run`,
`findings_in_some_runs`. Mỗi finding capture có `evidence.runs`. Bundle có thể kèm `runs.json`.

## Đánh giá phát hành

| Method | Path | Mô tả |
|---|---|---|
| POST | `/api/v1/assessments` | `files` (gói bằng chứng), `previous` (mã AS- lần trước, tùy chọn) |
| GET | `/api/v1/assessments` | Danh sách |
| GET | `/api/v1/assessments/{assessment_id}?format=json\|html` | `steps[]`, `requirements[]`, `controls[]`, `issues[]`, `contradictions[]`, `retest`, `gate`, `signoff` |
| POST | `/api/v1/assessments/{assessment_id}/signoff` | JSON `decision` (approve, reject), `reviewer`, `reason` |
| POST | `/api/v1/assessments/examples/{version}` | Chạy gói mẫu; `version` là `1.4.0` hoặc `1.4.1` |

## Kết quả và báo cáo

| Method | Path | Mô tả |
|---|---|---|
| `GET` | `/api/v1/scans?limit=50` | Lịch sử scan (mới nhất trước) |
| `GET` | `/api/v1/scans/{scan_id}` | Summary, findings, metadata (loại input, digest, stats) |
| `GET` | `/api/v1/scans/{scan_id}/report?format=json\|html\|sarif` | Báo cáo xác định (xem dưới) |
| `GET` | `/api/v1/findings/{finding_id}` | Finding, evidence chain, enrichment CVE/ATT&CK, giải thích AI đã lưu |
| `POST` | `/api/v1/findings/{finding_id}/review` | JSON `{decision: confirmed\|false_positive\|accepted_risk\|fixed, reviewer, reason, expires_at?}` → `{evidence_id, record_digest, review}`; 400 nếu thiếu hạn cho accepted_risk, 404 nếu không có finding. Report có `findings[].review` và `release_gate.reviewers/reviewed/unreviewed_high` |
| `GET` | `/api/v1/compare?baseline=&rescan=` | `{summary{fixed,new,persisting,not_rechecked}, fixed, new, persisting, not_rechecked, files, warnings}`; 400 nếu khác loại hoặc trùng scan |
| `POST` | `/api/v1/findings/{finding_id}/explain` | Giải thích (LLM nếu bật, fallback xác định nếu không) |
| `POST` | `/api/v1/findings/{finding_id}/verify` | `{"fixture_id": "...", "repeats": 3}` — chạy fixture allowlist để xác nhận |
| `POST` | `/api/v1/findings/{finding_id}/retest` | multipart `file` — re-scan sau khi sửa, gắn `fixed/not_fixed` |
| `GET` | `/api/v1/evidence/integrity` | Kiểm tra chuỗi hash evidence |
| `GET` | `/api/v1/rules` | Danh mục rule |
| `GET` | `/api/v1/evaluation` | Số liệu đánh giá corpus (từ `docs/evidence`) |
| `POST` | `/api/v1/fixtures/runs` | Chạy fixture allowlist |
| `GET` | `/health` | `{"status": "ok", "version": "..."}` |
| `GET` | `/` | Giao diện web |

### Cấu trúc báo cáo JSON

```text
report_id, generated_at            # thay đổi mỗi lần xuất
content_digest                     # sha256 phần nội dung còn lại → so sánh tái lập
tool {name, version, analyzer_version, tool_id, intel_snapshot}
config_fingerprint                 # sha256 cấu hình (không gồm API key)
validation_corpus {corpus_digest, corpus{set: {files, digest}}, note}
                                   # corpus kiểm thử + kết quả đánh giá đã công bố (provenance)
scan {scan_id, kind, file_count, target_digests, bundle_digest, stats, ...}
integrity {verdict: verified|not_verified, valid, checked_records, broken}
summary {finding_count, severity{}, status{}}
release_gate {decision: PASS|CONDITIONAL|FAIL, reasons[], requires_human_signoff: true}
findings[] {finding_id, rule_id, title, cwe_id, severity, confidence, status, reported_status,
            location, reason_codes, occurrence_count, evidence_scope, evidence_ids,
            evidence_digests, recommendation,
            enrichment {candidate_cves[{id, title, cwe[], cvss, match, range_source,
                                        observed_version, source_url}],
                        attack_techniques[{id, name, tactic, url, hunt, attack_version}]},
            traceability {threat, requirement, tests[]}}
threat_hunting[]                   # kỹ thuật ATT&CK gộp theo scan + giả thuyết hunt
limitations[]                      # phiên TLS không giải mã, giao thức chỉ kiểm kê, mất gói, ...
ai_policy                          # report không chứa văn bản AI
```

## Ví dụ

```bash
curl -F files=@01-key-exchange.pcapng -F files=@02-encrypt-decrypt.pcapng \
     -F files=@sslkeylog.txt http://127.0.0.1:8000/api/v1/captures/scans
curl -o report.html "http://127.0.0.1:8000/api/v1/scans/CS-xxxxxxxxxxxx/report?format=html"
curl -o report.sarif "http://127.0.0.1:8000/api/v1/scans/CS-xxxxxxxxxxxx/report?format=sarif"
```
