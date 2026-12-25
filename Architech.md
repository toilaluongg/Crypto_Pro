# Architecture — KeyNonce Guard

> Tên file giữ theo yêu cầu dự án. Nội dung mô tả kiến trúc version 0.1.0.

## Nguyên tắc

- Deterministic-first: rule/test/oracle là nguồn kết luận bảo mật.
- Evidence-grounded: finding phải có rule ID, vị trí, reason code, tool version và digest.
- Least authority: AI không có shell, URL tùy ý, filesystem hoặc quyền thay đổi finding.
- Safe pre-production: source upload không được thực thi; fixture runtime là mã dự án allowlisted.
- Fail closed: schema sai, evidence ID lạ, output AI không hợp lệ hoặc budget vượt giới hạn đều bị
  từ chối/fallback.

## Component view

```text
Browser / API client
        │
        v
 FastAPI + upload/schema guard
        │
        ├── .py/.zip ──> AST analyzer ───────────────┐
        │                                            │
        ├── JSONL ──> HMAC metadata correlator ─────┤
        │                                            v
        ├── fixture request ─> allowlist ─> subprocess oracle
        │                                            │
        └── remediation source ─> deterministic re-scan
                                                     │
                                                     v
                                      SQLite finding/evidence store
                                                     │
                            ┌────────────────────────┴──────────────┐
                            v                                       v
                  digest-chain verifier                    redacted AI adapter
                                                                    │
                                                          strict output validator
                                                                    │
                                                     explanation or fallback
```

## Capture pentest pipeline (P0-PCAP)

```text
nhiều .pcap/.pcapng hoặc .zip [+ sslkeylog.txt] [+ topology.json]
  → capture/ingest   magic, size/count, traversal/symlink/nested zip, keylog ≤ 2 MiB
  → capture/reader   dpkt; Ethernet/SLL/loopback/raw; budget gói; file hỏng → warning
  → reassembly       TCP theo connection/direction; retransmit/out-of-order; cap byte/flow
  → tls / tls_session handshake metadata; giải mã TLS1.2 GCM/ChaCha20, TLS1.3 bằng keylog trong RAM
                      + TLS1.2 GCM explicit nonce repeat (không cần keylog), renegotiation_info
  → ssh              banner + KEXINIT (thuật toán đã thương lượng / được offer, strict KEX)
  → dtls (UDP)       handshake DTLS 1.0/1.2 + pre-RFC 0x0100 → cùng detector TLS
  → http / observations JSON/form/query/X-* field (tên chuẩn hóa) → AEAD message, key material,
                      key exchange, KMS expiry, decrypt error, credential field
  → cleartext        mọi luồng TCP không phải TLS/SSH (+ app data TLS đã giải mã): PEM private key,
                      JWT alg, Authorization, FTP/POP3 PASS, AUTH PLAIN, IMAP LOGIN, LDAP simple bind,
                      MySQL clear_password, PostgreSQL cleartext, Telnet, MQTT, Redis AUTH
                      → mọi giá trị bí mật → HMAC fingerprint (khóa ngẫu nhiên theo scan)
  → detectors        KN002/3/4/6/8/9–18, cross-file; evidence_scope = observed_in_supplied_capture_only
  → stats            protocols + analysis_coverage (giao thức chỉ kiểm kê được báo rõ)
  → EvidenceStore    tool `capture-protocol-analyzer`, digest từng capture, keylog_provided
```

Lab `lab/securevault/` (client/app/KMS, OpenSSL thật qua MemoryBIO) chỉ dùng để sinh corpus có nhãn;
scanner không import lab. Capture public lấy từ Wireshark test suite, có URL/commit/license/sha256.

## Hệ thống thật (P0-REAL, P0-RUN, P0-BUNDLE)

| Module | Đầu vào | Đầu ra | Prefix |
|---|---|---|---|
| `probe/` + `scope` | `scope.yaml` có người cấp quyền, hạn, rate limit | ClientHello/KEXINIT chỉ đọc → observation → KN010–016 | `PS-` |
| `config_scan` | sshd/nginx/apache/openssl config (dữ liệu, không thực thi) | protocol/cipher/KEX yếu | `CF-` |
| `deps/` | SBOM/lockfile → PURL → OSV + CISA KEV (cache, snapshot ghim) | KN019/KN020, độ phủ x/y | `SB-` |
| `hunt/` | CloudTrail, Key Vault, GCP Audit, auditd, Sysmon | KN021–025 `needs_review` theo baseline | `HT-` |
| `capture/runs.py` | `runs.json`, thư mục, `run-N` | gán lần chạy, loại trùng SHA-256, `time_range` | (CS/HT) |
| `bundle.py` | ZIP trộn PCAP + log + SBOM | định tuyến, gán lần chạy chung, gate gộp xấu nhất, bảng `bundles` | `BD-` |
| `review.py` | quyết định người duyệt, hai scan cùng loại | evidence `human-review`; fixed/new/persisting/not_rechecked; mã thoát CI | — |
| `keylifecycle.py` | export AWS KMS / GCP KMS / Azure Key Vault, inventory YAML | KN006 theo chính sách: owner, purpose, hạn, rotation, thu hồi; từ chối key material | `KL-` |
| `checkpoint.py` | khóa ML-DSA-87 ngoài DB | checkpoint ký đầu chuỗi + số bản ghi mỗi run; phát hiện chain bị dựng lại, cắt đuôi, xóa run | — |
| `auth.py` | `KNG_API_TOKEN` | middleware `/api/`, cookie HttpOnly SameSite=Strict; `serve` từ chối bind công khai khi thiếu token | — |

Gate: KEV hoặc high/critical đã xác nhận (động hoặc bởi người duyệt) → FAIL; còn finding mở, độ
phủ chưa đủ, giới hạn phạm vi, lần chạy thiếu nguồn hoặc lệch thời gian → CONDITIONAL. Review
không bao giờ sửa finding gốc.

## Đánh giá phát hành (luồng 10 bước, Topic 03 §9 và §17)

```text
target.yaml ─> 1 Scope guard ──(sai/hết hạn)──> dừng, ghi audit
                    │
gói bằng chứng ─> 2 Kiểm kê (route theo loại) ─> 3 Kế hoạch: SR-01..08 → C01..C15
                    │
   4 mã nguồn, cấu hình, khóa │ 5 PCAP, telemetry, JUnit │ 6 SBOM→CVE/KEV │ 7 log→ATT&CK
                    └──────────────┬──────────────┘
                 8 Hợp nhất: vấn đề, mức tin cậy, mâu thuẫn
                                   │
                 9 So với lần trước (fixed/persisting/new/not_rechecked)
                                   │
                10 Gate PASS/CONDITIONAL/FAIL ─> người duyệt ký (evidence chain)
```

| Thành phần trong đề | Module |
|---|---|
| Agent Planner | `assessment.py`: bảng `CONTROLS` cố định, không phải mô hình |
| Scope & Policy Guard | `parse_target`, audit; `probe/scope.py` cho thử nghiệm chủ động |
| Asset/SBOM Collector | `bundle.route`, `collect_facts`, `deps/inventory.py` |
| Crypto Misuse Analyzer | `analyzer.py`, `java/`, `js/`, `config_scan.py`, `capture/` |
| RNG/Nonce Assurance | `rng/`, `telemetry.py`, nonce trong `capture/` |
| Vulnerability Enricher | `deps/` |
| Threat-Hunting Analyzer | `hunt/` |
| Test Executor | JUnit XML do nhóm phát triển nộp; `harness.py` chỉ chạy fixture của dự án |
| Evidence Store & Verifier | `storage.py`, `checkpoint.py`, `_fuse`, `_contradictions` |
| Remediation/Re-test | `review.compare_scans`; không tự merge hay deploy |
| Human Release Gate | `_gate`, `AssessmentService.sign` |

Bước 1–7 lưu lại một lần. Bước 8–10 tính lại từ kho mỗi lần đọc, nên quyết định của người duyệt có hiệu lực
ngay mà không cần quét lại. Payload được băm vào evidence chain; sửa payload trong DB thì gate thành FAIL.

## Trust boundaries

| Boundary | Untrusted input | Control |
|---|---|---|
| Upload | Filename, Python, ZIP | size/count/path/symlink/nested archive checks; UTF-8; AST only |
| Telemetry | JSONL metadata | Pydantic extra-forbid; raw secret field denylist; HMAC format |
| Fixture | API fixture ID/repeat | manifest allowlist; 1–3 repeats; timeout; minimal env |
| AI | Provider output | strict schema; finding/evidence ID binding; CVE assertion reject; fallback |
| Storage | DB content | per-record SHA-256 and parent link verification |
| Capture | pcap/pcapng/ZIP bytes | magic + size/count/path checks; parse-only; packet/flow budgets; malformed → warning/reject, không traceback |
| Key log | NSS SSLKEYLOGFILE | chỉ trong RAM (bytearray, wipe sau scan); không lưu DB/log; không gửi AI; evidence chỉ ghi `keylog_provided` |
| Decrypted plaintext | TLS app data | chỉ đi qua dissector; chỉ fingerprint/độ dài/tên field được lưu |
| Mạng chủ động | Target probe | deny-by-default theo scope; ngoài scope/hết hạn → từ chối + audit |
| Advisory | OSV/KEV/NVD response | chỉ dùng để truy xuất; áp dụng do so version cục bộ; PEM private key bị redact |
| Audit log | JSON/XML log thật | XML từ chối DOCTYPE/ENTITY; resource lưu dạng HMAC theo scan |
| API | Client ngoài loopback | `KNG_API_TOKEN` (so sánh hằng thời gian); token dùng chung, không phải danh tính người duyệt |
| Review | Tên/lý do người duyệt | làm sạch ký tự điều khiển, giới hạn độ dài; append-only trong chain |

## Technical workflow

```text
ingest → normalize path → parse AST → resolve aliases → propagate abstract provenance
→ fire rule → persist finding → create evidence digest → optional verify/retest → final status
```

Abstract provenance lattice hiện dùng: `unknown`, `literal`, `constant`, `secure_random`,
`weak_random`, `time_derived`, `counter`, `external`, `derived`.

## AI workflow

```text
finding + redacted evidence IDs
        → prompt boundary: content is data
        → one LLM call, temperature 0, JSON-only
        → schema validator
        → finding ID/evidence ID/CVE checks
        ├── pass: store explanation separately
        └── fail: retry once, then deterministic fallback
```

AI không tạo finding, không xác nhận vulnerability, không sửa code và không quyết định release.
Agent loop guard giới hạn tool allowlist, arguments, evidence reference, số bước, test budget và
phát hiện action lặp.

## Verification state machine

```text
static_suspicion ──positive deterministic oracle──> dynamic_confirmed
        │
        ├── insufficient/mismatched evidence ─────> needs_review
        └── remediation upload ────────────────────> retest_pending
                                                       ├── same rule remains → not_fixed
                                                       ├── rule absent + valid target → fixed
                                                       └── missing target/parse error → needs_review
```

## Data model tối thiểu

- `ScanSummary`: scan ID, analyzer version, file/finding count, elapsed time.
- `Finding`: rule/version, CWE, severity, confidence, status, location, structured evidence.
- `EvidenceRecord`: run/tool/rule, target digest, observed facts, parent/record digest.
- `TestRun`: fixture ID, repeat outputs, reproducibility, oracle status.
- `AIExplanation`: finding ID, evidence IDs, summary, risk, recommendation, limitations.

## Giới hạn kiến trúc

- Phân tích mã: có summary hàm (giá trị trả về, tham số đi vào nonce/key sink, lặp tới điểm cố định),
  method trong class và `self.method`, giá trị mặc định của tham số, và hằng/hàm import giữa các file
  trong cùng lần upload (`summarize` → `import_index` → `analyze`). Chưa suy luận kiểu receiver
  (`v.wrap(...)`), chưa lan provenance qua `int()`/`.to_bytes()`, chưa xử lý reflection/`getattr`;
  hai trường hợp đầu là xfail trong `tests/test_source_matrix.py`. KN004 không bao giờ kết luận từ mã
  nguồn, chỉ từ telemetry/capture.
- SQLite chain một mình không chống attacker có toàn quyền sửa DB và tính lại toàn bộ chain. Checkpoint
  ký ML-DSA-87 (`evidence-checkpoint`) phát hiện việc đó cho dữ liệu đã ghi trước checkpoint, nếu khóa
  ký nằm ngoài máy chủ DB và file checkpoint lưu nơi append-only; bản ghi sau checkpoint chưa được bảo vệ.
- KN004 xác nhận duplicate trên dữ liệu đã cung cấp, không chứng minh production exploit.
- Không có ML trong 0.1.0; đây là chủ đích cho MVP crypto-first.
- Token API là khóa dùng chung; chưa có tài khoản từng người, nên tên người duyệt không được xác
  thực. Cần SSO/reverse proxy có danh tính nếu dùng cho phê duyệt chính thức.
- Capture: chỉ TCP/TLS/HTTP-1.x/JSON; không QUIC, HTTP/2, SSH, IPsec; TLS CBC và static-RSA chỉ phân
  tích metadata (không giải mã bằng private key server). Không có keylog thì không kiểm app layer TLS.

