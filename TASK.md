# TASK — KeyNonce Guard

Quy ước trạng thái: `[x]` đã hoàn tất và có kiểm chứng; `[~]` đã có khung nhưng chưa đủ bằng
chứng; `[ ]` chưa thực hiện. Mọi tuyên bố “đạt” phải trỏ được tới test/evidence, không dựa vào
đánh giá của LLM.

## Đang làm tiếp

- [ ] **P0-RPT-01 — Deterministic report export (gồm capture scan)**: task mặc định cho session tiếp theo. Scope,
  acceptance và non-goals được mô tả tại `Memory.md` mục `NEXT TASK`.

Sau khi hoàn tất, cập nhật cả checkbox này và `Memory.md`; không tự chuyển sang ML/P2.

## Đã hoàn tất — P0-PCAP (capture pentest, 2026-12-19)

Yêu cầu giáo viên: input demo là nhiều file PCAP bắt từ hệ thống khi trao đổi khóa, mã hóa/giải mã,
lưu khóa. User ưu tiên chuỗi này trước P0-RPT-01.

- [x] **P0-PCAP-01** Intake an toàn `.pcap/.pcapng/.zip` + keylog/topology: magic check, size/count,
  traversal/symlink/nested zip, budget gói/flow; reader dpkt + TCP reassembly có retransmit/OOO.
  Evidence: `tests/test_capture.py` (intake, truncated, reassembly, fuzz 400 mutation).
- [x] **P0-PCAP-02** Lab SecureVault (`lab/securevault/`) + generator `scripts/generate_pcap_corpus.py`:
  17 scenario lab + 1 hand-crafted × 2 split (development/heldout) + 18 capture public Wireshark
  (GPL-2.0-or-later, URL+commit+sha256 trong `corpus/pcap/manifest.json`); demo ZIP
  `corpus/pcap/demo/{vulnerable,hardened}-system.zip`.
- [x] **P0-PCAP-03** TLS dissector + KN010/KN011/KN012/KN015 (version, suite, PFS, downgrade, DHE
  prime, ephemeral/random reuse, cert RSA/EC size, SHA-1/MD5, expiry).
- [x] **P0-PCAP-04** Giải mã TLS 1.2 (AES-GCM/ChaCha20) và TLS 1.3 (+ draft-20) bằng NSS keylog trong RAM;
  keylog bị wipe sau scan; phiên không giải mã được được đếm `tls_not_decrypted`.
- [x] **P0-PCAP-05** HTTP/JSON observations (HMAC fingerprint theo scan) + KN002/3/4/6/8/9/13/14,
  cross-file correlation; secret canary test (DB, response, AI payload).
- [x] **P0-PCAP-06** `POST /api/v1/captures/scans`, CLI `capture-scan`/`evaluate-captures`, form UI;
  evidence `docs/evidence/capture-evaluation.json`.
- [x] **P0-PCAP-07** Tổng quát hóa cho PCAP lạ (không phải từ lab): inventory giao thức TCP/UDP +
  mức phân tích từng giao thức trong `stats` (`protocols`, `analysis_coverage`); nonce explicit GCM
  lặp trong record TLS 1.2 không cần keylog (KN004); SSH banner/KEXINIT (KN016: thuật toán yếu đã
  thương lượng = confirmed, chỉ được offer/Terrapin = needs_review); DTLS qua UDP (kể cả pre-RFC
  `0x0100`); thiếu secure renegotiation (KN010); cert không khớp SNI (KN015 needs_review); credential
  dạng rõ FTP/POP3/IMAP/SMTP/Telnet/LDAP/MySQL/PostgreSQL/MQTT/HTTP Basic/Bearer/form/query (KN018);
  JWT `alg=none` (KN017); field name chuẩn hóa (camelCase/kebab). Evidence: split `public-unseen`
  23 capture Wireshark coverage (TP=13 FP=0 FN=0 TN=11, nhãn gán sau lần chạy đầu — không blind),
  7 scenario lab mới × 2 split, `tests/test_capture.py` (79 test toàn repo).

## Đã hoàn tất — MVP 0.1.0

- [x] FastAPI + Jinja2 web app và OpenAPI.
- [x] Upload guard cho `.py`/`.zip`: size, file count, traversal, symlink và nested archive.
- [x] AST analyzer với abstract provenance và 8 rule KN001–KN008.
- [x] Hỗ trợ API phổ biến của `cryptography`, PyCryptodome và Python standard library.
- [x] SQLite evidence store không lưu source/raw key/raw nonce.
- [x] SHA-256 evidence digest và parent-linked chain verifier.
- [x] Metadata JSONL detector xác nhận reuse cặp key/nonce đã HMAC fingerprint.
- [x] Dynamic harness chỉ chạy fixture allowlisted trong subprocess timeout/repeat budget.
- [x] Finding state machine phân biệt `static_suspicion`, `dynamic_confirmed`, `needs_review`,
  `fixed` và `not_fixed`.
- [x] Remediation loop: re-upload, re-scan và quyết định fixed theo rule xác định.
- [x] AI adapter tùy chọn, strict schema, evidence-ID validation, retry và deterministic fallback.
- [x] AI contract harness chống evidence giả, finding ID sai, CVE bịa, schema smuggling và thiếu
  citation.
- [x] Corpus 60 source cases: public-adapted có provenance/license và synthetic có family split.
- [x] Test suite 27 test (MVP); lint đạt; wheel build được và có packaged template/fixture resource.

## P0 — bắt buộc trước demo/hội đồng

- [ ] Chạy Docker Compose khi Docker daemon hoạt động; lưu log health/API và resource limits.
- [ ] Bổ sung blind review cho nhãn held-out; reviewer không xem output rule trước khi gán nhãn.
- [ ] Thêm repository-level benchmark trên 3–5 dự án Python được phép dùng.
- [ ] Thêm test matrix đầy đủ cho KN004/KN006 và cross-file/interprocedural edge cases.
- [ ] Xuất report JSON + HTML/PDF gồm config hash, corpus hash, tool version và run ID
  (`P0-RPT-01`), bao gồm cả capture scan (`CS-...`).
- [ ] Blind review nhãn capture public (`label_source: protocol_facts_pending_independent_review`).
- [ ] Chạy AI harness với provider thật trên golden set; đo groundedness, latency, token/cost và
  fallback rate. Không gửi secret/source thô.
- [ ] Hoàn thiện traceability matrix Threat → SR → CR → Tool/Test → Evidence → Result → Residual
  Risk trong báo cáo cuối.

## P1 — tăng chất lượng kỹ thuật

- [ ] Dùng property-based testing cho nonce generation, restart và concurrency.
- [ ] Thêm interprocedural summaries cho wrapper tự viết quanh AEAD/RNG.
- [ ] Thêm SARIF export để tích hợp CI pre-production.
- [ ] Thêm key-lifecycle metadata schema: owner, purpose, activation, expiry, rotation, revocation.
- [ ] Ký evidence root hoặc export append-only để tăng khả năng phát hiện DB tampering.
- [ ] Thêm CVE enrichment offline snapshot; chỉ xác nhận khi component/version khớp affected range.
- [ ] Tăng branch coverage upload/AI failure paths; mục tiêu line coverage tối thiểu 85%.

## P2 — nghiên cứu tùy chọn, chỉ làm khi P0 đã đạt

- [ ] Xây feature set metadata: reuse distance, restart window, per-key nonce cardinality, source
  fan-out và burst rate.
- [ ] So sánh rule-only với hybrid rule + Isolation Forest/One-Class model trên split theo service.
- [ ] Chỉ cho ML tạo candidate `needs_review`; không được tự nâng thành confirmed.
- [ ] Ablation study: deterministic-only, deterministic+ML, deterministic+AI explanation.

## Không làm trong MVP

- Không thực thi source do người dùng tải lên.
- Không tự khai thác, rotate/revoke key hay thay đổi production.
- Không multi-agent swarm và không fine-tune LLM khi chưa có dataset gán nhãn đủ lớn.
- Không tuyên bố “secure” chỉ vì scanner không tìm thấy finding.
