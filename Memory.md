# Memory — Live Session Handoff

Đây là bộ nhớ vận hành của dự án dành cho session/người/AI tiếp theo. File phải trả lời được ngay:
đang làm gì, vừa làm gì, bằng chứng nào đã có, bước kế tiếp là gì và đang bị chặn ở đâu.

Không lưu token, credential, API key, raw key/nonce, `.env`, dữ liệu production hoặc source riêng
tư trong file này.

## 1. Bootstrap cho session mới

Làm đúng thứ tự sau trước khi sửa code:

1. Đọc file này để lấy trạng thái và `NEXT TASK`.
2. Đọc `TASK.md` để biết backlog/acceptance; không tự chọn P2 khi P0 còn mở.
3. Đọc `Context.md`, `Target.md`, `Architech.md` để giữ scope và trust boundary.
4. Chạy `git status --short --branch` và `git log -3 --oneline`.
5. Nếu worktree có thay đổi không phải do session hiện tại tạo ra, giữ nguyên và đánh giá trước khi
   chạm vào.
6. Chạy baseline test/lint. Nếu baseline khác phần “Verified state”, ghi rõ regression trước khi
   triển khai task mới.
7. Thực hiện đúng một task có thể kiểm chứng; cập nhật `TASK.md` và file này trước khi kết thúc.

## 2. Current session state

- Repository: `https://github.com/luonglt20/Crypto_Pro.git`.
- Default branch: `main`.
- Baseline implementation commit: `9bfe6bea0e780384f8ea3508369dad00db22ff99`.
- Prototype version: `0.1.0`; Python `>=3.12`.
- Phase: vertical slice + luồng capture pentest (PCAP/PCAPNG, P0-PCAP-01..06) đã chạy được; đang
  chuyển sang P0 release evidence.
- Working branch session 2026-12-19: `claude/brave-bell-h6je63` (chưa merge vào `main`).
- Current focus: report artifact xác định cho cả source scan (`S-`) lẫn capture scan (`CS-`).
- Không có migration/database production cần giữ; runtime SQLite nằm ngoài Git.

## 3. NEXT TASK — task mặc định cho session kế tiếp

<!-- CURRENT_TASK_ID: P0-REAL-02 -->

### P0-REAL-02: SBOM/lockfile → CVE applicability + CISA KEV

Mục tiêu: theo workflow bước 2 và 6 trong `docs/references` (SR-05, CR-07), tra CVE cho dependency
thật của hệ thống theo package + version, thay vì chỉ dùng version trong banner OpenSSH.

Phạm vi triển khai:

- Parse **như dữ liệu**: CycloneDX JSON, SPDX JSON, `requirements.txt`, `poetry.lock`,
  `Pipfile.lock`, `package-lock.json`, `go.mod`, `pom.xml`. Chuẩn hóa thành PURL.
- Nguồn dữ liệu:
  - OSV `querybatch` (host `api.osv.dev` hiện bị proxy chặn; xin qua `update_environment`).
    Response được cache thành snapshot pin bằng sha256 + ngày để chạy offline tái lập được.
  - CVE List record lấy CWE.
  - CISA KEV từ `raw.githubusercontent.com/cisagov/kev-data` (đã kiểm tra tải được).
- Khớp version deterministic (PEP 440 qua `packaging`; semver/ECOSYSTEM theo range OSV):
  - Trong range → `applicable`.
  - Bản đã fix → `not_affected`.
  - Không xác định được → `candidate`.
- Rule KN019 `vulnerable_crypto_dependency` (CWE-1395). Ưu tiên KEV > CVSS; KEV chỉ là tín hiệu ưu
  tiên, không phải ground truth.
- CLI `sbom-scan`, API + upload trong tab "Quét hệ thống"; report/gate dùng chung.

Acceptance:

- Có bộ cặp component–version gồm cả hard negative (cùng package, bản đã fix). Đo precision, recall,
  MCC và false-linkage rate.
- Test chạy offline bằng snapshot/fake fetcher. Không gắn CVE "applicable" khi thiếu version.
- Ruff, pytest, corpus eval và AI harness không regression.

Không làm trong task này: chạy package manager hoặc cài dependency của target, ML, gọi AI thật.

## 4. Last completed work

### P0-REAL-01 live probe + scope guard + config scan — 2026-12-19

- Đọc lại `docs/references`. User yêu cầu dự án phải dùng thực tế, không chỉ lab → kế hoạch
  P0-REAL-01..05 trong `TASK.md`.
- Probe chỉ-đọc TLS/SSH tới target trong `scope.yaml`. Bytes thật được ghi thành pcapng và đi qua
  pipeline capture, nên rule KN010/011/012/015/016 + CVE theo banner + report đều dùng lại được.
- Web không nhận scope do người dùng upload (tránh SSRF); chỉ dùng `KNG_SCOPE_FILE`.
- Config scan sshd/nginx/Apache/OpenSSL. Ví dụ ở `examples/configs/{weak,hardened}`,
  `examples/scope.example.yaml`.
- Phát hiện khi test: suite `0xC018` (ECDH_anon) trước đây không được nhận diện → đã bổ sung bảng
  suite legacy và tách reason ANON/EXPORT.

### P0-RPT-01 + intel + traceability + UI/docs — 2026-12-19

- Report xác định JSON/HTML/SARIF (`report.py`), release gate, metadata scan trong `scan_metadata`.
- User sửa: CVE/ATT&CK không được fix cứng → `intel_sync.py` import từ CVE List V5 / NVD API 2.0 /
  ATT&CK STIX 2.1; `resources/intel_watchlist.json` chỉ chứa danh sách ID cần theo dõi. Import phát hiện
  T1562.010 đã revoked (→ T1689) và CWE thật của CVE-2008-5161 là CWE-329.
- Traceability (`resources/traceability.json`, `docs_gen.py`), metrics macro-F1/MCC (`metrics.py`).
- UI mới (tabs, demo một click, lịch sử, explain), CLI `serve/demo/report/intel-sync/docs`, script
  `scripts/start.sh|ps1`, `docs/USER_GUIDE.md`, `docs/DEMO_SCRIPT.md`.
- User sau đó yêu cầu: dùng thực tế, không chỉ lab → kế hoạch P0-REAL trong `TASK.md`.

### P0-PCAP-07 generalization cho PCAP lạ — 2026-12-19

- User: "dù có lấy các file pcap khác thì vẫn có thể pentest được" → ưu tiên PCAP lạ trước
  CVE/ATT&CK/release gate/report.
- Mới: `capture/ssh.py`, `capture/dtls.py`, `capture/cleartext.py`; reader trả cả UDP; TLS 1.2
  AES-GCM explicit nonce repeat; renegotiation_info; SNI↔SAN/CN (bỏ qua SNI là IP); field name
  chuẩn hóa + form/query/`X-*` header; rule KN016 (SSH), KN017 (JWT alg none), KN018 (credential
  cleartext). Credential/token chỉ lưu HMAC fingerprint theo scan.
- `stats.protocols` + `stats.analysis_coverage` cho biết giao thức nào chỉ được kiểm kê (QUIC,
  Kerberos, IKE, SIP, SMB…) để "không có finding" không bị hiểu là "an toàn".
- Lab: `lab/securevault/protocols.py` thêm 7 scenario hand-crafted (SSH yếu/mạnh, TLS1.2 GCM nonce
  lặp/đúng, JWT alg none, FTP login, SMTP STARTTLS control). Generator giữ nguyên capture cũ (chỉ
  sinh scenario thiếu, `--regenerate` để làm lại toàn bộ).
- Corpus: thêm split `public-unseen` (23 file coverage Wireshark, cùng commit `160c0700…`, đã
  đối chiếu byte với upstream, file `.gz` lưu dạng giải nén). Nhãn gán sau lần chạy đầu → chỉ là
  regression/coverage, không phải đo accuracy blind.

### P0-PCAP capture pentest pipeline — 2026-12-19

- Lý do: giáo viên yêu cầu demo với input là nhiều file PCAP từ hệ thống đang trao đổi khóa,
  encrypt/decrypt, lưu khóa. User chọn: PCAP từ lab tự dựng + dataset public; cho phép SSLKEYLOGFILE
  (chỉ dùng trong RAM); ưu tiên trước P0-RPT-01.
- `src/keynonce_guard/capture/`: intake guard, dpkt reader, TCP reassembly, TLS dissector, giải mã
  TLS 1.2/1.3 bằng keylog, HTTP parser, observation (HMAC fingerprint theo scan), detectors, service,
  evaluator. Rule mới KN009–KN015; KN002/3/4/6/8 dùng lại cho traffic.
- `lab/securevault/`: client/app/KMS lab dùng OpenSSL thật qua MemoryBIO, ghi pcapng; profile tiêm
  lỗi. Lab không bao giờ được scanner import (test khóa điều này).
- Corpus `corpus/pcap/`: 19 scenario × (development, heldout) + 18 capture public từ Wireshark test
  suite (commit `160c0700…`, GPL-2.0-or-later). Không commit `tls-over-tls.key` (RSA private key).
  Keylog trong corpus là secret giả của phiên lab hoặc test vector công khai của Wireshark.
- API `POST /api/v1/captures/scans`, CLI `capture-scan`, `evaluate-captures`, form UI.
- Fuzz 3000 mutation không crash (đã sửa crash cert có thuật toán chữ ký lạ).

### Session handoff/docs — 2026-09-11

- Đưa prototype, corpus, tests và tài liệu lên GitHub `main`.
- Thêm `TASK.md`, `Memory.md`, `Architech.md`, `Target.md`, `Context.md`.
- Audit đường vào cho session mới: README trỏ thẳng tới handoff, `AGENTS.md` áp dụng contract cho
  toàn repo và regression test khóa sự đồng bộ của task ID.
- Upload proposal DOCX/PDF, course guideline, revised topic requirements và evidence JSON vào
  `docs/`.
- Secret scan trước commit không phát hiện GitHub/OpenAI token, private key hoặc API key thật.
- Remote `main` đã được đọc lại và khớp baseline commit `9bfe6bea...`.

### Prototype implementation — 2026-09-11

- FastAPI/Jinja2 app, upload guard, AST analyzer KN001–KN008.
- Metadata JSONL detector cho reuse key/nonce fingerprint.
- Allowlisted fixture harness, evidence chain verifier và deterministic state machine.
- Remediation re-test loop và optional AI explanation với deterministic fallback.
- 60-case public-adapted + synthetic corpus, family-aware split.

## 5. Verified state at handoff

Đo lại ngày 2026-12-19 trên branch `claude/brave-bell-h6je63`.

| Gate | Observed result | Status |
|---|---|---|
| Unit/integration + handoff contract tests | 114 passed | verified |
| Ruff | `src`, `tests`, `scripts`, `lab` passed | verified |
| Source corpus evaluator | 60 cases; TP=46, FP=0, FN=0, TN=19; macro-F1 1.0, case MCC 1.0 | verified on controlled corpus only |
| Capture corpus — lab tổng (dev+heldout) | 52 cases; macro-F1 1.0, case MCC 1.0 | verified on controlled lab only |
| Capture corpus — lab development | 26 cases; TP=20, FP=0, FN=0, TN=8 | verified on controlled lab only |
| Capture corpus — lab heldout (seed khác) | 26 cases; TP=20, FP=0, FN=0, TN=8 | verified on controlled lab only; chưa blind |
| Capture corpus — public Wireshark regression | 18 cases; TP=8, FP=0, FN=0, TN=13 | partially verified: nhãn chờ review độc lập |
| Capture corpus — public-unseen (PCAP lạ) | 23 cases; TP=13, FP=0, FN=0, TN=11 | partially verified: nhãn post-hoc, không blind |
| Capture fuzz robustness | 4000 mutation trên unseen + lab mới, 0 unexpected exception | verified for this seed/corpus |
| E2E demo qua uvicorn | vulnerable ZIP → 28 findings (15 rule); hardened ZIP → 0; 3 file lạ → KN016/KN018; integrity valid | verified local |
| AI contract harness | 6/6; unsafe acceptance rate 0 | verified on defined cases only |
| Python wheel | built ở commit trước; chưa build lại sau P0-PCAP-07 (không đổi dependency) | partially verified |
| Line coverage | 87% | verified (đạt target T09) |
| UI E2E (Playwright) | demo FAIL/CONDITIONAL, upload PCAP, report HTML, 0 lỗi JS | verified local |
| Live probe TLS/SSH (loopback) | server yếu → KN010/KN015 confirmed; server cứng → 0 finding; SSH yếu → KN016 + CVE theo banner; UI Playwright 0 lỗi JS | verified local (chưa probe hệ thống staging thật của user) |
| NVD API 2.0 enrichment | host bị proxy chặn trong session | not verified |
| Docker Compose runtime | Docker daemon unavailable | not verified |
| Real repository benchmark | not run | not verified |
| Live AI provider eval | not configured/run | not verified |
| Blind held-out review | requires independent reviewer | not verified |

Không được diễn giải F1=1.0 trên corpus kiểm soát thành production accuracy hoặc generalization.

## 6. Open blockers and external inputs

- Docker verification cần Docker daemon hoạt động.
- Live AI evaluation cần provider/base URL/model/API credential được cấu hình ngoài Git.
- Blind label review cần một reviewer độc lập; AI không tự đóng vai reviewer để chứng minh nhãn.
- Repository benchmark chỉ dùng project có license/phạm vi cho phép; không tự scrape code tùy ý.
- User không có PCAP riêng: dataset phải lấy từ nguồn public có license. Session này chỉ đọc được
  GitHub repo của dự án, nên nguồn public hiện tại là Wireshark test suite trên gitlab.com. Chưa có
  PCAP từ hệ thống thật ngoài lab.
- Capture TLS không có keylog chỉ phân tích được metadata handshake + explicit nonce; nội dung app
  layer không kiểm. QUIC, Kerberos, IKE, SMB3, OpenVPN, SIP mới chỉ kiểm kê (inventory only).

Nếu blocker chưa được giải quyết, chuyển sang task P0 khác không phụ thuộc blocker; không đánh dấu
blocked toàn dự án.

## 7. Architecture invariants — không được phá

1. Rule/test/oracle xác định là security authority; AI chỉ triage/explain.
2. Không import/exec source upload.
3. Dynamic code chỉ là fixture project-owned được allowlist, có timeout/repeat budget.
4. LLM không nhận raw source/secret và không đổi severity/confidence/status.
5. `dynamic_confirmed` chỉ từ deterministic positive evidence; negative control không confirm.
6. Remediation chỉ `fixed` khi đúng target path, parse thành công và rule gốc biến mất.
7. Expected corpus label không được sửa chỉ để làm metric đẹp; cần oracle/reviewer rationale.
8. Phải phân biệt `verified`, `partially verified`, `not verified`; file cấu hình không phải runtime
   proof.

## 8. Source-of-truth map

- `TASK.md`: backlog, priority và Definition of Done theo task.
- `Memory.md`: trạng thái live, next task, last completed work và blocker.
- `Architech.md`: component, data flow, trust boundary, AI workflow, state machine.
- `Target.md`: target metrics và release gate.
- `Context.md`: đề tài, threat model, scope và dataset strategy.
- `docs/`: proposal/reference inputs và point-in-time evidence.
- `src/keynonce_guard/`: implementation.
- `tests/`: executable regression proof.
- `corpus/source/manifest.json`: label/provenance/split source of truth.

Khi tài liệu xung đột: safety invariant trong `Architech.md`/`Context.md` thắng; trạng thái test mới
đo được thắng con số cũ; cập nhật lại `Memory.md` và `TASK.md` trong cùng commit.

## 9. Standard verification commands

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -e ".[dev]"
.\.venv\Scripts\ruff check src tests scripts
.\.venv\Scripts\python -m pytest -q
.\.venv\Scripts\python -m keynonce_guard.cli evaluate --corpus corpus/source
.\.venv\Scripts\python -m keynonce_guard.cli ai-harness
.\.venv\Scripts\python -m keynonce_guard.cli evaluate-captures --corpus corpus/pcap
```

Tái tạo corpus capture (cần thư mục chứa file public đã tải):
`python scripts/generate_pcap_corpus.py --public-dir <dir>`; nếu không đổi lab thì không cần chạy.

Sau thay đổi dependency/build, build wheel và kiểm tra package resource. Sau thay đổi rule/corpus,
chạy lại generator/evaluator và không overwrite evidence baseline nếu chưa ghi version/run metadata.

## 10. End-of-session protocol

Trước khi bàn giao session:

1. Cập nhật checkbox và evidence của task trong `TASK.md`.
2. Đổi `NEXT TASK` thành task cụ thể tiếp theo, có scope và acceptance rõ.
   Đồng thời cập nhật marker `CURRENT_TASK_ID` và entry tương ứng trong README/TASK.
3. Ghi công việc vừa hoàn tất vào `Last completed work`, kèm ngày/commit nếu đã push.
4. Cập nhật bảng `Verified state` bằng kết quả thực chạy; không copy số cũ nếu chưa chạy lại.
5. Ghi blocker mới và external input cần thiết.
6. Secret scan staged files, kiểm tra `git diff --check`, test/lint, rồi mới commit/push.
