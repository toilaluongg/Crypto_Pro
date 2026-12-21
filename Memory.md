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
- Branch làm việc: chỉ `main` (đã merge P0-REAL-01..03 ngày 2026-12-19). Branch cũ `claude/brave-bell-h6je63` đã nằm trọn trong `main`, cần xoá trên GitHub nếu còn.
- Current focus: chuỗi P0-REAL (dùng trên hệ thống thật): probe/config (`PS-`/`CF-`), SBOM (`SB-`), hunting log thật (`HT-`) xong; tiếp review gate/compare/CI rồi token/Docker/docs.
- Không có migration/database production cần giữ; runtime SQLite nằm ngoài Git.

## 3. NEXT TASK — task mặc định cho session kế tiếp

<!-- CURRENT_TASK_ID: P0-REAL-04 -->

**Blocker (2026-12-21):** bản R4–R5 nằm ở nhánh local `feat/review-compare-ci` (`4c33470`) và
các thay đổi chưa commit trên máy Windows gốc. Session cloud không truy cập được (không có thư
mục máy tính nào được chia sẻ), nên **không** viết lại R4 trên `main` để tránh trùng. Bước đầu
tiên của session có workspace gốc: commit/push nhánh đó, rebase hoặc merge lên `main` hiện tại
(đã có P0-RUN-01), chạy toàn bộ test, rồi mới làm phần còn thiếu dưới đây.

Đối chiếu [kế hoạch hợp nhất bản 5](docs/PLAN.md) trước khi triển khai. Kiểm tra nhánh
`feat/review-compare-ci` và các thay đổi cục bộ trước khi làm tiếp để tránh lặp việc.
Phân biệt nhiều lần chạy của cùng phiên bản với việc kiểm tra lại sau sửa.

### P0-REAL-04: Human review gate + so sánh scan trước/sau + chế độ CI (SR-08, workflow bước 9–10)

Mục tiêu: release gate phải có người ký; remediation phải chứng minh bằng re-scan; tích hợp CI.

Phạm vi triển khai:

- Review cho từng finding: `POST /api/v1/findings/{id}/review` + CLI `keynonce-guard review
  --finding F-… --decision confirmed|false_positive|accepted_risk|fixed --reviewer … --reason …
  [--expires 2027-03-01]`. Ghi thành evidence record mới trong hash chain (`storage.add_evidence`,
  tool_id `human-review`). Không sửa finding gốc. `accepted_risk` bắt buộc có hạn.
- Report/gate:
  - Có mục "Người duyệt"; finding có review hiển thị quyết định.
  - Gate chỉ `PASS` khi mọi finding high/critical đang mở đều có review không phải
    `confirmed`/hết hạn.
  - `false_positive`/`accepted_risk` còn hạn thì không chặn; `confirmed` hoặc KEV chưa xử lý →
    `FAIL`.
- `keynonce-guard compare --baseline <scan_id> --rescan <scan_id>` + API
  `GET /api/v1/compare?baseline=&rescan=`. Khớp finding theo (rule_id, location.path, subject
  hoặc component purl hoặc reason) → fixed / new / persisting. UI: nút "So sánh với scan trước" ở
  trang kết quả.
- `keynonce-guard ci <inputs…> --kind auto|capture|sbom|config|hunt --fail-on FAIL|CONDITIONAL
  --sarif out.sarif`: exit code 1 khi gate ≥ ngưỡng. Thêm ví dụ
  `examples/ci/keynonce-guard.yml` (GitHub Actions, upload SARIF), không đặt vào `.github/` của
  repo này.
- Có thể đưa traceability vào TH-08/SR-08 hoặc thêm TH-11/SR-11 "phát hành khi chưa có người duyệt".

Acceptance:

- Test: review được ghi vào chain và `evidence/integrity` vẫn valid.
- Test: review làm gate đổi trạng thái đúng như mô tả; `accepted_risk` hết hạn thì chặn lại.
- Test: compare trả đúng fixed/new/persisting trên `examples/sbom/vulnerable` →
  `examples/sbom/hardened`.
- Test: `ci` trả exit code 1 cho bundle lỗi và 0 cho bản hardened (`--fail-on FAIL`).
- Ruff, pytest, các eval (source, capture, deps, hunt) và AI harness không regression.

Không làm trong task này: xác thực người dùng (thuộc P0-REAL-05), ML, gọi AI thật.

### Sau P0-REAL-04 → P0-REAL-05 (task cuối của chuỗi)

- `KNG_API_TOKEN` bắt buộc khi `serve --host` khác loopback; UI gửi header token.
- Kiểm chứng Docker nếu có daemon (nếu không có thì ghi not verified).
- USER_GUIDE mục "Dùng trên hệ thống thật" (quy trình end-to-end).
- Cập nhật `Architech.md`/`Context.md`/`Target.md` theo module mới (probe, config_scan, deps, hunt).
- Chạy `intel-sync --nvd`.

## 4. Last completed work

### P0-BUNDLE-01 tải cả bộ PCAP + log + SBOM — 2026-12-21

- Xem TASK.md P0-BUNDLE-01. Bundle lưu ở bảng `bundles` (chỉ id, routing, bảng lần chạy, gate).
  Khi ghép R4 compare: so từng phần CS/HT/SB của hai bundle.
- Cosign v3.1.7 `go.mod`: offline 3/294 → CONDITIONAL; online 294/294, 0 advisory áp dụng
  (`docs/evidence/cosign-sbom-coverage.json`). Release SBOM trên GitHub không tải được từ cloud.

### P0-RUN-02 log dùng chung mã lần chạy — 2026-12-21

- Xem TASK.md P0-RUN-02.

### P0-SBOM-COV-01 độ phủ SBOM — 2026-12-21

- Xem TASK.md P0-SBOM-COV-01. Gate SBOM không PASS khi độ phủ chưa đủ, kể cả 0 finding.
  Phần này có thể trùng phần "phụ thuộc" trong bản R4–R5 cục bộ của user: khi tích hợp, giữ một
  bản, so test hai bên.

### P0-RUN-01 tách lần chạy trong bộ capture — 2026-12-21

- `main` đã gộp P0-REAL-01..03. Branch `claude/brave-bell-h6je63` đã nằm trọn trong `main`
  nhưng proxy không cho xoá trên remote, user cần xoá trên GitHub. Có thêm 2 branch dependabot do
  GitHub tạo cho `examples/sbom/*`: đó là ví dụ cố ý dùng version lỗi, nên đóng các PR đó.
- `capture/runs.py` + ingest loại trùng: xem TASK.md P0-RUN-01. Phát hiện khi kiểm chứng: tệp trùng
  nội dung không làm giả lỗi lặp nonce như dự đoán, nhưng làm đếm đôi finding (2 × KN012).

### Kế hoạch hợp nhất · 19/12/2026

[Bản 5](docs/PLAN.md) tập hợp tiến độ R1–R5, thứ tự công việc, ngưỡng T01–T14 và tiêu chí
cao học. Đã kiểm tra các liên kết nội bộ. P0-REAL-04 vẫn là công việc tích hợp tiếp theo.
Kết quả cục bộ của R4–R5 chưa được xác minh trên main.

### Kế hoạch cao học · 19/12/2026

Đã lưu [bản kế hoạch 4](docs/PLAN.md). Phạm vi gồm nhập nhiều nguồn, phân nhóm theo lần chạy,
báo cáo tự động và thí nghiệm cao học. Bản cập nhật tài liệu không đưa code cục bộ vào main.

### P0-REAL-03 hunting trên audit log thật — 2026-12-19

- Module `src/keynonce_guard/hunt/` (adapters, analytics, service, evaluate). Corpus E5:
  `scripts/build_hunt_corpus.py` → `corpus/hunt` (25 case, mỗi positive có benign control).
  Ví dụ `examples/hunt/` + `baseline.yaml`.
- Quyết định thiết kế:
  - Tên secret/khóa chỉ lưu HMAC theo scan (evidence `observed` có thể được gửi tới AI khi bật AI).
    Principal giữ dạng rõ vì người điều tra cần.
  - Baseline học từ log chỉ đánh giá nửa sau; khuyến nghị dùng baseline.yaml.
- Chưa làm: OTRF dataset (không có quyền truy cập repo ngoài scope).
- Release gate cho hunt là `CONDITIONAL` vì finding `needs_review` không phải bằng chứng.

### P0-REAL-02 SBOM/lockfile → CVE applicability + CISA KEV — 2026-12-19

- Module `src/keynonce_guard/deps/`. OSV chỉ dùng để *lấy* advisory; quyết định version có bị ảnh
  hưởng hay không là tính cục bộ, deterministic.
- KEV lấy từ mirror chính thức `cisagov/kev-data` vì `www.cisa.gov` không nằm trong allowlist mạng.
- Host `api.osv.dev` đã được mở qua cập nhật environment (user duyệt).
- Snapshot ghim `corpus/deps/vulndb` (~2.1 MB, 305 record OSV + KEV) do
  `scripts/build_deps_corpus.py` sinh. Nhãn E4 là câu trả lời của OSV cho từng version cụ thể,
  độc lập với engine range cục bộ, nhưng vẫn thừa hưởng lỗi của advisory upstream.
- Phát hiện khi làm: advisory GHSA và PYSEC thường trùng một CVE → gộp lại. Bản "hardened" dùng
  version mới nhất tại thời điểm snapshot vẫn có advisory 2026 → ví dụ hardened dùng version vá
  khuyến nghị.
- Gate: component có CVE thuộc KEV làm gate `FAIL` dù finding chỉ là `static_suspicion`.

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

**PLAN-04.** Đã đối chiếu tài liệu với đề Topic 03. Các kết quả cục bộ trong kế hoạch chưa được
xác minh trên main. Các số liệu dưới đây thuộc lần bàn giao trước.

Đo lại ngày 2026-12-19 trên `main` (sau merge P0-REAL-03).

| Gate | Observed result | Status |
|---|---|---|
| Unit/integration + handoff contract tests | 167 passed trên `main` cloud (2026-12-21); bản local R4–R5 báo 175 nhưng chưa có trên `main` | verified (main) |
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
| Dependency scan (SBOM/lockfile) | OSV online thật + KEV mirror: 13 component lỗi trong `examples/sbom/vulnerable`, log4j 2.14.1 → KEV → gate FAIL; hardened → 0; UI Playwright OK (403 duy nhất là `/probe/scope` khi chưa đặt scope) | verified local; chưa chạy trên SBOM hệ thống thật của user |
| E4 CVE applicability | 1291 cặp; version-aware TP683/FP0/FN0/TN608, false-linkage 0; name-only false-linkage 0.471 | verified on pinned OSV snapshot only |
| E5 hunting analytics | 25 case / 5 nguồn log; 125 cặp case×rule; TP13/FP0/FN0/TN112 | verified on controlled synthetic corpus only (cùng tác giả, chưa có log production/OTRF) |
| NVD API 2.0 enrichment | host đã mở nhưng `intel-sync --nvd` chưa chạy lại | not verified |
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
.\.venv\Scripts\python -m keynonce_guard.cli evaluate-deps --corpus corpus/deps
.\.venv\Scripts\python -m keynonce_guard.cli evaluate-hunt --corpus corpus/hunt
```

Linux/macOS (giống trên):
`python -m venv .venv && . .venv/bin/activate && pip install -e ".[dev]" && ruff check src tests
scripts lab && pytest -q && keynonce-guard evaluate --corpus corpus/source && keynonce-guard
evaluate-captures --corpus corpus/pcap && keynonce-guard evaluate-deps && keynonce-guard
evaluate-hunt && keynonce-guard ai-harness`. Xóa thư mục runtime `data/` trước khi commit.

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
