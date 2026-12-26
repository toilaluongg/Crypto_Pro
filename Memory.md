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
- Luồng chính của sản phẩm: `keynonce-guard assess` (`assessment.py`, 10 bước, SR-01–SR-08); các lệnh scan lẻ là thành phần của nó. Xem USER_GUIDE mục 2, TASK.md G8.
- Baseline implementation commit: `9bfe6bea0e780384f8ea3508369dad00db22ff99`.
- Prototype version: `0.1.0`; Python `>=3.12`.
- Phase: vertical slice + luồng capture pentest (PCAP/PCAPNG, P0-PCAP-01..06) đã chạy được; đang
  chuyển sang P0 release evidence.
- Branch làm việc: chỉ `main` (đã merge P0-REAL-01..03 ngày 2026-12-19). Branch cũ `claude/brave-bell-h6je63` đã nằm trọn trong `main`, cần xoá trên GitHub nếu còn.
- Current focus: chuỗi P0-REAL đã xong trên `main` (probe/config, SBOM, hunting, review/compare/CI, token/Docker); còn tích hợp bản R4–R5 cục bộ của user và kiểm tra từ bản clone sạch.
- Không có migration/database production cần giữ; runtime SQLite nằm ngoài Git.

## 3. NEXT TASK — task mặc định cho session kế tiếp

<!-- CURRENT_TASK_ID: P0-INTEG-01 -->

**P0-INTEG-01 — Tích hợp bản R4–R5 cục bộ và kiểm tra từ bản clone sạch.**

R4–R5 đã có trên `main` (bản cloud, 2026-12-21): `review.py`, `compare`, `ci`, `auth.py`, Docker
(xem TASK.md). Nhánh local `feat/review-compare-ci` (`4c33470`, 175 test) trên máy Windows của user
chưa lên GitHub.

Phạm vi:

- Nếu nhánh đó đã được push: merge vào `main`; chạy cả hai bộ test; ở phần trùng (review, compare,
  CI, token, Docker, phụ thuộc) giữ bản của user nếu nó qua test của bản cloud, đặc biệt
  `not_rechecked`, gate bundle, độ phủ SBOM; xoá phần thừa; tìm `docs/evidence/docker.json`,
  `otrf.json`, `public-sbom.json`, `ui/` trong workspace gốc.
- Nếu không: bỏ qua bước merge.
- Kiểm tra từ bản clone sạch: `pip install -e .[dev]`, ruff, pytest, các eval, `docker compose up`
  với `.env` có token, Playwright.

Acceptance:

- Một nhánh `main` duy nhất, toàn bộ test xanh, eval không regression (source 46/0/0/19, capture
  dev/heldout 20/0/0/8, public-regression 9/0/0/13, public-unseen 19/0/0/9, AI 6/6, hunt 25/25).
- `docker compose up` chạy được và được ghi vào `docs/evidence/docker.json`.

Không làm trong task này: ML/P2, tài khoản người dùng riêng (ghi là giới hạn), QUIC.

## 4. Last completed work

- 2026-12-26 — **G23**: đổi cách phân loại Java, đo mù vòng 3 (JV-3), viết lại báo cáo và slide; chi tiết ở TASK.md. Khi trích dẫn phải nêu cả ba
  vòng và nói vòng 3 phá quy tắc dừng: recall byte 0 25/54, 53/67, 52/76 (68%); mô tả đúng 71%, 97%, 86%; điểm yếu thật 18%, 33%, 38%.
- PX (hạ tầng, chứng chỉ, Solidity, TLS client trên gói npm): PX-1 "Nghi là lỗi" đúng 5/28, PX-2 6/12; lỗi cấy trên tệp đọc được 79/79 ở PX-2. PX-2 là vòng cuối (quy tắc hai vòng). Sửa sau PX-2 chỉ kiểm trên mẫu đã thấy (`blind-posture-round-2.json`).
- JV-3: bản JV-2 trên cùng mẫu cũng bắt 52/76, nên recall giảm so với JV-2 là do mẫu.
  **Mã `src` hiện tại chính là bản đã đo ở JV-3** (sha256 `b429ec0c…`): sửa `src/keynonce_guard/java/` thì ghi là chưa đo mù. Bản của JV-2 là `da8f74f`.
  Lỗi đã biết, chưa sửa để giữ đúng bản đã đo: khóa của người gọi được đệm byte 0 bị gọi là "cố định"; `RandomStringUtils.random(..., SecureRandom)`
  bị coi là nguồn yếu.
- 2026-12-25 — **G22**: đo mù Java hai vòng (JV-1, JV-2), mỗi vòng 300 thư viện Maven; chi tiết ở TASK.md. Đã hết số vòng định trước. Khi trích dẫn
  phải nêu cả hai: recall byte 0 46% rồi 79% (70% nếu bỏ luật nhìn tên viết sau vòng 1; bản cũ trên cùng mẫu 63%), mô tả đúng 71% rồi 97%, điểm yếu thật 18% rồi 33%.
  Mã của JV-2 có sha256 `dbb9f313…` (commit `da8f74f`).
  Không nêu tên thư viện Maven có điểm yếu trong repo.

- 2026-12-25 — **G21**: thêm phân tích JavaScript/TypeScript (`src/keynonce_guard/js/`), chi tiết ở TASK.md. Hai vòng mù JS-1, JS-2 đã xong và là
  hai vòng cuối (quy tắc dừng định trước). Khi trích dẫn phải nêu cả hai: mô tả đúng 78% rồi 85%, recall byte 0 80% rồi 73%, điểm yếu thật 35% rồi 17%.
  Mã JS đã sửa sau JS-2, nên bản hiện tại chưa đo mù. Python và PCAP không đổi so với `7032e56`: 350/350 đầu vào cho kết quả giống hệt; Java đổi ở G22 (25/500 đầu vào).
  `scripts/run_npm_lab.py` cần root và vùng cô lập; không đưa vào sản phẩm. Không nêu tên gói npm có điểm yếu.

- 2026-12-24 — **Báo cáo và slide viết lại, trọng tâm là thiết kế hệ thống (mục 6) và kỹ thuật (mục 9)**. Chi tiết đo từng vòng chuyển sang Phụ lục C.
  Hình sinh từ `docs/report/build_figures.js` (Node + Playwright, dừng nếu chữ tràn khung), rồi `build_docx.py`, `build_slides.js`. Không đổi mã trong `src`.
  Slide: 19 trang chính, 7 trang dự phòng. Còn thiếu họ tên và mã học viên.

- 2026-12-24 — **G20**: sửa các nhóm báo nhầm của vòng 11 rồi đo mù vòng 12 trên bản nộp: **59/70 (84%, KTC 74–91%)**, bản vòng 11 trên cùng tệp
  59/71 (83%). Khi trích dẫn phải nêu cả vòng 11 (48/83, 58%) và nói rõ chênh lệch là do nguồn. Mã đã đo: sha256 `dc12e5e7…`; nếu sửa
  `src/**/*.py` thì ghi là chưa đo mù. Không trích vị trí của các mục `withheld`.

- 2026-12-24 — **G19**: vòng mù 11 đo đúng bản nộp: "Lỗi khai thác được" đúng **48/83 (58%, KTC 47–68%)**; bản vòng 10 trên cùng tệp: 47/82. Quy tắc dừng của vòng này đã được
  user bỏ, xem G20.

- 2026-12-23 — **G18**: vòng mù 10 có đăng ký trước: 938 PCAP mới, "Lỗi khai thác được" đúng 34/42 (81%, KTC 67–90%), bản mã trước G19. Tám ca sai đã sửa cùng bộ đọc HTTP (gzip, thân lớn, HEAD) ; bản sửa đã đo mù ở vòng 11. Log AWS thật: `docs/evidence/hunt-real-log.json`. Bộ chấm độc lập `scripts/label_kit.py` chờ người chấm.

- 2026-12-23 — **G17**: chín vòng đo mù trên 1.593 PCAP mới (`docs/evidence/blind-exploitability.json`). Bản mã cuối: 26/27 mục
  "Lỗi khai thác được" đúng thật (KTC 82–99%). Đăng nhập không có câu trả lời của máy chủ nay là "Cần xác minh";
  thêm cookie phiên, TKIP/WEP từ EAPOL. Chín vòng nay là dữ liệu phát triển: đo tiếp phải lấy nguồn mới.

### P0-REAL-04/05 review, compare, CI, token, Docker — 2026-12-21 (bản cloud)

- User đặt lại mục tiêu "tiếp tục task" và yêu cầu không dừng để hỏi, trong khi nhánh local vẫn chưa
  lên GitHub, nên R4–R5 được viết trên `main`. Xem TASK.md P0-REAL-04, P0-REAL-05.
- Compare vulnerable→hardened = 11 fixed / 2 not_rechecked, khớp ví dụ trong PLAN.
- Docker kiểm chứng trên cloud bằng dockerd trong container; build cần CA của proxy cloud (chỉ trong
  bản sao Dockerfile tạm), Dockerfile của repo không phụ thuộc vào đó.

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

- FastAPI/Jinja2 app, upload guard, AST analyzer Python (KN001–KN008, KN013); analyzer Java/JCA ở `src/keynonce_guard/java/` (KN001–KN003, KN013, KN031–KN034); analyzer JavaScript/TypeScript ở `src/keynonce_guard/js/`.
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
| Unit/integration + handoff contract tests | 1573 passed + 1 xfail (giới hạn đã ghi) trên `main` cloud (2026-12-22; G22 do mu Java hai vong; G22: Java sau JV-1, mã khóa cho JV-2; G22 Java truoc do mu; G21 tai lieu; G21 JS; bao cao va slide trong tam thiet ke va ky thuat; G20 vong mu 12 59 tren 70; G19 vong mu 11 48 tren 83; G19; G18; G18; G18; do lai 9569 capture cu 2274 tren 2305; do mu chin vong tren PCAP moi, 26 tren 27 o ban ma cuoi; loc bao nham PCAP; phân nhóm khai thác được, đo mù sáu vòng; đo hộp đen 10 vòng 1163 trên 1226, bộ H 57 trên 64, KN039, tệp nén, ghép mảnh IPv6; ba vòng đo mù với Wireshark, đọc TLS trong RDP-UDP2; G14 PCAP lạ chấm bằng nDPI, Suricata, Zeek; G13 secret đi vào và đi ra kho bí mật, sửa rồi kiểm tra lại với TLS; G12 ứng dụng thật thứ hai Barbican + Vault, KN037 khóa trong URL; G10 đo lại báo nhầm trên bộ G; G11 trọn luồng trên SnapPass, C06 đạt với telemetry thật; G10 recall và báo nhầm trên mã lạ; G9 dự án chưa từng thấy; G9 dự án chưa từng thấy; luồng đánh giá phát hành 10 bước; bao cao va slide; LLM + Python analyzer 2; Java JCA + CamBench; E4-E5 retrieval, temporal; E8 prompt injection; D1/E1 KN026–KN030; CI 95% Wilson/bootstrap + baseline Bandit E2; tuple unpacking + constructor→thuộc tính; analyzer kế thừa/thuộc tính/dispatch/dict/encoding + AEAD PyNaCl/pycryptodome/Fernet/nacl.bindings, benchmark 9 thư viện 543 file 0 FP, lỗi chèn 6/7, mutation trong phạm vi 8/15; CLI e2e 10 test, cli.py 76%; ma trận traceability theo mã đề SR-01–08/CR-01–07; checkpoint ML-DSA-87; key lifecycle KL; Hypothesis; analyzer interprocedural/cross-file/hazmat; repo benchmark); bản local R4–R5 báo 175 nhưng chưa có trên `main` | verified (main) |
| Ruff | `src`, `tests`, `scripts`, `lab` passed | verified |
| Source corpus evaluator | 60 cases; TP=46, FP=0, FN=0, TN=19; macro-F1 1.0, case MCC 1.0 | verified on controlled corpus only |
| Capture corpus — lab tổng (dev+heldout) | 52 cases; macro-F1 1.0, case MCC 1.0 | verified on controlled lab only |
| Capture corpus — lab development | 26 cases; TP=20, FP=0, FN=0, TN=8 | verified on controlled lab only |
| Capture corpus — lab heldout (seed khác) | 26 cases; TP=20, FP=0, FN=0, TN=8 | verified on controlled lab only; chưa blind |
| Capture corpus — public Wireshark regression | 18 cases; TP=8, FP=0, FN=0, TN=13 | partially verified: nhãn chờ review độc lập |
| Capture corpus — public-unseen (PCAP lạ) | 23 cases; TP=19, FP=0, FN=0, TN=9 | partially verified: nhãn post-hoc, không blind |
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
