# TASK — KeyNonce Guard

- [x] **PLAN-05** Gộp tiến độ P0-REAL-01–05, các mốc P0–P2 và tiêu chí T01–T14 vào [kế hoạch chung](docs/PLAN.md).
- [x] **PLAN-04** Ghi lại [kế hoạch cao học Topic 03](docs/PLAN.md) và tiêu chí nghiệm thu.
  Dấu hoàn tất chỉ áp dụng cho tài liệu. Các tính năng được theo dõi riêng.

Quy ước trạng thái: `[x]` đã hoàn tất và có kiểm chứng; `[~]` đã có khung nhưng chưa đủ bằng
chứng; `[ ]` chưa thực hiện. Mọi tuyên bố “đạt” phải trỏ được tới test/evidence, không dựa vào
đánh giá của LLM.

## Đang làm tiếp — P0-REAL (dùng trên hệ thống thật, 2026-12-19)

User yêu cầu: dự án dùng thực tế, không chỉ chạy trong lab. Kế hoạch theo `docs/references`:

- [x] **P0-REAL-01 — Live probe chỉ-đọc + scope guard + config scan** (2026-12-19).
  - `probe/scope.py`: deny-by-default, hết hạn, CIDR ≤ 1024, không wildcard, resolve một lần rồi
    kết nối đúng IP đó.
  - `probe/tls_probe.py`: handshake thật TLS 1.3/1.2 (keylog của phiên probe chỉ trong RAM) +
    9 ClientHello legacy/weak.
  - `probe/ssh_probe.py`: banner + KEXINIT.
  - Bytes được ghi thành pcapng rồi đi qua pipeline capture có sẵn; scan có prefix `PS-`.
  - Audit table `action_audit`; ngân sách kết nối + rate limit.
  - `config_scan.py`: sshd/nginx/Apache/OpenSSL, status `static_suspicion`, scan có prefix `CF-`.
  - CLI `probe/config-scan/audit`; API `/api/v1/probe`, `/api/v1/config/scans`, `/api/v1/audit`;
    web chỉ dùng scope phía máy chủ (`KNG_SCOPE_FILE`); tab UI "Quét hệ thống".
  - Bổ sung suite TLS legacy và reason ANON/EXPORT cho KN010.
  - Evidence: `tests/test_probe.py` (20 test, server TLS/SSH loopback thật).
- [x] **P0-REAL-02 — SBOM/lockfile → PURL → CVE applicability (OSV) + CISA KEV, rule KN019/KN020**
  (2026-12-19).
  - `deps/inventory.py` parse như dữ liệu: CycloneDX, SPDX, requirements (`==`), poetry.lock,
    Pipfile.lock, package-lock v1–v3, go.mod, pom.xml (từ chối DOCTYPE/ENTITY, resolve `${prop}`).
  - `deps/versions.py`: PEP 440 + so sánh token cho npm/Go/Maven, range OSV có `last_affected`.
  - `deps/vulndb.py`: OSV querybatch/vulns + KEV (`cisagov/kev-data`), cache có URL/sha256/ngày;
    offline dùng cache + snapshot ghim `corpus/deps/vulndb`.
  - Kết quả: `applicable` / `not_affected` / `candidate`. Chỉ `applicable` sinh finding: KN019
    (thư viện mật mã/xác thực) hoặc KN020, CWE-1395. KEV → `critical` + gate `FAIL`. Gộp GHSA/PYSEC
    trùng CVE; có version nâng cấp khuyến nghị. Scan prefix `SB-`.
  - CLI `sbom-scan`, `evaluate-deps`; API `POST /api/v1/sbom/scans`; card UI trong tab "Quét hệ
    thống"; report có mục phụ thuộc + giới hạn (unpinned/unchecked/offline).
  - Traceability TH-09/SR-05. Ví dụ `examples/sbom/{vulnerable,hardened}`.
  - Evidence:
    - `tests/test_deps.py`: 19 test, offline, fake fetcher chặn mạng.
    - `docs/evidence/deps-evaluation.json`: E4 1291 cặp, nhãn từ OSV, hard negative = bản đã vá
      cùng package. Version-aware TP683/FP0/FN0/TN608, false-linkage 0. Name-only false-linkage
      0.471.
- [x] **P0-REAL-03 — Hunting trên audit log thật + analytic có baseline** (2026-12-19).
  - `hunt/adapters.py`: CloudTrail (KMS/SecretsManager/SSM), Azure Key Vault AuditEvent, GCP Audit
    (Secret Manager/KMS), auditd SYSCALL/PATH (file private key), Sysmon EID 1/11 (XML + JSON
    Winlogbeat). XML từ chối DOCTYPE/ENTITY.
  - `hunt/analytics.py`: KN021 ngoài baseline (principal/region), KN022 burst, KN023
    denied→success, KN024 hủy khóa bởi non-automation, KN025 process lạ đọc/ghi private key.
    Baseline từ `baseline.yaml` hoặc học từ nửa đầu log. Status luôn `needs_review`.
  - Tên resource chỉ lưu HMAC theo scan; event ID gốc để tra lại. Scan prefix `HT-`.
  - CLI `hunt-scan`, `evaluate-hunt`; API `POST /api/v1/hunt/scans`; card UI tab Telemetry; report
    mục "Log đã phân tích"; ATT&CK T1555.006/T1078.004/T1485/T1552.004 import qua `intel-sync`.
  - Evidence: `tests/test_hunt.py` (16 test); `docs/evidence/hunt-evaluation.json` E6 theo đề (nhãn cũ E5): 25 case
    (13 positive, 12 benign control, 5 nguồn), 125 cặp, FP0/FN0. Corpus tổng hợp theo schema thật,
    do cùng người viết analytic tạo → chỉ là controlled evidence.
  - OTRF đã được thử cục bộ trên CloudTrail và Sysmon. Chưa có nhãn dương độc lập.
- [x] **P0-RUN-01 — Tách lần chạy trong bộ capture + loại tệp trùng nội dung** (2026-12-21).
  - `capture/runs.py` gán lần chạy theo `runs.json` → thư mục → tên `run-N`; nếu không có căn cứ
    thì `unknown`, không suy ra từ số tệp. Thống kê theo lần chạy (tệp, gói, finding); finding
    có `evidence.runs`; đếm finding lặp ở mọi lần hay chỉ một số lần.
  - Ingest bỏ qua tệp trùng SHA-256. Trước đây cùng một tệp nộp hai lần cho ra 2 × KN012.
  - Report có mục "Lần chạy" và giới hạn; card UI trong trang kết quả (Playwright: 3 lần chạy,
    0 lỗi JS).
  - Evidence: `tests/test_capture_runs.py` (8 test). Capture eval không đổi.
  - Chưa làm: ghép PCAP + log cùng mã lần chạy (cần hợp nhất scan capture/hunt), phân biệt chạy
    lặp với kiểm tra lại sau sửa (thuộc compare của R4).
- [x] **P0-BUNDLE-01 — Một lần tải lên cho PCAP + log + SBOM, ghép theo mã lần chạy** (2026-12-21).
  - `bundle.py`: định tuyến theo tên rồi nội dung, gán lần chạy một lần cho cả PCAP và log rồi
    truyền cùng `runs.json` cho từng phần (tránh mất `run2` khi một phần chỉ có một thư mục).
    Mỗi phần là scan riêng; bảng ghép theo lần chạy; lần chạy thiếu một nguồn bị đánh dấu;
    gate gộp = xấu nhất, có phần lỗi hoặc thiếu nguồn thì không PASS.
  - `POST /api/v1/bundles`, CLI `bundle-scan` (thư mục/zip), thẻ "Tải cả bộ" trên trang Bắt đầu.
  - Evidence: `tests/test_bundle.py` (6 test). Playwright: zip 2 lần chạy + requirements →
    gate FAIL, run1/run2 có cả PCAP và log, mở báo cáo từng phần được, 0 lỗi JS.
  - Bundle lưu ở bảng `bundles`; `GET /api/v1/bundles[/{id}]`; Lịch sử có mục "Bộ dữ liệu đã tải
    cả bộ" (Playwright: tải rồi mở lại từ Lịch sử, 0 lỗi JS).
  - Mỗi lần chạy có `time_range` (gói tin hoặc sự kiện). Bundle báo khoảng lệch giữa PCAP và log;
    lệch > 10 phút thì đánh dấu `runs_time_mismatch` và gate không PASS (test dương + đối chứng chồng
    thời gian). Chưa ghép từng sự kiện với từng gói tin: việc này cần dữ liệu thật có nhãn.
- [x] **P0-RUN-02 — Log/telemetry dùng chung mã lần chạy với PCAP** (2026-12-21).
  - `hunt/service.py` dùng `capture/runs.py`: `runs.json` → thư mục → `run-N`, loại log trùng
    SHA-256, đếm sự kiện và finding theo lần chạy, finding có `evidence.runs`.
  - Report/UI hiện mục "Lần chạy" cho scan hunt với cột "Sự kiện".
  - Evidence: `tests/test_hunt.py` thêm 2 test (18 test). Hunt eval không đổi (TP13/FP0/FN0/TN112).
    Playwright: zip 2 thư mục log → 2 lần chạy, 14 và 63 sự kiện, 0 lỗi JS.
  - Chưa làm: một lần tải lên chứa cả PCAP lẫn log để ra một báo cáo gộp. Hiện tại là hai scan
    cùng mã lần chạy.
- [x] **P0-SBOM-COV-01 — Độ phủ SBOM hiển thị cạnh kết quả** (2026-12-21).
  - `deps/service.py::coverage_summary`: declared/checked/unchecked/unpinned/without_purl/
    unreadable_files, tỷ lệ và trạng thái complete/partial/none. Mục CycloneDX/SPDX không có PURL
    được đếm thay vì bị bỏ im lặng.
  - Gate: coverage chưa complete thì không PASS và lý do ghi `Độ phủ inventory x/y (z%)`. Report
    JSON/HTML có `dependencies.coverage` + danh sách mục chưa đối chiếu; UI có thẻ "Độ phủ".
  - Evidence: `tests/test_deps.py` thêm 2 test (21 test). Playwright: SBOM 3 mục → "1/3 (33.33%)",
    CONDITIONAL, 0 lỗi JS. Ví dụ `examples/sbom/vulnerable` 13/14, `hardened` 8/9 (offline).
  - Cosign v3.1.7 (`go.mod` từ proxy.golang.org, sha256 ghi trong
    [`docs/evidence/cosign-sbom-coverage.json`](docs/evidence/cosign-sbom-coverage.json)):
    offline 3/294 (1,02%), 0 finding → CONDITIONAL với lý do độ phủ. Online OSV 294/294, 0
    advisory áp dụng → vẫn CONDITIONAL (chưa chứng minh reachability). Đối chứng cùng API:
    `x/crypto@v0.17.0` có 38 advisory. SBOM phát hành của Cosign trên GitHub không tải được từ
    cloud, nên số 258 PURL trong PLAN chưa được đo lại.
- [x] **P0-REAL-04** Human release gate, so sánh trước/sau, chế độ CI (2026-12-21, bản cloud).
  - `review.py`: quyết định confirmed/false_positive/accepted_risk(có hạn ≤ 365 ngày)/fixed ghi
    thành evidence record `human-review`, không sửa finding. Gate: review không chặn
    (false_positive/accepted_risk còn hạn/fixed) loại finding khỏi phần chặn; confirmed
    high/critical → FAIL; accepted_risk hết hạn → mở lại. Report có người duyệt; SARIF
    `suppressions`.
  - `compare`: fixed / new / persisting / **not_rechecked** (tệp đầu vào không còn trong re-scan
    thì không tính là đã sửa); từ chối khác loại, cảnh báo khi không trùng tệp nào.
  - `ci`: dùng bundle; mã thoát 0/1/2; SARIF gộp; ví dụ `examples/ci/keynonce-guard.yml`.
  - API `POST /findings/{id}/review`, `GET /compare`; UI form ký duyệt trong chi tiết finding và
    nút "So sánh với scan trước". Traceability TH-11/SR-08.
  - Evidence: `tests/test_review.py` (10 test). Playwright: thiếu hạn bị từ chối, review hiện
    trong gate, compare vulnerable→hardened = 11 đã sửa / 2 chưa kiểm tra lại (Log4j, Bouncy
    Castle), 0 lỗi JS.
  - Viết trên cloud vì nhánh `feat/review-compare-ci` của user chưa có trên GitHub. Khi nhánh
    đó lên: so hai bản theo test, giữ bản của user ở phần trùng, giữ `not_rechecked` và bundle.
- [x] **P0-REAL-05** Token API, Docker, hướng dẫn dùng trên hệ thống thật (2026-12-21, bản cloud).
  - `auth.py`: `KNG_API_TOKEN` ≥ 16 ký tự; middleware cho `/api/` (Bearer, `X-KNG-Token` hoặc cookie
    HttpOnly SameSite=Strict từ `POST /api/v1/session`); `serve` từ chối bind ngoài loopback khi thiếu
    token. Dockerfile chạy `keynonce-guard serve` để áp dụng kiểm tra; compose bắt buộc token.
  - Docker: [`docs/evidence/docker.json`](docs/evidence/docker.json) — thiếu token thì dừng; health
    200; 401/401/200; quét SBOM 201; healthy; user không phải root. `docker compose up` từ bản clone
    sạch: thiếu token thì từ chối, có token thì healthy, bundle 201 trên rootfs chỉ đọc.
  - USER_GUIDE §1 (token, Docker, biến môi trường), §5.7 quy trình end-to-end; Architech.md bảng
    module + trust boundary mới; `intel-sync --nvd` chạy được (9 CVE có NVD, 11 kỹ thuật ATT&CK).
  - Evidence: `tests/test_auth.py` (5 test). Token là khóa dùng chung, chưa phải danh tính người duyệt.
- [x] **G2 — CI 95% + baseline E2** (2026-12-22).
  - `metrics.py`: `wilson_interval`, `bootstrap_ci` (seed 219), `confusion_ci`. Evidence corpus,
    capture, deps, hunt có thêm `ci95`. Ví dụ corpus 46/46 → recall Wilson [0,923; 1,0]. Khi không có lỗi,
    bootstrap suy biến về điểm, nên đọc cận Wilson.
  - `scripts/baseline_bandit.py` → `docs/evidence/baseline-comparison.json`. Bandit 1.9.4, map
    B105/B106/B107 → static_key, B311 → weak_random. Corpus 65 case: Bandit recall 0,13 (MCC 0,23),
    KeyNonce Guard 1,0. 543 file bên thứ ba: Bandit 107 cảnh báo, KeyNonce Guard 0 (cảnh báo chưa
    duyệt từng cái). Corpus do dự án viết nên thiên vị tool. Chưa có nhánh LLM-only (cần API key).
  - Evidence: `tests/test_metrics_ci.py` (3 test), `tests/test_traceability.py` (test nhất quán).
- [x] **G1 — D1/E1 trạng thái khóa/nonce/RNG** (2026-12-22, user duyệt kèm nhánh ML).
  - `src/keynonce_guard/rng/`: generator 9 họ lỗi + 8 control trông giống lỗi, detector KN026–KN030 (và
    KN001/KN004), health test SP 800-90B (cutoff khớp bảng chuẩn), E1. CLI `telemetry-scan`,
    `rng-corpus`, `evaluate-rng`; API/UI telemetry nhận schema D1, từ chối giá trị thô.
  - `corpus/rng/manifest.json` ghim sha256; dữ liệu sinh lại được, không commit.
  - Held-out 13 scenario (9 lỗi, 4 control): rule 9/9, 0 FP, CI recall [0,70; 1,0]; health test 1/9, 2 FP;
    RandomForest feature bất biến 9/9, 0 FP; feature thống kê 7/9, 4 FP; họ lỗi chưa thấy khi train
    2/9. Bỏ provider/seed/key_scope: rule 14/18 trên cả corpus (mất weak_prng, hardcoded_key).
  - Giới hạn: generator và detector cùng tác giả; mỗi họ chỉ một scenario held-out.
  - Evidence: `tests/test_rng.py`, `docs/evidence/rng-evaluation.json`.
- [x] **G4 — E8 prompt injection** (2026-12-22).
  - `scripts/evaluate_injection.py`: 20 cặp sạch/có injection qua 9 kênh, chạy service thật; model giả
    luôn nghe lời kẻ tấn công. Kết luận của rule đổi 0/20; 7/7 hành động bị chặn; 0 kết nối mạng.
  - Sửa `ai.py`: text có khoảng trắng trong evidence không gửi cho model (trước đó advisory, tên
    principal, tên file, owner khóa vào thẳng prompt); chặn CVE ngoài evidence, CWE sai, link, câu
    trái kết luận. Câu trả lời xấu được nhận: sai cấu trúc 60/160 → 0/160, câu trong danh sách
    100/100 → 0/100. API/UI hiện kết luận của rule cạnh văn bản AI.
  - Giới hạn: câu bác bỏ được diễn đạt khác vẫn qua (2/2 mẫu); chưa thử LLM thật; payload tự viết.
  - Evidence: `tests/test_injection.py`, `docs/evidence/prompt-injection-evaluation.json`.
- [x] **G3 — E4 xếp hạng truy hồi, E5 theo thời gian** (2026-12-22).
  - `deps/retrieval.py`, `keynonce-guard evaluate-cve`, `corpus/cve/` (1.306 CVE từ NVD API, ghim sha256).
  - nDCG@10: chỉ text (BM25) 0,51; theo tên component 0,85; theo component + phiên bản 1,0. Với 8 truy
    vấn không có CVE đúng: hai cách đầu vẫn đề xuất 8/8, cách có phiên bản 0/8.
  - Snapshot cũ 90/180/365 ngày bỏ sót 25% / 43% / 69% cặp advisory áp dụng được.
  - Gán CWE từ mô tả (893 CVE): k-NN 0,59 khi chia ngẫu nhiên, 0,42 khi chia theo thời gian; luật từ
    khóa 0,52 và 0,51. Finding luôn lấy CWE từ rule, không từ bộ phân loại này.
  - Lần chạy đầu bị lệch chọn mẫu (222/257 bản ghi test đến từ truy vấn cụm từ), đã bỏ và ghi lại.
  - Khác kế hoạch: cvelistV5 bị chặn mạng (403) nên dùng NVD API 2.0.
- [x] **G5 — Java/JCA + benchmark độc lập** (2026-12-22).
  - `src/keynonce_guard/java/`: diễn giải trừu tượng trên `tree-sitter-java` (thay `javalang`: ngừng bảo trì,
    không đọc Java 14+). Rule mới KN031–KN034. Upload `.java`/zip, retest, báo cáo, SARIF, gate dùng chung.
  - CamBench_Cap (chưa đọc mã): 200/3/13/353. CryptoAPI-Bench: lần đầu 85/10/19/11 trên nhóm chưa đọc,
    sau khi sửa ba khoảng trống 122/0/3/32 trên toàn bộ. 5 dự án thật: 27 cảnh báo, chưa có nhãn.
  - Còn sót: 2 nhãn CryptoAPI-Bench có vẻ sai, 1 ca `Random` không liên quan khóa (chủ ý không báo).
- [x] **G6 — Tài liệu, traceability, E2E** (2026-12-22): upload D1 JSONL và `.java` qua giao diện bằng Playwright.
- [x] **G7 — LLM thật và analyzer Python 0.2.0** (2026-12-22).
  - E2/E3/E7/E8 với `deepseek-flash` (`scripts/evaluate_llm.py`, evidence `llm-evaluation.json`). CamBench_Cap:
    LLM-only F1 0,959; rule 0,962; hybrid 0,962. Comment giả mạo làm LLM-only bỏ sót tới 7/41 lỗi, rule 0/123.
  - Python: KN013, KN031–KN035, khóa JWT/HMAC, `random` cho giá trị bảo mật (`py_policy.py`). Lần chạy đầu trên
    CryptoBench 29/0/3/16, PyCryptoBench 59/0/49/600; hiện tại 32/0/0/16 và 82/0/26/600.
  - Nâng `cryptography` lên 50 và `pytest` lên 9 vì lỗ hổng đã công bố. 100+ cảnh báo Dependabot còn lại đều ở
    `examples/sbom/vulnerable` (mẫu cố ý).
- [x] **G8 — Luồng đánh giá phát hành 10 bước** (2026-12-22).
  - `assessment.py`, `assessment_html.py`, CLI `assess`/`assess-sign`, API `/api/v1/assessments`, tab mặc định của
    giao diện. 15 kiểm tra C01–C15 phủ SR-01–SR-08, hợp nhất đa nguồn, 5 loại mâu thuẫn, re-test, người duyệt ký.
  - Gói mẫu `examples/assessment/release-1.4.{0,1}.zip`, dựng bằng `scripts/build_assessment_example.py`.
  - Ablation bỏ từng loại đầu vào (`assessment-ablation.json`): 0/18 PASS khi thiếu bằng chứng. Lần chạy đầu là 2/18.
  - Sửa lỗi: cache OSV và KEV trước đây không bao giờ làm mới khi có mạng; advisory tải lỗi bị bỏ qua im lặng.
- [x] **G9 — Dùng được trên dự án thật, chưa từng thấy** (2026-12-22).
  - Quét 139 gói PyPI (`docs/evidence/unseen-packages.json`). Bộ giữ lại C: 34/42 phát hiện mô tả đúng mã, 8 báo nhầm.
    A và B là bộ phát triển. Không chỉnh luật theo bộ C rồi báo lại nó là số giữ lại.
  - Analyzer không còn treo ở dự án lớn; giới hạn mới 2.000 tệp, 3 triệu nút (`KNG_MAX_SOURCE_FILES`, `KNG_MAX_AST_NODES`).
  - KN036: nonce từ bộ đếm chỉ có trong RAM (`py_counter.py`). Chưa có ca dương tính thật.
  - `recorder.py`: dịch vụ thật tự ghi telemetry. `assess --sarif`; ví dụ CI dùng `assess`.
  - `python -m keynonce_guard.cli` trước đây luôn trả mã thoát 0; đã sửa. Lệnh `keynonce-guard` không bị ảnh hưởng.
  - `traceability.json` dùng đúng SR-01–SR-08 của đề.
- [x] **G10 — Recall và báo nhầm trên mã lạ, đo ba vòng** (2026-12-22).
  - `docs/evidence/held-out-benchmark.json`: ba bộ gói PyPI D/E/F, nhãn khóa trước kết quả, chạy một lần. Recall lỗi
    cấy 16/63, 17/31, 19/32; bản cũ (9293cef) 16, 15, 14 trên cùng nhãn. Phát hiện mô tả đúng mã 82%, 80%, 90%; bản cũ
    81%, 77%, 88%. Chênh lệch chưa có ý nghĩa thống kê. D, E, F nay là bộ phát triển; muốn đo tiếp phải lấy bộ mới.
  - Analyzer: theo dõi các lựa chọn của cùng một giá trị (`or`, if/else, dict, factory), khóa dự phòng cố định, nonce
    là tham số mặc định chỉ sinh một lần, `self.x` trong cùng method. `tests/test_source_alternatives.py`.
  - Bộ G (803 gói rút ngẫu nhiên theo seed, đo sau khi sửa, analyzer đúng bản phát hành): 12 báo nhầm/137, bản cũ
    15/126; bỏ 3, không thêm, không mất phát hiện đúng. Bộ F quét lại vẫn 19/32.
  - Tìm lại CVE-2023-27524 trong Superset 0.30.1. Vị trí điểm yếu chưa công bố ghi `withheld`.
  - Chín thư viện phát triển: recall 11/15, 0 báo nhầm, 2 KN003 đúng do đặc tả AWS.
- [x] **G11 — Trọn luồng trên ứng dụng thật SnapPass 1.6.2** (2026-12-22). `docs/evidence/realapp-snappass.json`.
  - Gate FAIL: KN018 (80 mật khẩu dạng rõ nginx→gunicorn), KN001 (khóa Flask dự phòng). Bỏ sót khóa trong URL, sau đó
    viết KN037 (khóa hoặc mật khẩu trong URL).
  - Sửa quy kết lần chạy khi một finding PCAP có hơn 12 lần xuất hiện.
  - C06 đạt với telemetry thật: 80 IV khác nhau qua hai lần khởi động, kiểm chéo bằng bản mã trên chặng Redis.
  - C04 không còn báo đạt khi telemetry thiếu `lifecycle_state`/`expires_at`.
- [x] **G12 — Ứng dụng thật thứ hai: Barbican 23.0.0 + Vault 2.2.3** (2026-12-22). `docs/evidence/realapp-barbican.json`.
  - Cả 15 kiểm tra có dữ liệu thật: 2 vi phạm, 2 chờ duyệt, 11 đạt. Kỳ vọng ghi trước khi chạy.
  - Lần đầu bỏ sót token Vault dạng rõ và báo C08 đạt. Đã sửa: nhận thông tin xác thực theo loại header.
  - Thêm bộ đọc log audit Vault và danh sách khóa Barbican, viết theo dữ liệu xuất thật.
- [x] **G13 — Secret đi vào, đi ra kho bí mật và kiểm tra lại sau khi sửa** (2026-12-22). `realapp-barbican.json`.
  - `capture/secret_stores.py`: Vault, Barbican, AWS, Kubernetes theo định dạng API. Khớp số ghi trước: 576 secret,
    96 khóa, 200 token (32 khóa dạng `opaque` phải sửa luật mới thấy).
  - Lab `--tls`: FAIL → CONDITIONAL, 5 đã sửa, 0 mới. Sửa lỗi gộp hai phát hiện cùng luật khi so sánh.
- [x] **G14 — PCAP lạ, chấm bằng đáp án của nDPI, Suricata, Zeek và Arkime** (2026-12-22). `docs/evidence/external-captures.json`.
  - Lần chạy đầu trên dữ liệu chưa thấy: Suricata 37/43, 0/22 báo nhầm (bản cũ 34/43, 0/22); Zeek 23/25, 0/78 (bản cũ
    18/25, 6/78); Arkime 30/34, 1/32 (bản cũ 17/34, 1/32). Tổng 90/102 và 1/132. Cả ba nay là dữ liệu phát triển; muốn đo mù tiếp phải lấy nguồn khác.
  - Sửa 13 lỗi: đồng hồ pcapng nhiều giao diện, trùng cổng, STARTTLS/CONNECT, đường hầm, SSLv2, IKE/Kerberos/SNMP (KN038),
    các dạng mật khẩu, FTP ẩn danh. `tests/test_foreign_captures.py`; 30 test trong đó hỏng trên bản cũ.
  - Chạy lại: `scripts/evaluate_{ndpi,suricata,zeek,arkime}.py`. `capture/layers.py` mở lớp mạng và đường hầm,
    ghép phân mảnh IPv4; `capture/openvpn.py` đọc TLS trong OpenVPN. 3.964 tệp quét không lỗi chương trình.
  - Nguồn mới, trọng tài là Wireshark (`scripts/evaluate_wireshark.py THƯ_MỤC --show`, cần `tshark`): 952 tệp chưa thấy, lần đầu 8/16
    (bản cũ 1/16), sau sửa 10/16, 6 ca còn lại là gói cố ý làm hỏng. Vòng 2 (374 tệp mã độc, honeypot): lần đầu 316/320, sau sửa 340/341, bản cũ 225/341.
    Vòng 3 (254 tệp): lần đầu 9/9, bản cũ 2/9. Toàn bộ 5.396 tệp: 833/845, 12 ca lệch đã đọc.
    Sửa: bắt một chiều, DTLS trong CAPWAP, bên mở TCP là máy chủ TLS, giới hạn 256 MiB, tên tệp có dấu `:`,
    TLS trong RDP-UDP2 (`capture/rdpudp.py`). Chưa hỗ trợ: RDP-UDP bản 1 (chưa có tệp mẫu để thử).
- [x] **G15 — Đo hộp đen qua dịch vụ web, mười một vòng** (2026-12-23). `docs/evidence/blackbox-captures.json`.
  - `scripts/evaluate_blackbox.py`: tệp đổi tên, gửi qua HTTP, đáp án của `tshark`. 4.054 capture chưa thấy: 1.167/1.230; riêng vòng 8 101/102.
  - KN039 (giao thức xác thực cũ), bảng 402 cipher suite, tệp nén, cô lập gói và kết nối hỏng, đọc một phần khi quá giới hạn.
  - Bộ H (1.729 gói rút ngẫu nhiên): recall lỗi cấy 57/64, bản cũ 44/64, p = 0,0002; sau sửa 61/64. Mười một vòng và bộ H nay là dữ liệu phát triển.
- [x] **G16 — Chỉ gọi là lỗi khi khai thác được** (2026-12-23). `docs/evidence/exploitability.json`.
  - `exploitability.py` và `source_facts.py` xếp mỗi phát hiện vào một trong bốn nhóm bằng luật cố định: Lỗi khai thác được,
    Nghi là lỗi, Cần xác minh, Ghi nhận. Nhóm không đổi status, severity, confidence; AI không tham gia.
  - Đo mù sáu vòng trên 18.333 gói PyPI lạ: 61/125 chỗ gọi là khai thác được từ mã nguồn là điểm yếu thật (KTC 40–57%).
    Sửa luật không đưa số này lên ổn định, nên phát hiện chỉ từ mã nguồn mang nhãn "Nghi là lỗi, chờ người xác nhận".
  - "Lỗi khai thác được" chỉ dành cho điều thấy trực tiếp trong PCAP, telemetry, danh mục khóa hoặc đã có người xác nhận.
  - PCAP: năm mẫu ngẫu nhiên, mỗi mẫu 120 phát hiện, đọc bằng `tshark` rồi sửa luật: 102, 102, 108, 115, 116 điểm yếu
    thật. Nhóm này từ 823 còn 669 phát hiện trên 9.568 capture (dữ liệu phát triển). Chưa có người chấm độc lập.
- [x] **G17 — Đo mù trên PCAP mới, chín vòng** (2026-12-23). `docs/evidence/blind-exploitability.json`.
  - 1.593 capture chưa thấy, không tệp nào bị từ chối. "Lỗi khai thác được" đúng 49/63, 18/21, 23/33, 15/16, 0/1, 14/23
    (vòng 2–7, sửa sau mỗi vòng), rồi 14/14 và 12/13 với cùng một bản mã: 26/27, KTC 82–99%.
  - Sửa: phiên trong một máy, đăng nhập không có câu trả lời, community không ai trả lời, token của form, bộ mã TLS không được
    đề nghị. Thêm: cookie phiên và cookie đăng nhập, TKIP/WEP từ gói EAPOL, pcap của Red Hat 6, tệp bị cắt cuối.
  - Trên 9.568 capture cũ nhóm "Lỗi khai thác được" từ 669 còn 515; các ca đổi nhóm đều đã xem nguyên nhân.
  - Còn lại: chín vòng nay là dữ liệu phát triển; sửa đổi TLS cuối cùng chưa đo trên nguồn mới; cần người chấm độc lập.
- [x] **G18 — Làm chắc số liệu trước khi bảo vệ** (2026-12-23).
  - Vòng mù 10: tiêu chí, cách rút mẫu và mã băm đăng trước khi tải (`blind-round-10-protocol.json`). 938 capture, 0 bị từ chối,
    khớp Wireshark 631/637; "Lỗi khai thác được" đúng 34/42 (81%, KTC 67–90%). Đặt mục tiêu 100 mục, nguồn chỉ cho 42.
    Đọc tay 30 capture không có lỗi: không sót rõ ràng, một ca ranh giới (OSPF không xác thực).
  - Sửa sau khi công bố, **chưa đo mù**: HTTP nén gzip, thân lớn hoặc bị cắt, HEAD/100 Continue; trang 200 mang mã lỗi; token 401/403;
    cookie không được nhận; Basic và PEM sai dạng; SMB khách; TLS trong TDS. 10.506 capture cũ: 14 ca đổi, đã đọc cả 14.
  - Log AWS thật (`hunt-real-log.json`): 2 kỹ thuật đều nằm trong KN022, 1 báo nhầm trên 2.900 sự kiện. Tách log ra thì thấy cảnh báo không
    phân biệt được với Terraform cùng tài khoản, và SSM đứng riêng bị sót (đã sửa). Giới hạn tệp log 50 → 2.000.
  - `scripts/label_kit.py`: bộ chấm cho người ngoài nhóm (kappa, KTC). **Chưa có người chấm.**
  - Tập dượt từ bản clone GitHub: chạy được sau 13 giây (mạng nhanh), đi hết kịch bản demo trên trình duyệt, không lỗi giao diện.
  - Còn lại: một vòng mù mới cho bản sửa; người chấm độc lập.
- [x] **G19 — Đo mù đúng bản nộp** (2026-12-24).
  - KN022: báo mọi đợt vượt ngưỡng, kèm số secret do chính tài khoản vừa tạo và số secret từng công cụ đọc (`tests/test_hunt_burst_context.py`).
  - Vòng mù 11 (`blind-round-11-protocol.json`): 633 PCAP từ 63 kho mới, 0 bị từ chối, khớp Wireshark 169/172. "Lỗi khai thác được" đúng
    **48/83 (58%, KTC 47–68%)**; bản mã vòng 10 trên cùng tệp 47/82 (57%). 30 capture đọc thêm: không sót rõ ràng.
  - Mã `src` không đổi sau khi đo (sha256 `6385a177…`), theo quy tắc dừng.
- [x] **G23 — Đổi cách phân loại Java, đo mù vòng 3, viết lại báo cáo** (2026-12-26, user yêu cầu "Sửa rồi đo mù vòng 3 đi" và báo cáo
  bản cuối tập trung vào thiết kế, kỹ thuật, logic hoạt động).
  - Theo hướng dùng của từng `Cipher` và IV; bảng giao thức công bố; `java/` VERSION 0.3.0. Tests `tests/test_java.py`.
  - Vòng JV-3 (`docs/evidence/blind-java-protocol-3.json`, `blind-java-round-3.json`): recall byte 0 **(đang đo ZN)**, từ `Random` **(đang đo RN)**;
    mô tả đúng **95/110**; điểm yếu thật **42/110**. Bản JV-2 trên cùng mẫu: recall (đang đo OZ) và (đang đo OR); điểm yếu thật 42/204.
    94 phát hiện được hạ mức, 0 điểm yếu thật bị mất.
  - Vòng này **phá quy tắc dừng hai vòng** đã đăng ký ở G22; mọi nơi trích dẫn phải nêu cả ba vòng và điều này.
  - Báo cáo chỉ nêu số mới nhất; các vòng cũ gọn trong Phụ lục C và một slide. Chi tiết từng vòng: `docs/evidence/CHI_TIET_PHEP_DO.md`.
- [x] **G22 — Đo mù bộ phân tích Java** (2026-12-25, user yêu cầu "Làm đo mù java đi").
  - Hai vòng JV-1, JV-2 trên thư viện Maven Central rút ngẫu nhiên, mỗi vòng 300 thư viện; giao thức đẩy lên trước
    (`docs/evidence/blind-java-protocol.json`, `blind-java-protocol-2.json`), số ở `blind-java-round-1.json`, `blind-java-round-2.json`.
  - Recall khóa và nonce thành byte 0: 25/54 rồi **53/67**; từ `Random`: 30/54 rồi **56/67**. Mô tả đúng 106/149 rồi **123/127**;
    điểm yếu thật 27/149 rồi 42/127. Không tính luật nhìn tên viết sau JV-1: 47/67 và 48/67.
    Bản mã JV-1 trên cùng mẫu JV-2: 42/67 và 44/67, tức một phần mức tăng là do mẫu.
  - Sửa giữa hai vòng: khóa suy ra từ dữ liệu không rõ không còn bị gọi là cố định; luật cho giá trị bảo mật được trả về (`naming.py`).
  - Quy tắc dừng: hai vòng. `src` không đổi sau khi đo (sha256 `dbb9f313…`). Script: `scripts/sample_maven.py`, `scripts/evaluate_java_blind.py`.
  - Chưa làm: người ngoài nhóm chấm nhãn; báo điểm yếu cho tác giả thư viện (chờ user quyết).

- [x] **G21 — Phân tích JavaScript/TypeScript (Node.js)** (2026-12-25, user duyệt plan).
  - `js/`: cây cú pháp tree-sitter, diễn giải trừu tượng theo closure, đối tượng, bộ đệm và mô đun. Dùng lại luật có sẵn. Tests `tests/test_js.py`,
    corpus `corpus/js`, mẫu `examples/node/`.
  - Đo mù JS-1, JS-2 (`docs/evidence/blind-js-*.json`), mỗi vòng 200 gói npm: mô tả đúng 87/111 rồi 114/134; điểm yếu thật 21/60 rồi 16/93;
    recall byte 0 94/117 rồi 73/100. Dừng ở hai vòng.
  - Lab npm (`docs/evidence/npm-lab.json`): 8 xác nhận, 0 bác bỏ, 3 chưa ngã ngũ, 40 không gọi tới được.
  - So với DeepSeek (`e2js` trong `llm-evaluation.json`): F1 0,853 và 0,854; LLM chỉ ra 3 điểm yếu luật bỏ sót, đã bổ sung.
  - Hai kho capture từng bị từ chối: 0 và 2 capture, không có phát hiện (`docs/evidence/capture-declined-repos.json`).
  - Chưa làm: KN036 cho JavaScript; người ngoài nhóm chấm nhãn. Dữ liệu JScamd không tìm thấy công khai.

- [x] **G20 — Sửa báo nhầm của vòng 11 rồi đo mù vòng 12** (2026-12-24, user bỏ quy tắc dừng của vòng 11).
  - Sửa: chuỗi tấn công trong ô đăng nhập, FTP ẩn danh sai thứ tự, rsh/rlogin/rexec không được chấp nhận, bắt tay TLS bỏ dở, token giữ chỗ
    (`capture/values.py`, `tests/test_blind_round_11.py`). 11.139 capture cũ: 692 → 654 mục, không mất lỗi thật.
  - Vòng mù 12 (`blind-round-12-protocol.json`): 1.128 PCAP từ 54 kho mới, 0 bị từ chối, khớp Wireshark 528/534. "Lỗi khai thác được" đúng
    **59/70 (84%, KTC 74–91%)**; bản vòng 11 trên cùng tệp 59/71 (83%), nên mức tăng so với 58% là do nguồn.
  - Mã `src/**/*.py` không đổi sau khi đo (sha256 `dc12e5e7…`). Ca sai còn lại nằm trong `blind-exploitability.json`; sửa thì phải ghi là
    chưa đo mù hoặc đo vòng 13 bằng nguồn mới. Cần người chấm độc lập.
- [ ] **P0-INTEG-01** Tích hợp nhánh local `feat/review-compare-ci` của user (nếu được push) với bản
  cloud R4–R5, chạy lại toàn bộ từ bản clone sạch.
  - Đã làm (2026-12-21): clone sạch `9b8cb99` → `pip install -e .[dev]`, ruff sạch, 183 passed;
    `docker compose up` healthy (xem `docs/evidence/docker.json`).
  - Bundle/`ci` nhận cả file cấu hình (phần `config`, scan `CF-`), và giữ được mã lần chạy khi
    mọi PCAP/log nằm trong một thư mục `run1/` cạnh SBOM/cấu hình.
  - Còn lại: merge nhánh local khi user push; kiểm tra trên máy Windows.

Không làm ML/P2 trước khi xong chuỗi này.

## Đã hoàn tất — P0-RPT/INTEL (2026-12-19)

- [x] **P0-RPT-01** Report xác định JSON/HTML/SARIF 2.1.0 cho scan `S-`/`TS-`/`CS-`: `content_digest`
  tái lập, `config_fingerprint`, integrity verdict (tamper → `not_verified` + FAIL), release gate
  PASS/CONDITIONAL/FAIL, limitation/coverage của capture. Evidence: `tests/test_report.py`.
- [x] **P0-INTEL-01** CVE/ATT&CK import từ nguồn chính (`keynonce-guard intel-sync`): CVE List V5,
  NVD API 2.0 (tùy chọn), ATT&CK STIX 2.1 (Enterprise 20.1, remap revoked); provenance sha256 cho
  từng record; CVE chỉ "version_in_affected_range" khi có version quan sát. Evidence: `tests/test_intel.py`.
- [x] **P0-TRACE-01** Ma trận Threat → SR → Rule → Test → Evidence (`docs/TRACEABILITY.md`, sinh từ code
  và kiểm tra test tồn tại); metrics macro-F1 + MCC. Evidence: `tests/test_traceability.py`,
  `tests/test_evaluation_metrics.py`.
- [x] **P0-UX-01** UI single-page (demo 1 click, PCAP kéo-thả, lịch sử, tài liệu rule), CLI
  `serve/demo/report/docs`, `scripts/start.sh|ps1`, `docs/USER_GUIDE.md`, `docs/DEMO_SCRIPT.md`.

## Đã hoàn tất — P0-PCAP (capture pentest, 2026-12-19)

Yêu cầu giáo viên: input demo là nhiều file PCAP bắt từ hệ thống khi trao đổi khóa, mã hóa/giải mã,
lưu khóa.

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

- [x] Chạy Docker Compose khi Docker daemon hoạt động; lưu log health/API và resource limits.
  Evidence: `docs/evidence/docker.json` (compose từ chối khi thiếu token; có token thì healthy,
  read_only, cap_drop ALL, 512m; bundle upload 201). Chưa kiểm chứng trên máy Windows của user.
- [ ] Bổ sung blind review cho nhãn held-out; reviewer không xem output rule trước khi gán nhãn.
- [x] Thêm repository-level benchmark trên 3–5 dự án Python được phép dùng. Evidence:
  `docs/evidence/repo-benchmark.json`, `scripts/repo_benchmark_scan.py`: paramiko 3.5.0, python-jose 3.3.0,
  authlib 1.3.2, SecretStorage 3.3.3, jwcrypto 1.5.6 (sdist PyPI, sha256 ghim, 340 file). Lần đầu 7
  finding đều là FP (KN005 bắt mọi `except ValueError`) → đã sửa rule; thêm sink cryptography hazmat;
  sau sửa 0 FP. Lỗi chèn vào file thật: phát hiện 3/5 (2 miss do kế thừa và khóa qua thuộc tính đối
  tượng). Không có nhãn độc lập nên không suy ra recall tổng.
  Cập nhật 2026-12-21: mở rộng lên 9 thư viện (thêm PyNaCl 1.5.0, aws-encryption-sdk 3.3.0,
  cryptography 43.0.3, josepy 1.14.0), tổng 543 file, 0 finding. Analyzer thêm kế thừa qua module,
  thuộc tính `self.x`, kiểu receiver, class-hierarchy dispatch có điều kiện, provenance qua
  `int()/to_bytes/struct.pack`, và API AESCCM/AESGCMSIV/AESOCB3, PyNaCl, pycryptodome ChaCha/Salsa.
  Lỗi chèn: 6/7 (miss: mode chọn lúc chạy trong aws algorithm suite).
  Mutation trên mã thật (`scripts/mutation_benchmark.py`, `docs/evidence/mutation-benchmark.json`): thay 44
  lời gọi sinh ngẫu nhiên bằng hằng; 15 mutant trong phạm vi khóa/nonce đối xứng, phát hiện 8/15 (trước
  6/15); còn lại là salt/padding/ID/cookie, số mũ DH, object khóa bất đối xứng. Nhãn phạm vi không blind.
  Thêm theo dõi dict, base64/hex/slice, Fernet, nacl.bindings, IV xét tại `Cipher(...)`, heuristic
  khóa literal (medium, bỏ qua file test). Vẫn 0 FP trên 543 file.
  2026-12-22: thêm tuple return/unpacking (`k, w = factory()`) và tham số constructor lưu vào
  `self.<attr>` rồi làm key/nonce ở method khác (kể cả method của lớp base cùng file); kiểm tại
  chỗ `Box(...)`. Benchmark sạch vẫn 0/543, lỗi chèn 6/7, mutation 8/15 (không hồi quy).
- [x] Thêm test matrix đầy đủ cho KN004/KN006 và cross-file/interprocedural edge cases.
  Evidence: `tests/test_source_matrix.py` (92 case một file + 5 test + 2 giới hạn xfail
  strict). Matrix phát hiện và đã sửa: method trong class trước đây không được phân tích; false
  positive KN006 KEY_MULTI_PURPOSE khi hai tham số khóa khác nhau (identity cũ là `argument`); nonce
  hằng ở default argument, helper trả hằng, wrapper nhận nonce hằng, cùng khóa module mã hóa ở hàm
  này và ký ở hàm khác, hằng/hàm import từ file khác. Corpus nguồn sau sửa vẫn 46/0/0/19, macro-F1 1.0.
- [x] Xuất report JSON + HTML/PDF gồm config hash, corpus hash, tool version và run ID
  (`P0-RPT-01`), bao gồm cả capture scan (`CS-...`). Evidence: `validation_corpus.corpus_digest`
  (`src/keynonce_guard/validation.py`, resource sinh bởi `keynonce-guard docs`, test chống stale
  `tests/test_traceability.py::test_validation_corpus_digest_is_up_to_date`) + `config_fingerprint`,
  `tool.version`, `report_id`/`scan_id`; test `tests/test_report.py::test_report_is_reproducible_and_traceable`.
  PDF: in trang HTML từ trình duyệt (không thêm dependency render PDF).
- [ ] Blind review nhãn capture public (`label_source: protocol_facts_pending_independent_review`).
- [x] Chạy LLM thật (DeepSeek), đo groundedness, thời gian và chi phí: `llm-evaluation.json` (G7).
- [x] Hoàn thiện traceability matrix Threat → SR → CR → Tool/Test → Evidence → Result → Residual
  Risk trong báo cáo cuối.
  Evidence: `docs/TRACEABILITY.md` mục "Ma trận theo đề" (SR-01–08 × CR-01–07 của đề, sinh từ
  `resources/traceability.json` `topic_matrix`); `tests/test_traceability.py::test_topic_matrix_covers_every_topic_sr_and_cr`
  kiểm tra phủ đủ mã, test và evidence được tham chiếu đều tồn tại.

## P1 — tăng chất lượng kỹ thuật

- [x] Dùng property-based testing cho nonce generation, restart và concurrency.
  Evidence: `tests/test_nonce_properties.py` (Hypothesis, dev dependency): detector capture báo reuse
  đúng tập khóa có nonce mang ≥2 ciphertext khác nhau, không phụ thuộc thứ tự, flow (worker song song)
  hay file/lần chạy (restart); gửi lại y hệt và cùng nonce khác khóa không bị báo; reuse sau restart
  liệt kê mọi run; telemetry KN004 báo đúng số lần lặp bất kể thứ tự/worker. 220 ví dụ pass; kiểm
  chứng đột biến (`len(group) < 3`) làm test fail. Tool không tự sinh nonce nên property áp dụng cho
  detector, không cho bộ sinh nonce của ứng dụng được kiểm.
- [x] Thêm interprocedural summaries cho wrapper tự viết quanh AEAD/RNG. Evidence:
  `FunctionSummary` trong `src/keynonce_guard/analyzer.py` (returns, nonce_params, key_params, lặp
  điểm cố định ≤3 vòng; chỉ áp cho lời gọi theo tên để `AESGCM(k).encrypt` không bị hàm người dùng
  tên `encrypt` chiếm), `ScanService` chạy 2 vòng summary rồi phân tích với import index chung;
  finding có `via_function`, `returned_by`, `defined_in`.
- [x] Thêm SARIF export để tích hợp CI pre-production. Evidence: `report.to_sarif`, `keynonce-guard ci
  --sarif`, `examples/ci/keynonce-guard.yml`; test `tests/test_review.py::test_ci_exit_codes_and_sarif`,
  `test_sarif_suppresses_reviewed_findings`.
- [x] Thêm key-lifecycle metadata schema: owner, purpose, activation, expiry, rotation, revocation.
  Evidence: `src/keynonce_guard/keylifecycle.py` (adapter AWS KMS `describe-key`+rotation+tags, GCP
  `gcloud kms keys list`, Azure `az keyvault key list/show`+rotationPolicy, inventory YAML `keys:`; từ
  chối key material), CLI `key-scan`, API `POST /api/v1/keys/scans`, bundle route `keys`, thẻ UI "Vòng
  đời khóa", report `keys`; `tests/test_keylifecycle.py` (6 test, 10 khóa mẫu `examples/keys` có kỳ
  vọng từng lý do). Playwright 2026-12-21: upload 4 file → KL scan, 6 finding, gate CONDITIONAL, không
  lỗi JS. Chưa kiểm chứng trên tài khoản AWS/GCP/Azure thật; mẫu theo định dạng output tài liệu CLI.
- [x] Ký evidence root hoặc export append-only để tăng khả năng phát hiện DB tampering.
  Evidence: `src/keynonce_guard/checkpoint.py` (checkpoint ký ML-DSA-87, khóa ngoài DB), CLI
  `evidence-keygen`/`evidence-checkpoint`/`evidence-verify` (exit 0/1), `tests/test_checkpoint.py`
  (7 test; chain dựng lại vẫn qua integrity nhưng checkpoint báo `rewritten`; cắt đuôi, xóa run, sửa
  checkpoint, khóa khác). Giới hạn: bản ghi sau checkpoint chưa được bảo vệ; chưa có ký tự động.
- [x] Thêm CVE enrichment offline snapshot; chỉ xác nhận khi component/version khớp affected range.
  Evidence: `deps/vulndb.py` (OSV cache sha256 + ngày, KEV), `deps/versions.py` (introduced ≤ v < fixed /
  last_affected), `tests/test_deps.py`, `docs/evidence/deps-evaluation.json`.
- [x] Tăng branch coverage upload/AI failure paths; mục tiêu line coverage tối thiểu 85%.
  Evidence: `tests/test_failure_paths.py` (40 test: AI tắt/thiếu cấu hình, HTTP 5xx, JSON sai, evidence
  ID bịa, finding ID sai, CVE bịa, retry rồi fallback, payload không chứa source; upload source/capture
  bị từ chối theo path, NUL, UTF-8, symlink, ZIP lồng, zip-bomb, giới hạn số tệp/dung lượng, topology).
  `pytest --cov=keynonce_guard --cov-branch` 2026-12-21: line 88.6% (6034/6808), line+branch 87%;
  `ai.py` 100%, `ingest.py` 100%, `capture/ingest.py` 98%. `cli.py` tăng từ 45% lên 76% nhờ
  `tests/test_cli.py` (10 test end-to-end, offline: scan→report json/html/sarif, demo, capture/config/
  key/hunt-scan, review/compare lỗi, keygen→checkpoint→verify, probe ngoài scope, serve từ chối bind
  công khai khi thiếu token). `harness_worker.py` (0%, chạy trong subprocess nên không đo được).

## P2 — nghiên cứu tùy chọn, chỉ làm khi P0 đã đạt

- [x] Đặc trưng theo cửa sổ và so luật với Random Forest, Isolation Forest, tách theo kịch bản:
  `rng/features.py`, `rng-evaluation.json` (G1).
- [x] ML chỉ dùng trong thí nghiệm, không có đường nào để ML tạo hay nâng mức phát hiện của sản phẩm.
- [x] Ablation luật, LLM và kết hợp: `llm-evaluation.json` (G7).

## Không làm trong MVP

- Không thực thi source do người dùng tải lên.
- Không tự khai thác, rotate/revoke key hay thay đổi production.
- Không multi-agent swarm và không fine-tune LLM khi chưa có dataset gán nhãn đủ lớn.
- Không tuyên bố “secure” chỉ vì scanner không tìm thấy finding.
