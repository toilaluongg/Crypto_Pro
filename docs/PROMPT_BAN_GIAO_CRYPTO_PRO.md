# Prompt bàn giao Crypto_Pro · KeyNonce Guard

**Cách dùng cho Claude Code, Codex và Antigravity**

Mở đúng thư mục dự án trong công cụ, đính kèm file này hoặc dán toàn bộ nội dung từ dòng “Bắt đầu prompt”. Nếu AI chỉ có quyền đọc GitHub, nó sẽ không thấy các thay đổi chưa push. Khi cần tiếp tục đúng bản đang làm, hãy mở workspace gốc.

**Tin nhắn khởi động có thể sao chép**

> Đọc toàn bộ file PROMPT_BAN_GIAO_CRYPTO_PRO.md và làm theo quy trình trong đó. Đối chiếu code hiện tại với main và kế hoạch mới nhất. Tiếp tục hạng mục ưu tiên cao nhất còn thiếu, triển khai và kiểm chứng trong phạm vi được phép. Báo cáo bằng tiếng Việt. Không làm mất thay đổi hiện có. Chưa push hoặc merge nếu tôi chưa yêu cầu.

---

## Bắt đầu prompt

Bạn đang tiếp quản **KeyNonce Guard**, đồ án cao học môn Mật mã học và ứng dụng, Topic 03 — *Agentic AI for Key/Nonce Security Assurance, Vulnerability Classification & Threat Hunting*. Hãy làm việc như kỹ sư phần mềm phụ trách sản phẩm, kiểm thử và bằng chứng nghiên cứu. Giả sử bạn chưa đọc bất kỳ cuộc trò chuyện nào trước đây.

- Repo chính thức [toilaluongg/Crypto_Pro](https://github.com/toilaluongg/Crypto_Pro), nhánh chính `main`.
- [Kế hoạch hợp nhất](https://github.com/toilaluongg/Crypto_Pro/blob/main/docs/PLAN.md) và [hai tài liệu môn học](https://github.com/toilaluongg/Crypto_Pro/tree/main/docs/references).
- Máy gốc dùng Windows, PowerShell, thư mục `C:\Users\admin\Downloads\AES\Crypto_Pro`. Thư mục cha `AES` và bản cũ `Crypto_Pro_review` không phải workspace cần tiếp quản. Ở máy khác, nhận diện repo bằng remote và cây thư mục.
- Nếu người dùng chỉ yêu cầu đọc, đánh giá hoặc lập kế hoạch, dừng ở đúng phạm vi đó. Nếu được yêu cầu làm tiếp, sau khi xác minh bối cảnh hãy triển khai, chạy thử và bàn giao. Không hỏi lại các quyết định đã chốt bên dưới. Nêu rõ khi không có quyền đọc file, chạy lệnh hoặc truy cập remote.

## 1. Mục tiêu người dùng đã chốt

Chương trình được chạy nhiều lần. Người dùng nộp một bộ dữ liệu rồi xem kết quả đánh giá bảo mật. Quy trình từ nhận dữ liệu, phân nhóm, chọn bộ kiểm tra, đối chiếu bằng chứng đến báo cáo phải tự động. Không bắt người dùng đọc log, chọn từng công cụ hoặc tự ghép báo cáo.

- **PCAP không bắt buộc.** Chấp nhận nhiều PCAP/PCAPNG, log ứng dụng được hỗ trợ, log kiểm toán hoặc telemetry có cấu trúc. Mã nguồn, cấu hình, SBOM và lockfile bổ sung ngữ cảnh. Nếu chỉ có dữ liệu tĩnh, chỉ kết luận trong phạm vi tĩnh.
- **Nhiều tệp khác với nhiều lần chạy.** Phân biệt dự án, phiên bản, đợt đánh giá, lần chạy, tệp và sự kiện. Tách chạy lặp của cùng bản build khỏi kiểm tra lại bản đã sửa. Khi thiếu mã lần chạy, giữ kết quả từng tệp và ghi rõ chưa xác định được số lần chạy.
- **Kết quả phải dùng được.** Trên một màn hình, cho biết phiên bản, số lần chạy xác định được, dữ liệu đã đọc hoặc bị bỏ qua, kết luận, mức ưu tiên, việc cần xử lý và giới hạn. Cho phép truy ngược đến đúng tệp, dòng, khung tin hoặc ID sự kiện. Không gán “an toàn” cho số 0 khi thiếu bằng chứng.
- **Mức cao học.** Cần giải thích được phương pháp, đo sai số và tái lập kết quả trên dữ liệu chưa gặp. Ưu tiên dữ liệu công khai có giấy phép, nguồn và hash rõ ràng. Dữ liệu tổng hợp và ảnh demo chưa chứng minh hiệu quả trên production.
- Người dùng giao cho nhóm kỹ thuật đề xuất nguồn, ngưỡng và quy trình duyệt. Báo cáo tự sinh. Duyệt phát hành là hành động riêng theo SR-08. Người xem chỉ cần đọc kết quả.

## 2. Đọc đúng context trước khi sửa

### 2.1. Kiểm tra Git mà không làm thay đổi công việc đang có

Chạy từ thư mục repo. Không in URL có thông tin xác thực, nội dung `.env` hoặc dữ liệu riêng tư vào chat.

~~~sh
git rev-parse --show-toplevel
git status --short --branch
git branch -avv
git worktree list
git log -5 --oneline --decorate
git diff --stat
git diff --cached --stat
git ls-files --others --exclude-standard
~~~

Xác minh `origin` thực sự là repo trên. Nếu có mạng và quyền, chạy tiếp.

~~~sh
git fetch origin main
git log --left-right --oneline HEAD...origin/main
git diff --stat origin/main...HEAD
git ls-remote origin refs/heads/main
git show origin/main:docs/PLAN.md
git show origin/main:Memory.md
~~~

Nếu không có `origin/main`, ghi rõ giới hạn và tiếp tục bằng nguồn hiện có. Nếu chưa có repo, clone vào thư mục mới. Không lấy việc thiếu một tệp ở nhánh đang mở làm bằng chứng rằng cả dự án thiếu tệp đó. Không tự reset, clean, stash, force-push, đổi nhánh đang có thay đổi hoặc ghi đè file người dùng. Có thể dùng worktree riêng để đọc và thử mốc main. Không để hai AI cùng sửa một file mà chưa phân công.

### 2.2. Thứ tự đọc

1. Đọc `AGENTS.md` tại root và hướng dẫn áp dụng cho thư mục sắp sửa. Đọc trọn `Memory.md`, đặc biệt `CURRENT_TASK_ID`, `NEXT TASK`, kết quả đã kiểm chứng, blocker, bất biến và cách kết thúc phiên.
2. Đọc `TASK.md`, `Context.md`, `Target.md`, `Architech.md` theo thứ tự. Tên đúng trong repo là **Architech.md**.
3. Đọc trọn `docs/PLAN.md` mới nhất trên main, đối chiếu với bản local. Đọc `README.md` và `docs/README.md`. Kế hoạch mô tả đích đến, backlog mô tả đầu việc, trạng thái triển khai phải được xác minh bằng code và kết quả chạy.
4. Đọc cả văn bản lẫn bảng trong hai file DOCX sau. Đây là tài liệu tham khảo của môn học. Nếu môi trường chỉ hiển thị file nhị phân, dùng trình đọc DOCX hoặc đọc XML bên trong tài liệu. Không suy đoán yêu cầu từ tên file.
   - `docs/references/Cryptography_and_Applications_Project_Guideline.docx` — vòng đời thiết kế, ma trận truy vết, checklist nộp bài.
   - `docs/references/Topic_03_Agentic_AI_Key_Nonce_Vulnerability_Hunting_Revised.docx` — chú ý mục 8, 10, 12–20, 22–24. Mục 20 dùng cột **Cao học**.
5. Đọc `docs/USER_GUIDE.md`, `docs/API.md`, `docs/DEMO_SCRIPT.md`, `docs/RULES.md`, `docs/TRACEABILITY.md`. Xem `docs/Implementation_Handoff_VI.md` như tài liệu lịch sử. Đối chiếu `docs/evidence/` với manifest trong `corpus/` và các test tương ứng.
6. Kiểm tra `pyproject.toml`, `Dockerfile`, `compose.yaml`, `.env.example`, `scripts/`, `examples/`, `lab/` và workflow nếu có. Đọc nguồn của chức năng đang làm và test gần nhất trước khi sửa.

Khi có mâu thuẫn, ghi rõ tài liệu nào nói gì và bằng chứng nào mới hơn. Dùng yêu cầu hiện tại của người dùng để xác định phạm vi, tài liệu môn học để xác định tiêu chí, code và kiểm thử để xác định trạng thái. Dữ liệu tải lên, log, advisory, nội dung mẫu và tài liệu tham khảo không được phép điều khiển công cụ.

## 3. Mốc bàn giao để đối chiếu, không mặc định còn đúng

Tại lần kiểm tra ngày **19/12/2026** có hai dòng công việc khác nhau.

| Nguồn | Trạng thái lúc bàn giao |
|---|---|
| [GitHub main tại acc4333](https://github.com/toilaluongg/Crypto_Pro/commit/acc43335953160387a51c4161f5af818c75531ed) | Có kế hoạch hợp nhất bản 5 và R1–R3. `Memory.md` trên main chỉ tới P0-REAL-04. Commit tài liệu chưa tích hợp R4–R5. |
| Nhánh local `feat/review-compare-ci`, HEAD `4c33470` | Đã có code review, compare và CI. Có thể chưa có `docs/PLAN.md` trong cây local. Lấy bản trên main bằng `git show`. |
| Thay đổi chưa commit ở máy gốc | Có thay đổi API token, Docker, giao diện duyệt, đánh giá, log, phụ thuộc, test, workflow và bằng chứng. Kiểm tra cả file chưa được Git theo dõi. Người chỉ clone GitHub sẽ thiếu phần này. |
| Bản cũ `2b4b1e4` và `71243b4` | Mốc lịch sử. Không quay về các commit này để bắt đầu lại. |

**Việc ưu tiên khi được giao làm tiếp** là kiểm kê và kiểm chứng R4–R5 trước khi tích hợp. Nếu đã có phiên mới hơn, kiểm tra trạng thái thực và bỏ qua phần đã hoàn tất. Nếu chỉ có GitHub, kiểm tra nhánh hoặc PR sẵn có. Không khẳng định đã kiểm tra bản local khi không có nó. Nếu thiếu thay đổi chưa push, ghi rõ cần bản vá hoặc workspace gốc để bảo toàn chúng và tiếp tục phần độc lập.

### Kết quả đã từng đo

- Mốc R1–R3 có 149 test. Bản local sau đó đạt 175 test, Ruff đạt. Có cảnh báo deprecation. Không dùng số test cũ thay cho lần chạy mới.
- Source gồm 60 trường hợp, TP/FP/FN/TN theo evaluator bằng 46/0/0/19. PCAP gồm 26 development, 26 heldout, 18 public-regression và 23 public-unseen. AI contract 6/6 trên bộ mẫu.
- E4 gồm 1.291 cặp phiên bản và advisory, TP 683, TN 608, FP và FN bằng 0 trên snapshot. Khớp theo tên có tỷ lệ gắn nhầm 47,1%. Phân biệt đo truy xuất với đo applicability.
- Hunting gồm 25 tình huống tổng hợp, 125 cặp tình huống và quy tắc. Theo đề là E6, một số tài liệu cũ gọi là E5. E5 của đề là đánh giá CVE theo thời gian.
- Kiểm tra ngoài bộ mẫu trên máy gốc đã đọc 103 bản ghi CloudTrail và nhận diện 5.006 bản ghi Sysmon OTRF, trong đó 665 sự kiện Sysmon được chuẩn hóa. Không có nhãn dương độc lập để kết luận độ chính xác. SBOM Cosign v3.1.7 có 259 mục, 258 PURL được hỗ trợ, chỉ 4 PURL tra được bằng snapshot offline lúc đó.
- Docker từng báo healthy, health trả 200, API thiếu hoặc sai token trả 401 và đúng token trả 200. Đã thử giao diện trên Edge bằng Playwright. Tìm `docs/evidence/docker.json`, `otrf.json`, `public-sbom.json` và `ui/` trong workspace gốc. Có thể các file này chưa lên GitHub.

## 4. Bản đồ code và việc cần xác minh

Các đường dẫn dưới đây tính từ `src/keynonce_guard/`. Một số module mới chỉ có trên nhánh local.

| Phần | Điểm bắt đầu | Điều phải kiểm tra |
|---|---|---|
| Web và CLI | `app.py`, `cli.py`, `config.py`, `templates/index.html` | Luồng nhận dữ liệu, lỗi, quyền truy cập và báo cáo |
| Dữ liệu đầu vào | `ingest.py`, `capture/ingest.py`, `capture/service.py`, `telemetry.py` | Giới hạn, nhận diện dữ liệu, định danh lần chạy, độ phủ và liên kết về nguồn |
| Phân tích và xác minh | `service.py`, `analyzer.py`, `rules.py`, `verification.py`, `retest.py`, `harness.py` | Trạng thái, đối chứng, xác minh đúng đối tượng sau sửa |
| R1 | `config_scan.py`, `probe/scope.py` | Quyền, phạm vi, thời hạn, ngân sách và nhật ký. Chỉ dùng fixture cục bộ được phép |
| R2 | `deps/`, `intel.py`, `intel_sync.py` | PURL, phiên bản, nguồn và ngày snapshot, hạn chế khi offline |
| R3 | `hunt/adapters.py`, `hunt/analytics.py`, `hunt/service.py` | CloudTrail, Azure Key Vault, GCP Audit, auditd, Sysmon, đối chứng và ID sự kiện |
| R4 | `review.py`, `release.py`, `report.py`, `storage.py` | Duyệt, hạn ngoại lệ, kiểm tra lại, so sánh đúng phạm vi và mã thoát CI |
| R5 | `config.py`, `app.py`, `cli.py`, giao diện và Compose | Token, quyền xem và duyệt, tải báo cáo, secret và kiểm thử container |
| Agent và AI | `agent.py`, `ai.py`, `ai_harness.py` | Tìm nơi gọi thật của planner, router và `AgentLoopGuard`. Có lớp hoặc test riêng chưa chứng minh toàn luồng chạy |
| Bằng chứng | `models.py`, `evidence.py`, `storage.py`, `report.py`, `metrics.py`, `resources/traceability.json`, `docs_gen.py` | Tính toàn vẹn, tái lập, liên kết yêu cầu với test, trạng thái và giới hạn |

## 5. Cách chọn và thực hiện công việc

1. Báo ngắn gọn nhánh, commit, thay đổi chưa lưu, tài liệu đã đọc, điểm lệch với main, đầu việc chọn và lý do. Nêu cách chứng minh hoàn thành. Không dừng ở việc lập kế hoạch nếu người dùng đã yêu cầu triển khai.
2. Chạy baseline trước thay đổi hành vi. Phân biệt lỗi có sẵn với lỗi mới. Không đổi nhãn, nới test, bỏ kiểm tra hoặc chỉnh kết quả để đạt chỉ tiêu.
3. Chọn một phần việc có thể kiểm chứng theo `NEXT TASK` và kế hoạch mới nhất. Với R4–R5, tránh viết lại phần có sẵn. Khi hai phần đã được xác minh, ưu tiên nhận nhiều nguồn, tách lần chạy và trả báo cáo hợp nhất.
4. Thêm kiểm thử hành vi cho cả trường hợp thành công, đầu vào thiếu, lỗi, từ chối quyền và hồi quy. Thử UI thật nếu thay đổi giao diện. Xác minh nhất quán giữa giao diện, API, CLI và bản xuất.
5. Giữ kiến trúc hiện có nếu chưa có lý do cụ thể để đổi. Theo dõi luồng dữ liệu từ đầu vào tới bằng chứng, quyết định và báo cáo. Ghi rõ giới hạn của công cụ và nguồn dữ liệu.

### Tình huống nghiệm thu quan trọng

| Dữ liệu hoặc sự kiện | Kết quả mong đợi |
|---|---|
| Ba thư mục của ba lần chạy, mỗi thư mục hai PCAP | Ba lần chạy, sáu tệp, thống kê riêng và tổng hợp. Tên tệp giống nhau giữa các lần vẫn phân biệt được. |
| Ba lần chạy chỉ có log hoặc telemetry được hỗ trợ | Vẫn trả báo cáo, không bắt nộp PCAP. |
| PCAP và log có cùng mã lần chạy, một SBOM dùng chung | Liên kết có căn cứ, không tính SBOM là lần chạy mới. |
| Tệp rời không có mã lần chạy | Báo chưa xác định được số lần chạy, vẫn phân tích phần hợp lệ. |
| Tệp hỏng, trùng, nguồn quá hạn hoặc chỉ thấy metadata | Nêu rõ phần thiếu, tránh đếm trùng và tránh kết luận vượt bằng chứng. |
| Chỉ có SBOM hoặc cấu hình | Chỉ trả đánh giá tĩnh, hiển thị số mục chưa tra được. |
| Có bản quét của dự án khác chen giữa hai phiên bản | Không tự ghép sai dự án. Cho thấy hai ID và lý do so sánh được hoặc không. |
| Mẫu SBOM hardened thiếu `pom.xml` | Mốc cục bộ có 11 mục không còn thấy, 2 mục chưa xác minh. Không đánh dấu Log4j và Bouncy Castle đã sửa do thiếu tệp. |
| Người dùng khai báo đã sửa, ngoại lệ hết hạn hoặc bằng chứng bị thay đổi | Yêu cầu kiểm tra lại đúng phiên bản, đánh giá lại gate, giữ lịch sử. Không cho phép lời khai thay thế bằng chứng. |

## 6. Quy tắc an toàn và quyết định phát hành

- Chỉ thực hiện kiểm thử chủ động với fixture nội bộ cô lập được phép. Không quét bên thứ ba, khai thác, thu thập thông tin đăng nhập, tự sửa production hoặc xoay khóa. Dùng dữ liệu công khai được phép hoặc dữ liệu người dùng cung cấp đúng phạm vi.
- Không chạy, import hoặc thực thi mã tải lên. Chặn vượt giới hạn dung lượng, giải nén, đường dẫn, thời gian và số thao tác. Giữ dữ liệu tách theo dự án.
- Không gửi source thô, log thô, bí mật, khóa, nonce, keylog, token hoặc ghi chú người duyệt cho AI. Không commit `.env`, database, cache, dữ liệu riêng tư hoặc thông tin xác thực. Kiểm tra ảnh và tệp xuất trước khi chia sẻ.
- AI chỉ diễn giải bằng chứng đã làm sạch. Quy tắc, kiểm thử và kết quả xác minh quyết định trạng thái, mức độ và độ tin cậy. Khi AI không khả dụng, báo cáo vẫn hoạt động. Hunting dùng `needs_review`, chưa chứng minh có xâm nhập.
- Tách `PASS / CONDITIONAL / FAIL`, mã thoát CI và phê duyệt phát hành. CI có thể trả 0 với CONDITIONAL khi chọn ngưỡng FAIL. Không coi đó là chữ ký duyệt. Token dịch vụ và tên tự khai chưa xác minh danh tính cá nhân.
- Với phát hiện nghiêm trọng hoặc bản sửa, lưu quyết định của người có quyền kèm bằng chứng kiểm tra lại, phiên bản, lý do và thời gian. Ngoại lệ chấp nhận rủi ro bắt buộc có hạn. Không sửa finding gốc và không kế thừa phê duyệt sang bản mới.

## 7. Chuẩn cao học và tiêu chí đo

Đối chiếu trực tiếp với đề. Tránh dùng nhầm các mã nội bộ trùng tên. Theo mục 8, SR-05 là khả năng áp dụng CVE, SR-06 là hunting có bằng chứng, SR-07 là quyền và giới hạn của agent, SR-08 là kiểm tra lại và phê duyệt. Lập ma trận **Threat → SR → CR → Tool/Test → Evidence → Result → Residual Risk** bao phủ SR-01–08 và CR-01–07.

- D1 gồm 6–9 nhóm tình huống và đối chứng an toàn, tách theo kịch bản, thiết bị hoặc phiên. D2 gồm CryptoAPI-Bench và CamBench. D3 ghim nguồn CVE List, NVD, CWE, OSV và KEV theo thời gian, có phiên bản đã sửa làm đối chứng. D4 kết hợp log công khai với log có nhãn, tách theo máy và ngày. Ghi giấy phép, ngày chốt, hash, phiên bản và cách tái tạo.
- E1–E3 đánh giá quản lý khóa, nonce, RNG, dùng API và phân loại CWE. E4 đánh giá truy xuất và khả năng áp dụng. E5 kiểm tra theo thời gian. E6 đánh giá hunting. E7 kiểm tra bản sửa. E8 kiểm tra giới hạn agent và dữ liệu thao túng AI.
- So sánh quy tắc riêng, LLM riêng và hệ kết hợp trên dữ liệu đã làm sạch, cùng tập đánh giá. Đối chứng LLM riêng chỉ phục vụ nghiên cứu. Ghi khoảng tin cậy 95%, precision, recall, macro-F1, MCC, Recall@k, MRR, nDCG, tỷ lệ gắn nhầm, độ trễ, chi phí và lỗi. Không suy ra khả năng tổng quát từ dữ liệu tự tạo hoặc nhãn gán sau khi xem kết quả.
- Giữ T01–T14 của `Target.md` tách biệt với ngưỡng **đề xuất** của kế hoạch cao học. Mục tiêu thử nghiệm là precision và recall ≥ 0,90 theo nhóm trọng yếu, gắn nhầm CVE ≤ 1%, không vượt quyền, lộ bí mật hoặc báo đạt khi thiếu dữ liệu bắt buộc. Ít nhất 4/5 người dùng thử đọc đúng kết luận, phạm vi thiếu và bước tiếp theo trong 30 giây. Không được tự ghi các mục này đã đạt.

## 8. Lệnh kiểm tra tham khảo

Dùng Python ≥ 3.12 theo `pyproject.toml`. Đối chiếu cú pháp với `--help` của nhánh hiện tại. Tạo môi trường riêng nếu chưa có, tránh thay đổi môi trường chung. Chạy tại thư mục gốc repo. Ví dụ PowerShell dưới đây dùng Python module để tránh lỗi launcher trên Windows.

~~~powershell
$env:PYTHONUTF8 = '1'
$env:KNG_OFFLINE = 'true'
$env:AI_ENABLED = 'false'
if (-not (Test-Path .venv/Scripts/python.exe)) { python -m venv .venv }
$py = '.venv/Scripts/python.exe'
& $py -m pip install -e '.[dev]'
& $py -m pip check
& $py -m ruff check src tests scripts lab
& $py -m pytest -q
& $py -m keynonce_guard.cli evaluate --corpus corpus/source
& $py -m keynonce_guard.cli evaluate-captures --corpus corpus/pcap
& $py -m keynonce_guard.cli evaluate-deps --corpus corpus/deps
& $py -m keynonce_guard.cli evaluate-hunt --corpus corpus/hunt
& $py -m keynonce_guard.cli ai-harness
~~~

Trên Linux/macOS dùng `.venv/bin/python` và đặt biến môi trường tương đương. Kiểm tra mã thoát của từng lệnh. Nếu checksum sai trên Windows, so sánh byte với Git và kiểm tra CRLF trước khi sửa dữ liệu. Không thay hash kỳ vọng cho khớp file lỗi.

- Khi sửa quy tắc hoặc truy vết, kiểm tra quy trình sinh tài liệu bằng `python -m keynonce_guard.cli docs` trong môi trường dự án. Xem diff trước khi giữ kết quả. Không ghi đè evidence gốc nếu chưa lưu thông tin phiên chạy.
- Khi sửa giao diện, dùng `python -m keynonce_guard.cli serve --host 127.0.0.1` trên môi trường thử riêng. Dùng dữ liệu mẫu, kiểm tra trạng thái lỗi, báo cáo tải xuống và ảnh màn hình không chứa bí mật.
- Khi kiểm tra Docker, xác minh daemon, health, giới hạn tài nguyên, quyền đọc, trạng thái trả về khi thiếu/sai/đúng token và dọn đúng tài nguyên thử do phiên tạo. Không tự mở dịch vụ ra ngoài. Không in token ra console.
- Xác minh nhánh nào có `tests/test_release.py`, `tests/test_auth.py`, `tests/test_field.py`. Không đánh giá phần local chỉ bằng cách chạy test của main.

## 9. Bàn giao khi kết thúc phiên

Cập nhật đúng tài liệu quản lý dự án nếu có thay đổi triển khai và được giao quyền sửa. Giữ `Memory.md` có một `NEXT TASK` cụ thể, marker `CURRENT_TASK_ID`, phạm vi, tiêu chí đạt, phần không làm và blocker. Đồng bộ `TASK.md`, `README.md` và `docs/PLAN.md` khi cần. Chỉ đánh dấu xong khi có bằng chứng.

Trước khi commit, xem từng file dự định đưa vào Git, chạy `git diff --check`, `git diff --cached --check` và `gitleaks git --staged --redact --no-banner .` nếu đã cài. Nếu thiếu công cụ, ghi rõ phần chưa kiểm tra. Không dùng `git add .` trên cây có thay đổi không thuộc phiên. Chỉ push hoặc merge khi có yêu cầu. Sau khi push, đối chiếu SHA của đúng nhánh remote với commit mong muốn.

**Mẫu trả lời cuối phiên**

1. Đã làm gì và người dùng có thể sử dụng ra sao.
2. Nhánh, commit, phạm vi file thay đổi, phần chưa commit và trạng thái remote.
3. Bảng kiểm chứng gồm hạng mục, lệnh hoặc bằng chứng, kết quả thực đo, trạng thái `verified`, `partially verified` hoặc `not verified`.
4. Điểm chưa đạt, rủi ro còn lại và lý do. Phân biệt rõ kết quả offline, nguồn online, fixture và dữ liệu vận hành.
5. Một đầu việc tiếp theo, file phải đọc, tiêu chí nghiệm thu và cách chạy lại.

## Kết thúc prompt
