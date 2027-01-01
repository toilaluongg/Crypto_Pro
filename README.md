# KeyNonce Guard

Công cụ kiểm tra khóa, nonce/IV, số ngẫu nhiên và kênh mã hóa của một bản phần mềm trước khi phát hành. Đồ án Topic 03, *Agentic AI for Key/Nonce Security Assurance, Vulnerability Classification and Threat Hunting*.

Kết luận đến từ luật và kiểm thử chạy lại được. AI chỉ giải thích bằng chứng đã được làm sạch, mặc định tắt.

## Tài liệu

- **Báo cáo:** [PDF](docs/report/BAO_CAO.pdf) · [LaTeX](docs/report/latex/main.tex) · [Markdown](docs/report/BAO_CAO.md)
- **Tóm tắt một trang:** [PDF](docs/report/TOM_TAT.pdf) · [Word](docs/report/TOM_TAT.docx)
- **Slide bảo vệ:** [PDF](docs/report/BAO_VE.pdf) · [PowerPoint](docs/report/BAO_VE.pptx) · [Tài liệu ôn bảo vệ](docs/report/ON_BAO_VE.pdf)
- **Dùng công cụ:** [Hướng dẫn sử dụng](docs/USER_GUIDE.md) · [Kịch bản demo](docs/DEMO_SCRIPT.md) · [REST API](docs/API.md)
- **Tra cứu:** [Mục lục tài liệu và bằng chứng](docs/README.md) · [Luật](docs/RULES.md) · [Ma trận truy vết](docs/TRACEABILITY.md)

## Cài và chạy

Cần Python 3.12 trở lên.

Linux, macOS:

```bash
./scripts/start.sh
```

Windows (PowerShell):

```powershell
.\scripts\start.ps1
```

Script tạo `.venv`, cài gói và mở giao diện ở `http://127.0.0.1:8000`. Để dùng dòng lệnh, cài kèm công cụ kiểm thử:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[dev]"
source .venv/bin/activate
keynonce-guard --help
```

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -e ".[dev]"
.\.venv\Scripts\Activate.ps1
keynonce-guard --help
```

Chạy bằng Docker: đặt `KNG_API_TOKEN=<chuỗi ngẫu nhiên từ 16 ký tự>` trong tệp `.env` cạnh `compose.yaml`, rồi `docker compose up --build`. Thiếu token thì container dừng ngay ([hướng dẫn, mục 1](docs/USER_GUIDE.md#1-cài-đặt-và-khởi-chạy)).

## Đánh giá một bản phát hành

Đưa vào một gói bằng chứng của bản build. Công cụ chạy mười bước và trả PASS, CONDITIONAL hoặc FAIL theo SR-01 đến SR-08.

```bash
keynonce-guard assess examples/assessment/release-1.4.0.zip --html report.html
```

Bản mẫu 1.4.0 có lỗi cố ý nên ra FAIL và mã thoát 1. Các bước và cách đọc kết quả ở [hướng dẫn, mục 2](docs/USER_GUIDE.md#2-đánh-giá-một-bản-phát-hành-luồng-chính).

## Quét từng loại đầu vào

Các lệnh dưới đây chạy được ngay với tệp mẫu trong kho mã.

| Đầu vào | Lệnh | Tìm gì |
|---|---|---|
| Mã Python, Java, JavaScript, TypeScript | `keynonce-guard scan examples/java/PaymentCrypto.java` | Khóa cố định, nonce lặp, số ngẫu nhiên yếu, thuật toán và tham số sai |
| PCAP, PCAPNG, kèm key log nếu có | `keynonce-guard capture-scan corpus/pcap/demo/vulnerable-system.zip` | Nonce lặp, TLS/SSH/VPN yếu, mật khẩu dạng rõ |
| Telemetry JSONL, chỉ có fingerprint | `keynonce-guard telemetry-scan corpus/telemetry/synthetic_nonce_reuse.jsonl` | Nonce lặp sau khởi động lại, khóa quá hạn vẫn dùng, khóa dùng chung |
| Terraform, Kubernetes, Dockerfile, chứng chỉ | `keynonce-guard posture-scan examples/posture/weak/main.tf` | Kho khóa mở, thiếu mã hóa, chứng chỉ yếu |
| Tệp cấu hình SSH, nginx, OpenSSL | `keynonce-guard config-scan examples/configs/weak/sshd_config` | Giao thức và bộ mã cũ |
| SBOM, lockfile | `keynonce-guard sbom-scan examples/sbom/vulnerable/requirements.txt` | CVE khớp đúng phiên bản |
| Danh mục khóa từ KMS | `keynonce-guard key-scan examples/keys/aws-kms.json` | Khóa thiếu chủ, quá hạn, không xoay |
| Log CloudTrail, Key Vault, GCP, Vault, auditd, Sysmon | `keynonce-guard hunt-scan examples/hunt/cloudtrail-burst.json` | Truy cập khóa bất thường, là giả thuyết để điều tra |

Có nhiều loại cùng lúc thì dùng `keynonce-guard bundle-scan <thư mục>`. Mọi lệnh ở [hướng dẫn, mục 3](docs/USER_GUIDE.md#3-dòng-lệnh-cli).

## Kết quả đo

Số dưới đây lấy từ đo mù: khóa mã trước, rồi mới tải dữ liệu chưa từng thấy và chạy một lần.

| Phần | Bắt được lỗi | Phát hiện còn mở là điểm yếu thật |
|---|---|---|
| PCAP | 1.167/1.230 dịch vụ yếu (95%) | 59/70 (84%) |
| Hạ tầng, chứng chỉ | 79/85 (93%) | nhóm "Nghi là lỗi": 6/12 (50%) |
| Python | 57/64 (89%) | 61/125 (49%) |
| JavaScript | 98/120 (82%) | 18/66 (27%) |
| Java | 52/76 (68%) | 42/110 (38%) |

Đọc bảng này cùng các giới hạn sau:

- Phát hiện từ mã nguồn thường mô tả đúng mã nhưng chưa chắc là lỗi khai thác được. Công cụ ghi "Cần xác minh" hoặc "Nghi là lỗi", không gọi là lỗi.
- Nhãn đúng sai do nhóm tự chấm, chưa có người ngoài duyệt.
- PASS nghĩa là mọi kiểm tra bắt buộc có bằng chứng trên bộ tệp đã nộp, không có nghĩa là hệ thống an toàn.

Cách đo, khoảng tin cậy và các vòng kém hơn nằm ở [báo cáo, mục 11](docs/report/BAO_CAO.md) và [chi tiết từng phép đo](docs/evidence/CHI_TIET_PHEP_DO.md).

## Kiểm thử

```bash
pytest -q
ruff check .
keynonce-guard evaluate --corpus corpus/source
python scripts/evaluate_hunt_split.py --output hunt-split.json
python scripts/evaluate_patch_behaviour.py corpus/llm_patches/claude-opus-5-6 --output patches.json
```

Để có đúng phiên bản thư viện đã dùng khi đo:

```bash
pip install --require-hashes -r requirements-dev.lock
pip install --no-deps -e .
```

## Ranh giới an toàn

- Mã tải lên chỉ được phân tích cú pháp, không được import hay chạy.
- Khóa, nonce, mật khẩu và mã nguồn không được lưu vào cơ sở dữ liệu, không gửi cho AI.
- AI không có shell, không mở URL hay tệp, và không đổi được trạng thái của phát hiện.
- Probe chỉ kết nối tới mục tiêu khai trong `scope.yaml`; mặc định từ chối.
- Một phát hiện chỉ được ghi `fixed` khi quét lại đúng tệp đó và luật không còn báo.
- CVE chỉ được khẳng định khi phiên bản quan sát được nằm trong dải bị ảnh hưởng.
