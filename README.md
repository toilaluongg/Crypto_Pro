# KeyNonce Guard

Kiểm tra việc dùng mật mã của một hệ thống **đang chạy**, từ những gì thu được từ nó: gói tin, log,
chứng chỉ, cấu hình, danh sách thư viện. Không cần mã nguồn, không cần đủ mọi thứ. Đồ án Topic 03,
*Agentic AI for Key/Nonce Security Assurance, Vulnerability Classification and Threat Hunting*.

Điểm chính: mỗi luật trả lời một trong các câu

| Trả lời | Nghĩa |
|---|---|
| **Phát hiện** | Có bằng chứng trong dữ liệu đã nộp |
| **Không thấy** | Dữ liệu cần để thấy lỗi đã có, và không thấy lỗi |
| **Mới kiểm một phần** | Còn chỗ lỗi có thể nằm mà dữ liệu không cho nhìn vào |
| **Không kiểm được** | Dữ liệu đã nộp không cho biết gì về lỗi này, kèm thứ cần thu thêm |

Một công cụ chỉ liệt kê phát hiện sẽ để người đọc hiểu mọi thứ còn lại là sạch. Trên các ca có
nhãn, khi bỏ TLS key log, cách hiểu đó sai với 18/27 điểm yếu
([số đo](docs/evidence/observability.json)).

Kết luận đến từ luật chạy lại được. LLM chỉ giải thích bằng chứng đã làm sạch, mặc định tắt.

## Chạy

Cần Python 3.12 trở lên.

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
keynonce-guard scan corpus/pcap/lab/development/fixed-nonce --html report.html
keynonce-guard serve        # trang web ở http://127.0.0.1:8000
```

Windows: `.\scripts\start.ps1`. Linux, macOS: `./scripts/start.sh`. Docker: đặt `KNG_API_TOKEN`
(từ 16 ký tự) trong `.env` rồi `docker compose up --build`.

## Đầu vào

| Nộp gì | Ví dụ trong kho | Kiểm được |
|---|---|---|
| PCAP, PCAPNG | `corpus/pcap/` | TLS, SSH, VPN yếu; trao đổi khóa; chứng chỉ (đến TLS 1.2) |
| Thêm TLS key log | `corpus/pcap/lab/development/fixed-nonce/` | Nonce, bản mã, token, khóa đi trong dữ liệu |
| Telemetry JSONL (chỉ fingerprint) | `corpus/telemetry/` | Nonce lặp qua khởi động lại, ngẫu nhiên, vòng đời khóa |
| Log CloudTrail, Key Vault, GCP, Vault, auditd, Sysmon | `examples/hunt/` | Truy cập khóa bất thường |
| Chứng chỉ, CSR, khóa công khai | `corpus/real-blind/certs/` | Khóa yếu về số học, chứng chỉ sai |
| Cấu hình SSH, nginx, Apache, OpenSSL | `examples/configs/` | Giao thức và bộ mã còn cho phép |
| Danh mục khóa từ KMS | `examples/keys/` | Khóa quá hạn, thiếu chủ |
| SBOM, lockfile | `examples/sbom/` | CVE của thư viện mật mã, đúng phiên bản |

Nhiều loại thì nộp cùng một thư mục hoặc một tệp `.zip`. Công cụ đọc nội dung để biết loại tệp,
không dựa vào tên.

## 13 luật

K01 nonce/IV · K02 nonce chữ ký · K03 ngẫu nhiên · K04 khóa phân tích được · K05 khóa bị lộ ·
K06 vòng đời khóa · K07 giao thức yếu · K08 trao đổi khóa · K09 chứng chỉ · K10 lộ qua bản mã ·
K11 token không ký · K12 truy cập khóa bất thường · K13 thư viện mật mã có CVE.
Chi tiết: [RULES.md](docs/RULES.md). Truy vết: [TRACEABILITY.md](docs/TRACEABILITY.md).

## Tài liệu

- [Báo cáo: câu hỏi nghiên cứu, cách đo, kết quả, giới hạn](docs/BAO_CAO.md)
- [Hướng dẫn sử dụng](docs/USER_GUIDE.md) · [REST API](docs/API.md)
- [Đề tài và hướng dẫn môn học](docs/references/) · [Proposal](docs/proposal/)

## Đo lại

```bash
python scripts/run_evaluations.py                 # các phép đo chỉ cần kho này
pip install -e ".[ml]"                            # mô hình phân loại CWE
python ml/train_cwe.py CVE_CWE_2025.csv --out docs/evidence/cwe --models majority keywords tfidf
python ml/train_cwe.py CVE_CWE_2025.csv --out docs/evidence/cwe --models distilbert --seed 1 --save models/seed1
python ml/ensemble.py CVE_CWE_2025.csv docs/evidence/cwe models/seed1 models/seed2 models/seed3
python ml/evaluate_cwe.py docs/evidence/cwe
python ml/near_duplicates.py CVE_CWE_2025.csv docs/evidence/cwe
python scripts/evaluate_injection.py --out docs/evidence/injection.json   # E8
```

Đường tải và mã băm của `CVE_CWE_2025.csv` nằm ở đầu `ml/data.py`.

Phép đo trên phần mềm thật (nginx, OpenSSH) chấm lại được từ các tệp đã bắt sẵn trong
`corpus/testbed/`. Bắt lại thì cần Linux, quyền root, `nginx`, `openssh-server`, `tcpdump`,
`ethtool`:

```bash
python scripts/evaluate_testbed.py corpus/testbed --out docs/evidence/testbed.json
sudo python lab/testbed/run.py --out corpus/testbed   # dựng máy chủ và bắt lại
```

## Bản đầy đủ trước đây

Phân tích mã nguồn, hạ tầng (IaC) và 55 luật cũ không còn ở nhánh này; chúng vẫn nằm trên `main`.
