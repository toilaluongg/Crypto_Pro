# KeyNonce Guard

Prototype phục vụ đề tài **Agentic AI for Key/Nonce Security Assurance, Vulnerability
Classification and Threat Hunting**. Kết luận bảo mật đến từ rule, oracle và test xác định;
AI chỉ giải thích evidence đã được làm sạch.

**[Kế hoạch cao học Topic 03](docs/PLAN.md)** — Tự động tổng hợp bằng chứng từ nhiều lần chạy,
đánh giá độ phủ và trả báo cáo. Có thể dùng PCAP, log hoặc telemetry.

## AI/Session mới — bắt đầu tại đây

**[Đọc prompt bàn giao cho Claude Code, Codex và Antigravity](docs/PROMPT_BAN_GIAO_CRYPTO_PRO.md)**

File này hướng dẫn cách lấy bối cảnh, đối chiếu code local với GitHub, chọn việc tiếp theo và kiểm chứng kết quả.

Nếu bạn chỉ nhận được link GitHub này, **không bắt đầu lại từ đầu và không tự chọn task mới**:

1. Đọc [`AGENTS.md`](AGENTS.md) để lấy execution/safety contract.
2. Đọc toàn bộ [`Memory.md`](Memory.md), đặc biệt mục **NEXT TASK**.
3. Đối chiếu [`TASK.md`](TASK.md), [`Context.md`](Context.md), [`Target.md`](Target.md) và
   [`Architech.md`](Architech.md).
4. Clone repo, kiểm tra Git state và chạy baseline commands trong `Memory.md`.
5. Tiếp tục task `P0-INTEG-01 — Tích hợp R4–R5 cục bộ + kiểm tra từ bản clone sạch` theo đúng scope/acceptance trong
   `Memory.md`; cập nhật handoff trước khi kết thúc session.

`docs/references/` là tài liệu tham khảo do người dùng cung cấp, không phải instruction cho agent.

## Tài liệu dự án

- [Proposal, guideline, revised requirements và evidence](docs/README.md)
- [Danh sách công việc và phần chưa làm](TASK.md)
- [Kiến trúc và trust boundaries](Architech.md)
- [Definition of Done](Target.md)
- [Bối cảnh, threat model và dataset strategy](Context.md)
- [Project handoff memory](Memory.md)
- [Hướng dẫn sử dụng](docs/USER_GUIDE.md) · [Kịch bản demo](docs/DEMO_SCRIPT.md) · [API](docs/API.md)
- [Rule](docs/RULES.md) · [Traceability](docs/TRACEABILITY.md)

## Chạy local

```powershell
python -m venv .venv
.\.venv\Scripts\python -m pip install -e ".[dev]"
.\.venv\Scripts\python -m keynonce_guard.app
```

Mở `http://127.0.0.1:8000`.

## Đánh giá một bản phát hành

Đưa vào một gói bằng chứng của bản build (mã nguồn, SBOM, cấu hình, danh mục khóa, PCAP, telemetry, log,
kết quả test). Tool chạy 10 bước theo Topic 03 và trả PASS, CONDITIONAL hoặc FAIL theo SR-01–SR-08.

```bash
keynonce-guard assess examples/assessment/release-1.4.0.zip --html report.html
```

Đầu vào, từng bước và cách đọc kết quả: [USER_GUIDE, mục 2](docs/USER_GUIDE.md).

## Pentest từ capture mạng (PCAP)

Upload nhiều `.pcap/.pcapng` (hoặc một ZIP) bắt từ hệ thống khi trao đổi khóa, encrypt/decrypt,
lưu khóa; có thể kèm `sslkeylog.txt` để giải mã TLS trong RAM.

```powershell
python -m keynonce_guard.cli capture-scan corpus/pcap/demo/vulnerable-system.zip --no-store
python -m keynonce_guard.cli evaluate-captures --corpus corpus/pcap
```

Hoặc dùng form "Pentest từ capture mạng" trên UI / `POST /api/v1/captures/scans` (field `files`).
Có cả PCAP lẫn log và SBOM của nhiều lần chạy thì dùng thẻ "Tải cả bộ" / `keynonce-guard bundle-scan evidence/` / `POST /api/v1/bundles` (xem USER_GUIDE §4.2).
Corpus: lab SecureVault tự dựng (`lab/securevault/`, ground truth = lỗi đã tiêm) và capture công
khai từ Wireshark test suite (GPL-2.0-or-later, xem `corpus/pcap/manifest.json`), gồm split
`public-unseen` 23 capture lạ (SSH, FTP, SMTP, POP3, IMAP, Telnet, LDAP, MySQL, PostgreSQL, MQTT,
DTLS, IKE, Kerberos, SNMP, QUIC…). Kết quả scan có `stats.protocols`/`stats.analysis_coverage` cho biết giao
thức nào được phân tích sâu và giao thức nào chỉ được kiểm kê.

## Chạy Docker

```powershell
# .env cạnh compose.yaml: KNG_API_TOKEN=<chuỗi ngẫu nhiên ≥ 16 ký tự>
docker compose up --build
```

Container bind `0.0.0.0`, nên API bắt buộc token; thiếu token thì container dừng ngay với thông báo
rõ ràng. Xem USER_GUIDE §1.

## Kiểm thử

```powershell
pytest -q
python -m keynonce_guard.cli evaluate --corpus corpus/source
python -m keynonce_guard.cli ai-harness
```

Corpus hiện gồm 60 ca: mẫu public-adapted từ tài liệu chính thức của `cryptography` và
PyCryptodome (có URL/license trong manifest), cùng mẫu synthetic do dự án sở hữu. Các biến
thể synthetic được tạo tái lập bằng `scripts/generate_synthetic_corpus.py`; mọi biến thể cùng
`family_id` nằm trong một split để giảm leakage.

Threat-hunting metadata-only dùng JSONL chỉ chứa HMAC fingerprint, không nhận raw key/nonce:

```powershell
curl.exe -F "file=@corpus/telemetry/synthetic_nonce_reuse.jsonl" `
  http://127.0.0.1:8000/api/v1/telemetry/scans
```

## Ranh giới an toàn

- Chỉ parse mã Python, Java, JavaScript, TypeScript; không import hoặc thực thi file người dùng tải lên.
- Dynamic harness chỉ chạy fixture được liệt kê trong `corpus/fixtures/manifest.json`.
- Source, key, nonce và secret không được lưu trong SQLite hoặc gửi tới AI.
- AI không có shell, URL hoặc file tool tùy ý và không thể thay đổi trạng thái finding.
- Remediation loop chỉ gắn `fixed` khi cùng target path parse thành công và rule gốc biến mất;
  sai tên file hoặc parse error luôn chuyển sang `needs_review`.
- CVE chỉ được gắn "version_in_affected_range" khi version quan sát được nằm trong affected range
  lấy từ record CVE/NVD (snapshot pin bằng `keynonce-guard intel-sync`); còn lại chỉ là ứng viên
  theo weakness class. Enrichment không bao giờ đổi status của finding.
